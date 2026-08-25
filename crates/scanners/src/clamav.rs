//! ClamAV malware scanner (REST + CLI dual mode) — port of
//! `packages/scanner-clamav/src/index.ts`.

use std::any::Any;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use hooti_core::strip_trailing_slashes;
use scan_core::{FindingType, NormalizedFinding, Severity};
use scanner::{
    ContentScanTarget, InputKind, RunCtx, RunScannerCliInput, ScanError, ScannerCapabilities,
    ScannerPlugin, assert_digest_pinned_image, run_cli_scanner, scanner_cli_available,
};

/// Default ClamAV image, digest-pinned. Overridable via `CLAMAV_IMAGE`.
pub const DEFAULT_CLAMAV_IMAGE: &str =
    "clamav/clamav:latest@sha256:d4000290254603e7ee45d4904425c7d98c015af727f402756198fe41a31e7777";

/// Plugin config resolved from the environment (`ClamavConfig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClamavConfig {
    pub image: String,
    /// clamav-rest endpoint (`CLAMAV_REST_URL`); switches to REST mode.
    pub rest_url: Option<String>,
}

fn non_empty_string(value: &serde_json::Value) -> Option<String> {
    scan_core::as_string(value).map(ToOwned::to_owned)
}

fn clam_av_finding(name: &str) -> NormalizedFinding {
    let (vuln_id, title) = if name == "malware" {
        ("CLAMAV-DETECTED".to_owned(), "ClamAV detected malware".to_owned())
    } else {
        (format!("CLAMAV:{name}"), format!("ClamAV detected {name}"))
    };
    NormalizedFinding {
        r#type: FindingType::Malware,
        vuln_id: Some(vuln_id),
        aliases: None,
        purl: None,
        package_name: None,
        package_version: None,
        severity: Severity::Critical,
        cvss_score: None,
        fixed_version: None,
        title: Some(title),
        description: None,
        data: None,
    }
}

/// Parse a clamav-rest JSON response into findings (`parseClamAvRestFindings`).
///
/// Tolerant shape walk: `matches`/`viruses`/`signatures`/`found` may hold
/// strings OR objects carrying `name`/`signature`/`virus`; top-level
/// `signature`/`virus`/`name` count too; `infected: true` alone falls back to
/// the generic finding. Non-object bodies yield no findings (the TS zod schema
/// rejected primitives and its test asserted an empty result for them).
#[must_use]
pub fn parse_clam_av_rest_findings(data: &serde_json::Value) -> Vec<NormalizedFinding> {
    let Some(body) = scan_core::as_record(data) else { return Vec::new() };
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let push = |name: Option<String>, names: &mut Vec<String>, seen: &mut HashSet<String>| {
        if let Some(name) =
            name.filter(|name| !name.is_empty()).filter(|name| seen.insert(name.clone()))
        {
            names.push(name);
        }
    };

    for key in ["matches", "viruses", "signatures", "found"] {
        let empty_vec = Vec::new();
        let items = body.get(key).and_then(serde_json::Value::as_array).unwrap_or(&empty_vec);
        for item in items {
            if let Some(text) = non_empty_string(item) {
                push(Some(text), &mut names, &mut seen);
                continue;
            }
            // Object-shaped entry: first present field of name/signature/virus wins.
            let name = ["name", "signature", "virus"]
                .iter()
                .find_map(|field| item.get(field).and_then(non_empty_string));
            push(name, &mut names, &mut seen);
        }
    }

    let signature = ["signature", "virus", "name"]
        .iter()
        .find_map(|field| body.get(*field).and_then(non_empty_string));
    push(signature, &mut names, &mut seen);

    if names.is_empty() && body.get("infected").and_then(serde_json::Value::as_bool) == Some(true) {
        names.push("malware".to_owned());
    }
    names.iter().map(|name| clam_av_finding(name.as_str())).collect()
}

const SUFFIX_LEN: usize = 5; // "FOUND".len()

/// JS `\s` whitespace set, matched explicitly so the CLI parser stays
/// regex-free (`isCliWhitespace` — char-code parity on BMP code points).
fn is_cli_whitespace(c: char) -> bool {
    matches!(
        c as u32,
        0x20 | 0x09
            | 0x0a
            | 0x0b
            | 0x0c
            | 0x0d
            | 0xa0
            | 0x1680
            | 0x2028
            | 0x2029
            | 0x202f
            | 0x205f
            | 0x3000
            | 0xfeff
    ) || (0x2000..=0x200a).contains(&(c as u32))
}

/// Byte offset of the `n`-th char (keeps slicing total for multi-byte paths).
fn char_offset(line: &str, n: usize) -> usize {
    line.char_indices().nth(n).map_or(line.len(), |(index, _)| index)
}

/// Extract the signature name from one `<path>: <signature> FOUND` output line.
///
/// Linear, regex-free port of `clamAvSignatureFromLine`, avoiding the
/// polynomial backtracking of an anchored lazy regex on adversarial
/// whitespace-heavy lines. Behavior is equivalent to that regex, including the
/// degenerate all-whitespace segment rule (the lazy capture takes the
/// second-to-last whitespace char when at least two separate it from the colon).
#[must_use]
pub fn clam_av_signature_from_line(line: &str) -> Option<&str> {
    let chars: Vec<char> = line.chars().collect();
    // Trailing-whitespace allowance (`\s*$`).
    let mut end = chars.len();
    while end > 0 && is_cli_whitespace(chars[end - 1]) {
        end -= 1;
    }
    if end < SUFFIX_LEN {
        return None;
    }
    let suffix_matches = ['F', 'O', 'U', 'N', 'D']
        .iter()
        .enumerate()
        .all(|(i, expected)| chars[end - SUFFIX_LEN + i] == *expected);
    if !suffix_matches {
        return None;
    }
    let found_start = end - SUFFIX_LEN;
    // The `\s+` run immediately before `FOUND`.
    let mut ws_start = found_start;
    while ws_start > 0 && is_cli_whitespace(chars[ws_start - 1]) {
        ws_start -= 1;
    }
    if ws_start == found_start {
        return None;
    }
    // Leftmost `:` anchors the match, mirroring `RegExp.exec`.
    let colon = chars.iter().position(|&c| c == ':')?;
    if colon >= ws_start {
        return None;
    }
    // Skip the leading-whitespace allowance after the colon.
    let mut sig_start = colon + 1;
    while sig_start < ws_start && is_cli_whitespace(chars[sig_start]) {
        sig_start += 1;
    }
    if sig_start < ws_start {
        return Some(&line[char_offset(line, sig_start)..char_offset(line, ws_start)]);
    }
    // All-whitespace segment between colon and trailing run: the lazy capture
    // takes the second-to-last whitespace char (needs at least two such chars).
    if found_start - (colon + 1) >= 2 {
        return Some(&line[char_offset(line, found_start - 2)..char_offset(line, found_start - 1)]);
    }
    None
}

/// Parse clamscan/clamdscan stdout into deduped findings
/// (`parseClamAvCliFindings`). Accepts CRLF and LF line endings.
#[must_use]
pub fn parse_clam_av_cli_findings(output: &str) -> Vec<NormalizedFinding> {
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in output.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(name) = clam_av_signature_from_line(line)
            && seen.insert(name.to_owned())
        {
            names.push(name.to_owned());
        }
    }
    names.iter().map(|name| clam_av_finding(name.as_str())).collect()
}

/// ClamAV scanner plugin (`clamavScanner`) — the only content scanner that
/// consumes the lazy byte source rather than a path in REST mode.
#[derive(Debug, Default)]
pub struct ClamavScanner;

#[async_trait]
impl ScannerPlugin for ClamavScanner {
    fn id(&self) -> &'static str {
        "clamav"
    }

    fn display_name(&self) -> &'static str {
        "ClamAV"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Content,
            finding_types: &[FindingType::Malware],
            network: false,
        }
    }

    fn version(&self) -> &'static str {
        "clamav"
    }

    fn config_from_env(
        &self,
        env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        // Per-scanner env reads mirror the TS plugin contract exactly.
        let image =
            std::env::var("CLAMAV_IMAGE").unwrap_or_else(|_| DEFAULT_CLAMAV_IMAGE.to_owned());
        assert_digest_pinned_image(
            &image,
            "CLAMAV_IMAGE",
            env.scanner.cli_runtime,
            env.is_production(),
        )?;
        let rest_url = strip_trailing_slashes(std::env::var("CLAMAV_REST_URL").ok().as_deref())
            .filter(|url| !url.is_empty())
            .map(ToOwned::to_owned);
        Ok(Some(Arc::new(ClamavConfig { image, rest_url })))
    }

    fn available(&self, cfg: &dyn Any, opts: &scanner::RuntimeOptions) -> bool {
        cfg.downcast_ref::<ClamavConfig>().is_some_and(|config| config.rest_url.is_some())
            || scanner_cli_available(&["clamdscan", "clamscan"], opts)
    }

    fn requires_external_runtime(&self, cfg: &dyn Any) -> bool {
        cfg.downcast_ref::<ClamavConfig>().is_some_and(|config| config.rest_url.is_some())
    }

    fn implements_entry_point(&self) -> bool {
        true
    }

    // Manually desugared (`#[async_trait]` form): the `&dyn Any` config is
    // downcast BEFORE the boxed future is built, because a generator that
    // captures `cfg` across its `.await`s is not `Send`.
    #[allow(clippy::type_complexity)]
    fn scan_content<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        cfg: &'life1 dyn Any,
        target: &'life2 ContentScanTarget,
        ctx: &'life3 RunCtx,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<NormalizedFinding>, ScanError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        let (rest_url, image) = match cfg.downcast_ref::<ClamavConfig>() {
            Some(config) => (config.rest_url.clone(), config.image.clone()),
            None => {
                return Box::pin(async {
                    Err(ScanError::config("clamav config was not resolved"))
                });
            }
        };
        Box::pin(async move {
            if let Some(rest_url) = rest_url {
                let bytes = target.bytes().await.map_err(ScanError::runtime)?;
                let client =
                    reqwest::Client::builder().timeout(ctx.options.timeout).build().map_err(
                        |e| ScanError::runtime(format!("clamav REST client build failed: {e}")),
                    )?;
                let response = client
                    .post(rest_url)
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(bytes)
                    .send()
                    .await
                    .map_err(|e| ScanError::runtime(format!("clamav REST request failed: {e}")))?;
                if !response.status().is_success() {
                    return Err(ScanError::runtime(format!(
                        "clamav REST returned {}",
                        response.status().as_u16()
                    )));
                }
                let data: serde_json::Value = response.json().await.map_err(|e| {
                    ScanError::runtime(format!("clamav REST JSON decode failed: {e}"))
                })?;
                return Ok(parse_clam_av_rest_findings(&data));
            }

            let resolved_target = target.path.to_string_lossy().into_owned();
            let mut input =
                RunScannerCliInput::new((*ctx.options).clone(), image, resolved_target.as_str());
            input.args = vec!["--no-summary".to_owned(), resolved_target.clone()];
            input.allowed_exit_codes = vec![0, 1];
            input.docker_entry_point = Some("clamscan".to_owned());
            input.host_bins = vec!["clamdscan".to_owned(), "clamscan".to_owned()];
            run_cli_scanner("clamav", &input, |text| Ok(parse_clam_av_cli_findings(text)), false)
                .await
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn malware(vuln_id: &str, title: String) -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Malware,
            vuln_id: Some(vuln_id.to_owned()),
            aliases: None,
            purl: None,
            package_name: None,
            package_version: None,
            severity: Severity::Critical,
            cvss_score: None,
            fixed_version: None,
            title: Some(title),
            description: None,
            data: None,
        }
    }

    // ---- REST parser ----

    #[test]
    fn maps_clamav_rest_responses() {
        assert_eq!(
            parse_clam_av_rest_findings(&serde_json::json!({
                "infected": true, "viruses": ["Eicar-Test-Signature"]
            })),
            vec![malware(
                "CLAMAV:Eicar-Test-Signature",
                "ClamAV detected Eicar-Test-Signature".to_owned()
            )]
        );
    }

    #[test]
    fn extracts_named_findings_from_object_entries_deduping_by_name() {
        let findings = parse_clam_av_rest_findings(&serde_json::json!({
            "matches": [
                {"name": "Win.Test.A"},
                {"signature": "Unix.Test.B"},
                {"virus": "Win.Test.A"},
            ],
            "found": [{"irrelevant": true}, "Eicar-Test-Signature"],
        }));
        assert_eq!(
            findings.iter().map(|f| f.vuln_id.as_deref()).collect::<Vec<_>>(),
            vec![
                Some("CLAMAV:Win.Test.A"),
                Some("CLAMAV:Unix.Test.B"),
                Some("CLAMAV:Eicar-Test-Signature")
            ]
        );
    }

    #[test]
    fn falls_back_to_generic_malware_when_only_infected_is_set() {
        assert_eq!(
            parse_clam_av_rest_findings(&serde_json::json!({"infected": true})),
            vec![malware("CLAMAV-DETECTED", "ClamAV detected malware".to_owned())]
        );
    }

    #[test]
    fn reads_top_level_signature_virus_or_name_fields() {
        let by_virus =
            parse_clam_av_rest_findings(&serde_json::json!({"virus": "Top.Level.Virus"}));
        assert_eq!(by_virus[0].vuln_id.as_deref(), Some("CLAMAV:Top.Level.Virus"));
        let by_signature =
            parse_clam_av_rest_findings(&serde_json::json!({"signature": "Sig.One"}));
        assert_eq!(by_signature[0].vuln_id.as_deref(), Some("CLAMAV:Sig.One"));
        let by_name = parse_clam_av_rest_findings(&serde_json::json!({"name": "Named.Virus"}));
        assert_eq!(by_name[0].vuln_id.as_deref(), Some("CLAMAV:Named.Virus"));
    }

    #[test]
    fn returns_no_findings_for_clean_or_unparseable_responses() {
        assert!(parse_clam_av_rest_findings(&serde_json::json!({"infected": false})).is_empty());
        // Non-object shapes degrade to no findings rather than erroring.
        assert!(parse_clam_av_rest_findings(&serde_json::json!("not an object")).is_empty());
        assert!(parse_clam_av_rest_findings(&serde_json::json!(null)).is_empty());
    }

    // ---- CLI parser ----

    #[test]
    fn parses_found_lines_and_dedupes_repeats() {
        let output = [
            "/scan/blob: Eicar-Test-Signature FOUND",
            "/scan/other: Win.Test.C FOUND",
            "/scan/dup: Eicar-Test-Signature FOUND",
            "/scan/clean: OK",
        ]
        .join("\n");
        assert_eq!(
            parse_clam_av_cli_findings(&output)
                .iter()
                .map(|f| f.vuln_id.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("CLAMAV:Eicar-Test-Signature"), Some("CLAMAV:Win.Test.C")]
        );
        assert!(parse_clam_av_cli_findings("nothing here").is_empty());
    }

    #[test]
    fn parses_signatures_with_internal_spaces_and_extra_whitespace() {
        let output = ["/scan/blob:  My Sig Name   FOUND  ", "/scan/tabbed:\tWin.Tabbed.Sig\tFOUND"]
            .join("\r\n");
        assert_eq!(
            parse_clam_av_cli_findings(&output)
                .iter()
                .map(|f| f.vuln_id.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("CLAMAV:My Sig Name"), Some("CLAMAV:Win.Tabbed.Sig")]
        );
    }

    #[test]
    fn ignores_lines_without_a_colon_delimited_found_signature() {
        // Whitespace-heavy lines that do NOT match `<path>: <sig> FOUND` —
        // the CodeQL ReDoS-probe inputs from the TS tests.
        let adversarial = format!(": {}", " ".repeat(64));
        assert!(parse_clam_av_cli_findings(&adversarial).is_empty());
        assert!(parse_clam_av_cli_findings("no colon here FOUND").is_empty());
        assert!(parse_clam_av_cli_findings("/scan: sig FOUND extra").is_empty());
        assert!(parse_clam_av_cli_findings("").is_empty());
        assert!(parse_clam_av_cli_findings("FOUND").is_empty());
    }

    #[test]
    fn degenerate_whitespace_segment_takes_the_second_to_last_char() {
        // `/s:` + three spaces + `FOUND`: the lazy capture yields the char at
        // foundStart-2 — a single space (TS parity).
        assert_eq!(clam_av_signature_from_line("/s:   FOUND"), Some(" "));
        // Only one separating space has no second-to-last char.
        assert_eq!(clam_av_signature_from_line("/s: FOUND"), None);
    }

    #[test]
    fn unicode_whitespace_terminates_signatures() {
        assert_eq!(
            clam_av_signature_from_line("/p\u{00A0}: \u{3000}Sig\u{2003}\u{2002}FOUND"),
            Some("Sig")
        );
    }

    // ---- plugin wiring ----

    #[test]
    fn availability_follows_rest_url_or_cli_runtime() {
        let options = scanner::RuntimeOptions::new(config::ScannerCliRuntime::Disabled);
        let disabled = ClamavConfig { image: DEFAULT_CLAMAV_IMAGE.to_owned(), rest_url: None };
        assert!(!ClamavScanner.available(&disabled, &options));
        assert!(!ClamavScanner.requires_external_runtime(&disabled));

        let with_rest = ClamavConfig {
            image: DEFAULT_CLAMAV_IMAGE.to_owned(),
            rest_url: Some("http://clamav:3310/scan".to_owned()),
        };
        // A configured REST endpoint stays available even with the CLI runtime off.
        assert!(ClamavScanner.available(&with_rest, &options));
        assert!(ClamavScanner.requires_external_runtime(&with_rest));
    }

    #[test]
    fn rejects_an_unpinned_image_under_the_production_docker_runtime() {
        let err = scanner::assert_digest_pinned_image(
            "clamav/clamav:latest",
            "CLAMAV_IMAGE",
            config::ScannerCliRuntime::Docker,
            true,
        )
        .expect_err("unpinned override must be rejected");
        assert!(err.to_string().contains("CLAMAV_IMAGE must be pinned"), "{err}");
    }

    #[tokio::test]
    async fn surfaces_non_2xx_rest_responses_as_errors() {
        let app = axum::Router::new().route(
            "/scan",
            axum::routing::post(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/scan", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = ClamavConfig { image: DEFAULT_CLAMAV_IMAGE.to_owned(), rest_url: Some(url) };
        let ctx = RunCtx::new(Arc::new(scanner::RuntimeOptions::new(
            config::ScannerCliRuntime::Disabled,
        )));
        let target = ContentScanTarget::from_bytes("/tmp/blob".to_owned(), b"payload".to_vec());
        let err =
            ClamavScanner.scan_content(&config, &target, &ctx).await.expect_err("500 must surface");
        assert!(err.to_string().contains("clamav REST returned 500"), "{err}");
    }

    #[tokio::test]
    async fn posts_artifact_bytes_to_the_rest_endpoint_and_maps_the_response() {
        type Shared<T> = Arc<std::sync::Mutex<T>>;
        let seen_body: Shared<Vec<u8>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let content_type_seen: Shared<bool> = Arc::new(std::sync::Mutex::new(false));

        let body_log = Arc::clone(&seen_body);
        let ct_log = Arc::clone(&content_type_seen);
        let app = axum::Router::new().route(
            "/scan",
            axum::routing::post(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let body_log = Arc::clone(&body_log);
                let ct_log = Arc::clone(&ct_log);
                async move {
                    *ct_log.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = headers
                        .get(axum::http::header::CONTENT_TYPE)
                        .is_some_and(|value| value == "application/octet-stream");
                    *body_log.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        body.to_vec();
                    axum::Json(serde_json::json!({"infected": true, "signature": "Rest-Malware"}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/scan", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = ClamavConfig { image: DEFAULT_CLAMAV_IMAGE.to_owned(), rest_url: Some(url) };
        let ctx = RunCtx::new(Arc::new(scanner::RuntimeOptions::new(
            config::ScannerCliRuntime::Disabled,
        )));
        let bytes = b"payload".to_vec();
        let target = ContentScanTarget::from_bytes("/tmp/blob".to_owned(), bytes.clone());
        let findings =
            ClamavScanner.scan_content(&config, &target, &ctx).await.expect("REST scan succeeds");

        assert_eq!(
            findings,
            vec![malware("CLAMAV:Rest-Malware", "ClamAV detected Rest-Malware".to_owned())]
        );
        assert_eq!(*seen_body.lock().unwrap_or_else(std::sync::PoisonError::into_inner), bytes);
        assert!(*content_type_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    }
}
