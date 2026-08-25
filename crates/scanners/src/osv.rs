//! OSV.dev batch dependency vulnerability lookup — port of
//! `packages/scanner-osv/src` (`osv.ts` + plugin).
//!
//! Network-bound and fail-open: a total OSV outage is returned as an error
//! alongside empty findings so callers can surface it without gating the scan.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hooti_core::{AsyncLimiter, strip_trailing_slashes};
use scan_core::{FindingType, NormalizedFinding, Severity, normalize_severity};
use scanner::{
    DependencyScanTarget, InputKind, RunCtx, ScanError, ScannerCapabilities, ScannerPlugin,
};

const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";
const OSV_DETAIL_CONCURRENCY: usize = 8;
const TRUTHY: [&str; 5] = ["1", "true", "yes", "on", "y"];

/// Plugin config resolved from the environment (`OsvConfig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsvConfig {
    /// OSV API base URL (`OSV_API_URL`, default `https://api.osv.dev`).
    pub api_url: String,
    /// OSV reaches osv.dev over the network, so it is opt-in via `SCANNER_OSV`.
    pub enabled: bool,
}

/// Pure config resolution (`configFromEnv`) over explicit env lookups so both
/// the plugin and tests share one code path.
#[must_use]
pub fn resolve_osv_config(api_url_env: Option<&str>, scanner_osv_env: Option<&str>) -> OsvConfig {
    OsvConfig {
        api_url: strip_trailing_slashes(api_url_env)
            .filter(|url| !url.is_empty())
            .unwrap_or(DEFAULT_OSV_API_URL)
            .to_owned(),
        enabled: scanner_osv_env
            .map(|raw| TRUTHY.contains(&raw.trim().to_lowercase().as_str()))
            .unwrap_or(false),
    }
}

/// Result of an OSV dependency lookup (`OsvScanResult`). `error` is set when
/// the lookup could not be completed (network/timeout/non-2xx); callers stay
/// fail-open by treating empty `findings` as "no vulns" but should surface
/// `error` so a total OSV outage is not silently indistinguishable from a
/// clean result.
#[derive(Debug)]
pub struct OsvScanResult {
    pub findings: Vec<NormalizedFinding>,
    pub error: Option<hooti_core::BoxError>,
}

/// Map a numeric CVSS score to the canonical severity scale (`cvssScoreToSeverity`).
#[must_use]
pub fn cvss_score_to_severity(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Negligible
    }
}

/// `Math.ceil(value * 10) / 10` — numerically identical to the TS helper.
#[must_use]
pub fn round_up1(value: f64) -> f64 {
    (value * 10.0).ceil() / 10.0
}

/// Split a CVSS vector into metric pairs, gated on the version prefix
/// (`parseCvssV3`/`parseCvssV2` shared shape).
fn cvss_metrics<'a>(vector: &'a str, version_prefix: &str) -> Option<Vec<(&'a str, &'a str)>> {
    let parts: Vec<&str> = vector.split('/').collect();
    if parts.len() < 2 || !parts[0].starts_with(version_prefix) {
        return None;
    }
    Some(
        parts[1..]
            .iter()
            .filter_map(|part| part.split_once(':'))
            .filter(|(key, value)| !key.is_empty() && !value.is_empty())
            .collect(),
    )
}

/// Full CVSS v3.x base-score computation — numerically-exact port of
/// `parseCvssV3` from `osv.ts`.
#[must_use]
pub fn parse_cvss_v3(vector: &str) -> Option<f64> {
    let metrics: HashMap<&str, &str> = cvss_metrics(vector, "CVSS:3")?.into_iter().collect();
    const AV: [(&str, f64); 4] = [("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)];
    const AC: [(&str, f64); 2] = [("L", 0.77), ("H", 0.44)];
    const PR_UNCHANGED: [(&str, f64); 3] = [("N", 0.85), ("L", 0.62), ("H", 0.27)];
    const PR_CHANGED: [(&str, f64); 3] = [("N", 0.85), ("L", 0.68), ("H", 0.5)];
    const UI: [(&str, f64); 2] = [("N", 0.85), ("R", 0.62)];
    const CIA: [(&str, f64); 3] = [("H", 0.56), ("L", 0.22), ("N", 0.0)];

    let lookup =
        |table: &[(&str, f64)], key: &str| table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);

    let av = lookup(&AV, metrics.get("AV")?)?;
    let ac = lookup(&AC, metrics.get("AC")?)?;
    let scope = metrics.get("S").copied().unwrap_or("U");
    let pr_unchanged = lookup(&PR_UNCHANGED, metrics.get("PR")?)?;
    let pr_changed = lookup(&PR_CHANGED, metrics.get("PR")?)?;
    let ui = lookup(&UI, metrics.get("UI")?)?;
    let c = lookup(&CIA, metrics.get("C")?)?;
    let i = lookup(&CIA, metrics.get("I")?)?;
    let a = lookup(&CIA, metrics.get("A")?)?;

    // Operation order mirrors the TS source exactly (f64 parity matters).
    let pr = if scope == "C" { pr_changed } else { pr_unchanged };
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope == "U" {
        6.42 * iss
    } else {
        7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02).max(0.0)).powf(15.0)
    };
    let exploitability = 8.22 * av * ac * pr * ui;

    if impact <= 0.0 {
        return Some(0.0);
    }

    let base =
        if scope == "U" { impact + exploitability } else { 1.08 * (impact + exploitability) };
    Some(round_up1(base.min(10.0)))
}

/// Full CVSS v2 base-score computation — numerically-exact port of
/// `parseCvssV2` from `osv.ts`.
#[must_use]
pub fn parse_cvss_v2(vector: &str) -> Option<f64> {
    let metrics: HashMap<&str, &str> = cvss_metrics(vector, "CVSS:2")?.into_iter().collect();
    const AV: [(&str, f64); 3] = [("L", 0.395), ("A", 0.646), ("N", 1.0)];
    const AC: [(&str, f64); 3] = [("H", 0.35), ("M", 0.61), ("L", 0.71)];
    const AU: [(&str, f64); 3] = [("M", 0.45), ("S", 0.56), ("N", 0.704)];
    const CIA: [(&str, f64); 3] = [("N", 0.0), ("P", 0.275), ("C", 0.66)];

    let lookup =
        |table: &[(&str, f64)], key: &str| table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);

    let av = lookup(&AV, metrics.get("AV")?)?;
    let ac = lookup(&AC, metrics.get("AC")?)?;
    let au = lookup(&AU, metrics.get("Au")?)?;
    let c = lookup(&CIA, metrics.get("C")?)?;
    let i = lookup(&CIA, metrics.get("I")?)?;
    let a = lookup(&CIA, metrics.get("A")?)?;

    let impact = 10.41 * (1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a));
    let exploitability = 20.0 * av * ac * au;
    let f_impact = if impact == 0.0 { 0.0 } else { 1.176 };
    Some(round_up1((0.6 * impact + 0.4 * exploitability - 1.5) * f_impact))
}

/// A severity entry from an OSV vulnerability detail (`type`/`score` pair):
/// a CVSS vector yields `(score, derived severity)`; anything else is rejected.
fn try_parse_cvss_entry(entry_type: Option<&str>, score: Option<&str>) -> Option<(f64, Severity)> {
    let score = score?;
    if entry_type.is_some_and(|t| t.starts_with("CVSS")) {
        let numeric = if score.starts_with("CVSS:3") {
            parse_cvss_v3(score)
        } else if score.starts_with("CVSS:2") {
            parse_cvss_v2(score)
        } else {
            None
        };
        if let Some(numeric) = numeric {
            return Some((numeric, cvss_score_to_severity(numeric)));
        }
    }
    None
}

/// Strip common semver range prefixes (`stripRange`).
#[must_use]
fn strip_range(version: &str) -> String {
    version.trim_start_matches(['^', '~', '>', '<', '=', ' ']).trim().to_owned()
}

fn non_empty_string(value: &serde_json::Value) -> Option<String> {
    scan_core::as_string(value).map(ToOwned::to_owned)
}

/// Percent-encode a vuln id for the detail path (`encodeURIComponent`).
fn urlencode(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for byte in id.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

type SeverityCache = Arc<std::sync::Mutex<HashMap<String, (Severity, Option<f64>)>>>;

/// Fetch one vulnerability's detail and derive `(severity, cvssScore)`
/// (`resolveSeverity`). Any failure keeps the TS default: `high`.
async fn fetch_severity(
    client: &reqwest::Client,
    api_url: &str,
    id: &str,
) -> (Severity, Option<f64>) {
    const DEFAULT: (Severity, Option<f64>) = (Severity::High, None);
    let detail = match client.get(format!("{api_url}/v1/vulns/{}", urlencode(id))).send().await {
        Ok(detail) => detail,
        Err(_) => return DEFAULT,
    };
    if !detail.status().is_success() {
        return DEFAULT;
    }
    let Ok(vuln) = detail.json::<serde_json::Value>().await else { return DEFAULT };

    let database_specific_severity = vuln
        .get("database_specific")
        .and_then(|specific| specific.get("severity"))
        .and_then(scan_core::as_string);
    let mut severity = normalize_severity(database_specific_severity.unwrap_or_default());

    let empty_vec = Vec::new();
    let severities =
        vuln.get("severity").and_then(serde_json::Value::as_array).unwrap_or(&empty_vec);
    let mut cvss_score: Option<f64> = None;
    // Entries are applied in order: a later CVSS vector overrides both fields,
    // while a later plain label overrides only the severity (TS loop parity).
    for item in severities {
        let entry_type = item.get("type").and_then(scan_core::as_string);
        let score = item.get("score").and_then(scan_core::as_string);
        if let Some((numeric, derived)) = try_parse_cvss_entry(entry_type, score) {
            severity = derived;
            cvss_score = Some(numeric);
        } else {
            let parsed = normalize_severity(score.unwrap_or_default());
            if parsed != Severity::Unknown {
                severity = parsed;
            }
        }
    }
    (severity, cvss_score)
}

/// Optional OSV.dev batch dependency vuln lookup (`osvScanDependencies`). Fail-open:
/// returns empty findings plus the error when the lookup cannot be completed.
pub async fn osv_scan_dependencies(
    ecosystem: &str,
    deps: &BTreeMap<String, String>,
    api_url: &str,
    timeout: Duration,
) -> OsvScanResult {
    let entries: Vec<(&String, &String)> = deps.iter().collect();
    if entries.is_empty() {
        return OsvScanResult { findings: Vec::new(), error: None };
    }
    match run_lookup(ecosystem, &entries, api_url, timeout).await {
        Ok(findings) => OsvScanResult { findings, error: None },
        Err(error) => OsvScanResult { findings: Vec::new(), error: Some(error) },
    }
}

async fn run_lookup(
    ecosystem: &str,
    entries: &[(&String, &String)],
    api_url: &str,
    timeout: Duration,
) -> Result<Vec<NormalizedFinding>, hooti_core::BoxError> {
    // The request timeout rides on the client, covering every call made through
    // it (TS used a per-request AbortSignal.timeout to the same effect).
    let client =
        reqwest::Client::builder().timeout(timeout).build().map_err(hooti_core::as_error)?;

    let queries: Vec<serde_json::Value> = entries
        .iter()
        .map(|(name, version)| {
            serde_json::json!({
                "package": { "ecosystem": ecosystem, "name": name },
                "version": strip_range(version),
            })
        })
        .collect();
    let response = client
        .post(format!("{api_url}/v1/querybatch"))
        .json(&serde_json::json!({ "queries": queries }))
        .send()
        .await
        .map_err(hooti_core::as_error)?;
    if !response.status().is_success() {
        return Err(hooti_core::BoxError::from(format!(
            "OSV querybatch failed: {}",
            response.status().as_u16()
        )));
    }
    let data: serde_json::Value = response.json().await.map_err(hooti_core::as_error)?;

    // Tolerant walk (zod looseObject parity): missing/mismatched shapes degrade
    // to empty collections, never panic.
    let empty_vec = Vec::new();
    let results = data.get("results").and_then(serde_json::Value::as_array).unwrap_or(&empty_vec);

    let vulns_of = |result: &serde_json::Value| -> Vec<String> {
        result
            .get("vulns")
            .and_then(serde_json::Value::as_array)
            .map(|vulns| {
                vulns.iter().filter_map(|vuln| vuln.get("id").and_then(non_empty_string)).collect()
            })
            .unwrap_or_default()
    };

    // Deduped vuln ids in first-seen order across all batch results.
    let mut vuln_ids: Vec<String> = Vec::new();
    for result in results {
        for id in vulns_of(result) {
            if !vuln_ids.contains(&id) {
                vuln_ids.push(id);
            }
        }
    }

    // Resolve severities concurrently (TS mapWithConcurrency, concurrency 8):
    // every id gets a task, the core limiter holds in-flight requests at 8.
    let severity_cache: SeverityCache = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let limiter = AsyncLimiter::try_new(OSV_DETAIL_CONCURRENCY).map_err(hooti_core::as_error)?;
    let api_url_owned = api_url.to_owned();
    let tasks: Vec<_> = vuln_ids
        .iter()
        .cloned()
        .map(|id| {
            let client = client.clone();
            let cache = Arc::clone(&severity_cache);
            let limiter = limiter.clone();
            let api_url = api_url_owned.clone();
            tokio::spawn(async move {
                let resolved = limiter.run(|| fetch_severity(&client, &api_url, &id)).await;
                cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(id, resolved);
            })
        })
        .collect();
    for task in tasks {
        // Detail lookups never fail the scan (fetch_severity defaults high);
        // a panicked/aborted task resolves to the same default below.
        let _ = task.await;
    }

    // Second pass builds findings in batch-result order.
    let mut out = Vec::new();
    for (result, (name, version)) in results.iter().zip(entries.iter()) {
        let package_version = strip_range(version);
        for id in vulns_of(result) {
            let cached = severity_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&id)
                .copied();
            let (severity, cvss_score) = cached.unwrap_or((Severity::High, None));
            out.push(NormalizedFinding {
                r#type: FindingType::Vuln,
                vuln_id: Some(id),
                aliases: None,
                purl: Some(format!("pkg:{}/{name}@{package_version}", ecosystem.to_lowercase())),
                package_name: Some((*name).clone()),
                package_version: Some(package_version.clone()),
                severity,
                cvss_score,
                fixed_version: None,
                title: None,
                description: None,
                data: None,
            });
        }
    }
    Ok(out)
}

/// OSV.dev scanner plugin (`osvScanner`).
#[derive(Debug, Default)]
pub struct OsvScanner;

#[async_trait]
impl ScannerPlugin for OsvScanner {
    fn id(&self) -> &'static str {
        "osv"
    }

    fn display_name(&self) -> &'static str {
        "OSV.dev"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Dependencies,
            finding_types: &[FindingType::Vuln],
            network: true,
        }
    }

    fn version(&self) -> &'static str {
        "osv"
    }

    fn config_from_env(
        &self,
        _env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        // Per-scanner env vars live outside the validated Env schema (TS reads
        // its env map directly here), mirroring that contract exactly.
        Ok(Some(Arc::new(resolve_osv_config(
            std::env::var("OSV_API_URL").ok().as_deref(),
            std::env::var("SCANNER_OSV").ok().as_deref(),
        ))))
    }

    fn available(&self, cfg: &dyn Any, _opts: &scanner::RuntimeOptions) -> bool {
        cfg.downcast_ref::<OsvConfig>().is_some_and(|config| config.enabled)
    }

    fn implements_entry_point(&self) -> bool {
        true
    }

    // Manually desugared (`#[async_trait]` form): the `&dyn Any` config is
    // downcast BEFORE the boxed future is built, because a generator that
    // captures `cfg` across its `.await`s is not `Send`.
    #[allow(clippy::type_complexity)]
    fn scan_dependencies<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        cfg: &'life1 dyn Any,
        target: &'life2 DependencyScanTarget,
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
        if target.ecosystem.is_empty() {
            return Box::pin(async { Ok(Vec::new()) });
        }
        let api_url = match cfg.downcast_ref::<OsvConfig>() {
            Some(config) => config.api_url.clone(),
            None => {
                return Box::pin(async { Err(ScanError::config("osv config was not resolved")) });
            }
        };
        Box::pin(async move {
            let result = osv_scan_dependencies(
                &target.ecosystem,
                &target.deps,
                &api_url,
                ctx.options.timeout,
            )
            .await;
            // Fail-open but observable: surface a total outage as a fan-out
            // error (empty findings) so the worker can log it, without gating
            // the scan.
            match result.error {
                Some(error) => Err(ScanError::runtime(error)),
                None => Ok(result.findings),
            }
        })
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Minimal OSV API double: an axum app recording querybatch hits and
    /// serving canned detail responses on an ephemeral localhost port.
    struct FakeOsv {
        url: String,
        requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    }

    #[derive(Clone, Default)]
    struct FakeState {
        batch: serde_json::Value,
        details: Arc<Vec<(String, serde_json::Value)>>,
        fail_detail: bool,
    }

    impl FakeOsv {
        async fn spawn(state: FakeState) -> Self {
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let request_log = Arc::clone(&requests);

            let app = axum::Router::new()
                .route(
                    "/v1/querybatch",
                    axum::routing::post(move || {
                        let request_log = Arc::clone(&request_log);
                        async move {
                            request_log
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(serde_json::json!({"kind": "batch"}));
                            axum::Json(state.batch.clone())
                        }
                    }),
                )
                .route(
                    "/v1/vulns/{id}",
                    axum::routing::get(
                        move |axum::extract::Path(id): axum::extract::Path<String>| {
                            let details = state.details.clone();
                            async move {
                                if state.fail_detail {
                                    return (
                                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                        axum::Json(serde_json::json!(null)),
                                    );
                                }
                                match details.iter().find(|(known, _)| known == &id) {
                                    Some((_, payload)) => {
                                        (axum::http::StatusCode::OK, axum::Json(payload.clone()))
                                    }
                                    None => (
                                        axum::http::StatusCode::NOT_FOUND,
                                        axum::Json(serde_json::json!(null)),
                                    ),
                                }
                            }
                        },
                    ),
                );

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind localhost");
            let url = format!("http://{}", listener.local_addr().expect("local addr"));
            tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
            Self { url, requests }
        }
    }

    fn expected_finding(
        vuln_id: &str,
        severity: Severity,
        cvss: Option<f64>,
        name: &str,
        version: &str,
    ) -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: Some(vuln_id.to_owned()),
            aliases: None,
            purl: Some(format!("pkg:npm/{name}@{version}")),
            package_name: Some(name.to_owned()),
            package_version: Some(version.to_owned()),
            severity,
            cvss_score: cvss,
            fixed_version: None,
            title: None,
            description: None,
            data: None,
        }
    }

    async fn run(osv: &FakeOsv, deps: &[(&str, &str)]) -> OsvScanResult {
        osv_scan_dependencies(
            "npm",
            &deps.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            &osv.url,
            Duration::from_secs(5),
        )
        .await
    }

    #[tokio::test]
    async fn maps_batch_matches_and_strips_range_prefixes() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({
                "results": [
                    {"vulns": [{"id": "GHSA-123"}, {"id": 123}, null]},
                    {"vulns": []},
                ],
            }),
            details: Arc::new(vec![(
                "GHSA-123".to_owned(),
                serde_json::json!({"database_specific": {"severity": "critical"}}),
            )]),
            ..FakeState::default()
        })
        .await;

        let result = run(&osv, &[("vulnerable", "^1.2.3"), ("safe", ">=2.0.0")]).await;
        assert!(result.error.is_none());
        assert_eq!(
            result.findings,
            vec![expected_finding("GHSA-123", Severity::Critical, None, "safe", "2.0.0")]
        );
        assert_eq!(osv.requests.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len(), 1);
    }

    #[tokio::test]
    async fn resolves_vulnerability_severities_per_result_order() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({
                "results": [{"vulns": [{"id": "GHSA-123"}]}, {"vulns": [{"id": "GHSA-456"}]}],
            }),
            details: Arc::new(vec![
                (
                    "GHSA-123".to_owned(),
                    serde_json::json!({"database_specific": {"severity": "critical"}}),
                ),
                (
                    "GHSA-456".to_owned(),
                    serde_json::json!({"database_specific": {"severity": "medium"}}),
                ),
            ]),
            ..FakeState::default()
        })
        .await;

        let result = run(&osv, &[("first", "1.0.0"), ("second", "2.0.0")]).await;
        assert!(result.error.is_none());
        assert_eq!(
            result.findings.iter().map(|f| (f.vuln_id.as_deref(), f.severity)).collect::<Vec<_>>(),
            vec![(Some("GHSA-123"), Severity::Critical), (Some("GHSA-456"), Severity::Medium)]
        );
    }

    #[tokio::test]
    async fn fails_open_with_error_when_the_lookup_cannot_complete() {
        // A closed port guarantees a connection failure → surfaced as an error.
        let result = osv_scan_dependencies(
            "npm",
            &[("a", "1.0.0")].iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            "http://127.0.0.1:9",
            Duration::from_millis(500),
        )
        .await;
        assert!(result.findings.is_empty());
        assert!(result.error.is_some());
    }

    #[tokio::test]
    async fn prefers_a_plain_cvss_label_over_database_specific() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({"results": [{"vulns": [{"id": "GHSA-cvss"}]}]}),
            details: Arc::new(vec![(
                "GHSA-cvss".to_owned(),
                serde_json::json!({
                    "database_specific": {"severity": "low"},
                    "severity": [{"score": "CRITICAL"}],
                }),
            )]),
            ..FakeState::default()
        })
        .await;
        let result = run(&osv, &[("pkg", "1.0.0")]).await;
        assert_eq!(
            result.findings.iter().map(|f| (f.vuln_id.as_deref(), f.severity)).collect::<Vec<_>>(),
            vec![(Some("GHSA-cvss"), Severity::Critical)]
        );
    }

    #[tokio::test]
    async fn derives_severity_and_cvss_from_v3_vectors() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({"results": [{"vulns": [{"id": "GHSA-cvss-v3"}]}]}),
            details: Arc::new(vec![(
                "GHSA-cvss-v3".to_owned(),
                serde_json::json!({
                    "database_specific": {"severity": "low"},
                    "severity": [{
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }],
                }),
            )]),
            ..FakeState::default()
        })
        .await;
        let result = run(&osv, &[("pkg", "^1.0.0")]).await;
        assert_eq!(
            result.findings,
            vec![expected_finding("GHSA-cvss-v3", Severity::Critical, Some(9.8), "pkg", "1.0.0")]
        );
    }

    #[tokio::test]
    async fn derives_severity_and_cvss_from_v2_vectors() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({"results": [{"vulns": [{"id": "GHSA-cvss-v2"}]}]}),
            details: Arc::new(vec![(
                "GHSA-cvss-v2".to_owned(),
                serde_json::json!({
                    "severity": [{
                        "type": "CVSS_V2",
                        "score": "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
                    }],
                }),
            )]),
            ..FakeState::default()
        })
        .await;
        let result = run(&osv, &[("pkg", "~2.0.0")]).await;
        assert_eq!(
            result.findings,
            vec![expected_finding("GHSA-cvss-v2", Severity::High, Some(7.5), "pkg", "2.0.0")]
        );
    }

    #[tokio::test]
    async fn defaults_to_high_when_the_detail_lookup_itself_fails() {
        let osv = FakeOsv::spawn(FakeState {
            batch: serde_json::json!({"results": [{"vulns": [{"id": "GHSA-nodetail"}]}]}),
            details: Arc::new(Vec::new()),
            fail_detail: true,
        })
        .await;
        let result = run(&osv, &[("pkg", "1.0.0")]).await;
        assert!(result.error.is_none(), "detail failure stays fail-open");
        assert_eq!(
            result.findings.iter().map(|f| (f.vuln_id.as_deref(), f.severity)).collect::<Vec<_>>(),
            vec![(Some("GHSA-nodetail"), Severity::High)]
        );
    }

    #[tokio::test]
    async fn makes_no_network_call_for_an_empty_dependency_set() {
        let osv = FakeOsv::spawn(FakeState::default()).await;
        let result = run(&osv, &[]).await;
        assert!(result.findings.is_empty());
        assert!(result.error.is_none());
        assert!(osv.requests.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty());
    }

    // ---- pure helpers ----

    #[test]
    fn round_up1_matches_ceil_times_ten_over_ten() {
        assert_eq!(round_up1(9.760_161_495), 9.8);
        assert_eq!(round_up1(7.484_643_748_5), 7.5);
        assert_eq!(round_up1(7.03), 7.1);
        assert_eq!(round_up1(0.0), 0.0);
    }

    #[test]
    fn cvss_v3_scores_match_published_values() {
        // The documented TS test-suite vectors.
        assert_eq!(parse_cvss_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        // Scope-changed variant clamps at 10.
        assert_eq!(parse_cvss_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        // Zero-impact vectors score zero.
        assert_eq!(parse_cvss_v3("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), Some(0.0));
        // Missing metrics or wrong prefix are rejected.
        assert_eq!(parse_cvss_v3("CVSS:3.1/AV:N"), None);
        assert_eq!(parse_cvss_v3("not-a-vector"), None);
    }

    #[test]
    fn cvss_v2_scores_match_published_values() {
        assert_eq!(parse_cvss_v2("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"), Some(7.5));
        assert_eq!(parse_cvss_v2("CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C"), Some(10.0));
        assert_eq!(parse_cvss_v2("CVSS:2.0/AV:L/AC:H/Au:N/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(parse_cvss_v2("CVSS:2.0/AV:N"), None);
        // The `Au` metric key keeps its lowercase `u`.
        // A zero-impact vector multiplies through fImpact=0 to a zero score.
        assert_eq!(parse_cvss_v2("CVSS:2.0/AV:A/AC:H/Au:M/C:N/I:N/A:N"), Some(0.0));
    }

    #[test]
    fn severity_thresholds_follow_the_scale() {
        assert_eq!(cvss_score_to_severity(9.8), Severity::Critical);
        assert_eq!(cvss_score_to_severity(9.0), Severity::Critical);
        assert_eq!(cvss_score_to_severity(8.9), Severity::High);
        assert_eq!(cvss_score_to_severity(7.0), Severity::High);
        assert_eq!(cvss_score_to_severity(6.9), Severity::Medium);
        assert_eq!(cvss_score_to_severity(4.0), Severity::Medium);
        assert_eq!(cvss_score_to_severity(3.9), Severity::Low);
        assert_eq!(cvss_score_to_severity(0.1), Severity::Low);
        assert_eq!(cvss_score_to_severity(0.0), Severity::Negligible);
    }

    #[test]
    fn config_resolution_matches_env_semantics() {
        let config = resolve_osv_config(Some("https://osv.test///"), Some("YES"));
        assert_eq!(config.api_url, "https://osv.test");
        assert!(config.enabled);
        let default = resolve_osv_config(None, None);
        assert_eq!(default.api_url, DEFAULT_OSV_API_URL);
        assert!(!default.enabled);
        assert!(!resolve_osv_config(None, Some("no")).enabled);
        assert!(resolve_osv_config(None, Some(" y ")).enabled);
    }

    #[tokio::test]
    async fn empty_ecosystem_short_circuits_without_a_network_call() {
        let scanner = OsvScanner;
        let env = config::Env::load_from([("SCANNER_ENABLED", "true")]).expect("fixture env");
        let cfg = scanner.config_from_env(&env).unwrap().expect("config present");
        let ctx = RunCtx::new(Arc::new(scanner::RuntimeOptions::default()));
        let target = DependencyScanTarget::new("", [] as [(&str, &str); 0], None::<&str>);
        let findings =
            scanner.scan_dependencies(cfg.as_ref(), &target, &ctx).await.expect("empty ecosystem");
        assert!(findings.is_empty());
    }
}
