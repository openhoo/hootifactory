//! Declarative route tables and the pattern matcher.
//!
//! Port of `routing/route-matcher.ts` + the route half of
//! `plugin/adapter.ts`. Patterns support `:param` (one segment, `[^/]+`) and
//! `:param+` (greedy rest, `.+?`); a trailing slash in the pattern is
//! optional; routes are tried in declared order and the first match wins.
//!
//! Captures are percent-DECODED after matching. A single-segment capture that
//! contains `/` *after* decoding (a `%2F` slipping through `[^/]+`) rejects
//! the whole match instead of being honoured (parity with TS `matchRoute`).
//!
//! §4.7 sketches `RouteMatch.entry` as `&'static RouteEntry`; this port keeps
//! entries as OWNED values instead (`Box::leak` is forbidden by project rule
//! rs-box-leak). `RouteEntry` is an immutable, `'static`-string value, so
//! cloning it preserves every observable property (stable handler ids, flags,
//! patterns) without process-lifetime growth.

use regex::Regex;

/// Declarative route flags consumed by the agnostic runtime, so it never has
/// to branch on module-specific handler-id strings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteFlags {
    /// Reading this route from a proxy repo should trigger an upstream
    /// refresh of `params[package_param]`.
    pub proxy_refresh_trigger: bool,
    /// This route returns module metadata mergeable across virtual members.
    pub metadata_mergeable: bool,
    /// This route serves a module service-index document from a virtual repo.
    pub service_index: bool,
    /// Search endpoint whose virtual dispatch fans out across members.
    pub searchable: bool,
    /// Serves immutable, content-addressed bytes (long-cacheable).
    pub immutable_content_addressed: bool,
    /// Names the route param carrying the package name (default `"pkg"`);
    /// read by proxy-refresh and virtual-metadata paths.
    pub package_param: Option<&'static str>,
}

impl RouteFlags {
    pub const fn none() -> Self {
        Self {
            proxy_refresh_trigger: false,
            metadata_mergeable: false,
            service_index: false,
            searchable: false,
            immutable_content_addressed: false,
            package_param: None,
        }
    }
}

/// A declarative route, relative to the repository's mount path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub method: http::Method,
    /// Supports `:param` (one segment) and `:param+` (greedy, may include
    /// slashes).
    pub pattern: &'static str,
    pub handler_id: &'static str,
    pub flags: RouteFlags,
}

impl RouteEntry {
    pub fn new(method: http::Method, pattern: &'static str, handler_id: &'static str) -> Self {
        Self { method, pattern, handler_id, flags: RouteFlags::none() }
    }

    pub fn with_flags(
        method: http::Method,
        pattern: &'static str,
        handler_id: &'static str,
        flags: RouteFlags,
    ) -> Self {
        Self { method, pattern, handler_id, flags }
    }

    /// The param name this route uses for the package identity, defaulting to
    /// `"pkg"` like the agnostic runtime (`packageParam ?? "pkg"`).
    pub fn package_param(&self) -> &'static str {
        self.flags.package_param.unwrap_or("pkg")
    }

    /// Convenience constructor for immutable content-addressed routes.
    pub fn immutable_content_addressed(
        method: http::Method,
        pattern: &'static str,
        handler_id: &'static str,
    ) -> Self {
        Self::with_flags(
            method,
            pattern,
            handler_id,
            RouteFlags { immutable_content_addressed: true, ..RouteFlags::none() },
        )
    }
}

/// One compiled parameter slot. `greedy = true` marks a `:param+` capture
/// that may span slashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRouteParam {
    pub name: String,
    pub greedy: bool,
}

// The pattern is a compile-time constant that cannot fail to parse; the
// expect documents the invariant rather than handling an impossible error.
#[allow(clippy::expect_used)]
fn never_matching_regex() -> Regex {
    // `[^\s\S]` matches no character; used only when a developer-declared
    // pattern fails to compile, which the grammar here makes impossible in
    // practice (all literals are escaped, groups are fixed).
    Regex::new(r"[^\s\S]").expect("static fallback regex")
}

fn escape_regex(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// A compiled route: the declaration plus its anchored matcher.
///
/// `entry` points into storage owned by the compiler (leaked once), so a
/// [`RouteMatch`] can carry the pinned `&'static RouteEntry`.
#[derive(Clone, Debug)]
pub struct CompiledRoute {
    pub entry: RouteEntry,
    pub regex: Regex,
    pub params: Vec<CompiledRouteParam>,
}

/// Compile one route pattern into an anchored regex.
///
/// - `:param`  → `([^/]+)` (single path segment)
/// - `:param+` → `(.+?)`   (lazy greedy rest, anchored by trailing literals)
/// - a trailing `/` in the pattern becomes optional (`/?`)
pub fn compile_route(entry: RouteEntry) -> CompiledRoute {
    let params = collect_params(entry.pattern);
    let mut out = entry
        .pattern
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if param_segment(seg).is_some() {
                if seg.ends_with('+') { "(.+?)".to_string() } else { "([^/]+)".to_string() }
            } else {
                escape_regex(seg)
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    // Optional trailing slash: replace the final "/" with "/?" exactly like
    // TS `body.replace(/\/$/, "/?")`.
    if out == "/" {
        out.push('?');
    } else if out.ends_with('/') {
        let cut = out.len() - 1;
        out.truncate(cut);
        out.push_str("/?");
    }
    let body = format!("^(?:{out})$");
    let regex = Regex::new(&body).unwrap_or_else(|_| never_matching_regex());
    CompiledRoute { entry, regex, params }
}

/// Compile a whole table; entries are tried in declaration order.
pub fn compile_routes(entries: Vec<RouteEntry>) -> Vec<CompiledRoute> {
    entries.into_iter().map(compile_route).collect()
}

fn param_segment(seg: &str) -> Option<(&str, bool)> {
    let rest = seg.strip_prefix(':')?;
    match rest.strip_suffix('+') {
        Some(name) => Some((name, true)),
        None => Some((rest, false)),
    }
}

fn collect_params(pattern: &str) -> Vec<CompiledRouteParam> {
    pattern
        .split('/')
        .filter_map(param_segment)
        .map(|(name, greedy)| CompiledRouteParam { name: name.to_string(), greedy })
        .collect()
}

/// `safeDecode`: decode `%XX` escapes like `decodeURIComponent`; on ANY
/// malformed escape or invalid UTF-8 result, return the raw input verbatim
/// instead of throwing.
pub fn safe_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return raw.to_string();
            }
            match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => out.push(hi * 16 + lo),
                _ => return raw.to_string(),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// A successful match: the pinned entry, decoded params in declaration order,
/// and the repo-relative path that matched.
#[derive(Clone, Debug)]
pub struct RouteMatch {
    /// Owned entry (see module docs: no lifetime leaks; `RouteEntry` is an
    /// immutable `'static`-string value).
    pub entry: RouteEntry,
    /// Decoded `(name, value)` pairs; duplicates resolve to the LAST value,
    /// mirroring JS object assignment in `matchRoute`.
    pub params: Vec<(String, String)>,
    /// The path relative to the repo mount that matched.
    pub path: String,
}

impl RouteMatch {
    /// Last-wins param lookup (JS object semantics).
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().rev().find_map(|(k, v)| (k == name).then_some(v.as_str()))
    }
}

/// First matching route for `(method, path)`. Routes are tried in declared
/// order; method mismatches and `%2F`-in-single-segment rejections fall
/// through to later routes.
pub fn match_route(
    routes: &[CompiledRoute],
    method: &http::Method,
    path: &str,
) -> Option<RouteMatch> {
    for c in routes {
        if c.entry.method != *method {
            continue;
        }
        let caps = match c.regex.captures(path) {
            Some(caps) => caps,
            None => continue,
        };
        let mut params = Vec::with_capacity(c.params.len());
        let mut rejected = false;
        for (i, p) in c.params.iter().enumerate() {
            // Group 0 is the whole match; groups are positional like TS m[i+1].
            let raw = caps.get(i + 1).map(|m| m.as_str()).unwrap_or("");
            let value = safe_decode(raw);
            // A single-segment `:param` matched `[^/]+` against the still-
            // encoded path, so a `%2F` slips through as one segment and then
            // decodes into an embedded slash — reject rather than honour it.
            // Greedy `:param+` legitimately spans slashes.
            if !p.greedy && value.contains('/') {
                rejected = true;
                break;
            }
            params.push((p.name.clone(), value));
        }
        if rejected {
            continue;
        }
        return Some(RouteMatch { entry: c.entry.clone(), params, path: path.to_string() });
    }
    None
}

/// HEAD requests transparently retry GET-declared routes (HTTP discards the
/// body anyway). Returns the matched entry — which may be the GET declaration;
/// callers keep the original request method for dispatch/logging.
pub fn match_route_with_head_fallback(
    routes: &[CompiledRoute],
    method: &http::Method,
    path: &str,
) -> Option<RouteMatch> {
    match match_route(routes, method, path) {
        Some(m) => Some(m),
        None if method == http::Method::HEAD => match_route(routes, &http::Method::GET, path),
        None => None,
    }
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;

    fn docker_routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/:name+/tags/list", "tagsList"),
            RouteEntry::new(http::Method::PUT, "/:name+/manifests/:reference", "putManifest"),
            RouteEntry::new(http::Method::GET, "/:name+/manifests/:reference", "getManifest"),
            RouteEntry::new(http::Method::HEAD, "/:name+/manifests/:reference", "headManifest"),
            RouteEntry::new(http::Method::POST, "/:name+/blobs/uploads", "startUpload"),
            RouteEntry::new(http::Method::PATCH, "/:name+/blobs/uploads/:uuid", "patchUpload"),
            RouteEntry::new(http::Method::PUT, "/:name+/blobs/uploads/:uuid", "putUpload"),
            RouteEntry::new(http::Method::GET, "/:name+/blobs/:digest", "getBlob"),
        ]
    }

    fn get(routes: &[CompiledRoute], path: &str) -> Option<RouteMatch> {
        match_route(routes, &http::Method::GET, path)
    }

    #[test]
    fn multi_segment_name_and_manifest_reference() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/library/ubuntu/manifests/latest").unwrap();
        assert_eq!(m.entry.handler_id, "getManifest");
        assert_eq!(m.param("name"), Some("library/ubuntu"));
        assert_eq!(m.param("reference"), Some("latest"));
        assert_eq!(m.path, "/library/ubuntu/manifests/latest");
    }

    #[test]
    fn single_segment_name_and_blob_digest() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/myimg/blobs/sha256:abcdef").unwrap();
        assert_eq!(m.entry.handler_id, "getBlob");
        assert_eq!(m.param("name"), Some("myimg"));
        assert_eq!(m.param("digest"), Some("sha256:abcdef"));
    }

    #[test]
    fn deep_image_name_and_start_upload() {
        let compiled = compile_routes(docker_routes());
        let m = match_route(&compiled, &http::Method::POST, "/a/b/c/blobs/uploads").unwrap();
        assert_eq!(m.entry.handler_id, "startUpload");
        assert_eq!(m.param("name"), Some("a/b/c"));
    }

    #[test]
    fn upload_chunk_with_uuid() {
        let compiled = compile_routes(docker_routes());
        let m = match_route(&compiled, &http::Method::PATCH, "/x/blobs/uploads/upload-uuid-123")
            .unwrap();
        assert_eq!(m.entry.handler_id, "patchUpload");
        assert_eq!(m.param("name"), Some("x"));
        assert_eq!(m.param("uuid"), Some("upload-uuid-123"));
    }

    #[test]
    fn blob_get_pattern_does_not_swallow_uploads_path() {
        // Two segments after /blobs/, so :digest ([^/]+) can't match.
        let compiled = compile_routes(docker_routes());
        assert!(get(&compiled, "/x/blobs/uploads/u").is_none());
    }

    #[test]
    fn tags_list() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/team/svc/api/tags/list").unwrap();
        assert_eq!(m.entry.handler_id, "tagsList");
        assert_eq!(m.param("name"), Some("team/svc/api"));
    }

    #[test]
    fn method_mismatch_yields_none() {
        let compiled = compile_routes(docker_routes());
        assert!(match_route(&compiled, &http::Method::DELETE, "/x/tags/list").is_none());
    }

    #[test]
    fn url_encoded_segment_is_decoded() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/%40scope%2Fpkg/manifests/1.0.0").unwrap();
        // Greedy :name+ legitimately spans the decoded slash.
        assert_eq!(m.param("name"), Some("@scope/pkg"));
    }

    #[test]
    fn rejects_percent2f_in_single_segment_reference() {
        let compiled = compile_routes(docker_routes());
        assert!(get(&compiled, "/lib/manifests/v1%2F..%2Fevil").is_none());
        assert!(get(&compiled, "/lib/manifests/v1%2f..%2fevil").is_none());
    }

    #[test]
    fn rejects_traversal_only_percent2f_payload() {
        let compiled = compile_routes(docker_routes());
        assert!(get(&compiled, "/lib/manifests/..%2F..%2Fother").is_none());
    }

    #[test]
    fn rejects_percent2f_in_single_segment_digest() {
        let compiled = compile_routes(docker_routes());
        assert!(get(&compiled, "/lib/blobs/sha256%2F..%2Fevil").is_none());
    }

    #[test]
    fn legitimate_single_segment_value_still_matches() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/lib/manifests/v1.0.0").unwrap();
        assert_eq!(m.entry.handler_id, "getManifest");
        assert_eq!(m.param("reference"), Some("v1.0.0"));
    }

    #[test]
    fn non_separator_encoded_char_decodes_within_one_segment() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/lib/manifests/v1%2B1").unwrap();
        assert_eq!(m.param("reference"), Some("v1+1"));
    }

    #[test]
    fn greedy_name_spans_encoded_slashes() {
        let compiled = compile_routes(docker_routes());
        let m = get(&compiled, "/%40scope%2Fpkg/manifests/latest").unwrap();
        assert_eq!(m.entry.handler_id, "getManifest");
        assert_eq!(m.param("name"), Some("@scope/pkg"));
        assert_eq!(m.param("reference"), Some("latest"));
    }

    #[test]
    fn malformed_percent_encoding_falls_back_to_raw_value() {
        // `%zz` is not valid percent-encoding; decodeURIComponent throws and
        // the matcher must fall back to the raw segment value.
        let routes = vec![
            RouteEntry::new(http::Method::GET, "/:name+/manifests/:reference", "getManifest"),
            RouteEntry::new(http::Method::GET, "/health/", "health"),
            RouteEntry::new(http::Method::GET, "/literal.path", "literal"),
        ];
        let compiled = compile_routes(routes);
        let m = get(&compiled, "/lib%zz/manifests/latest").unwrap();
        assert_eq!(m.entry.handler_id, "getManifest");
        assert_eq!(m.param("name"), Some("lib%zz"));
        assert_eq!(m.param("reference"), Some("latest"));
    }

    #[test]
    fn incomplete_escape_sequence_also_falls_back_raw() {
        assert_eq!(safe_decode("/a%2"), "/a%2");
        assert_eq!(safe_decode("%C3%A9"), "é");
        assert_eq!(safe_decode("%80"), "%80"); // orphan continuation byte
        assert_eq!(safe_decode("%2B"), "+"); // '+' is NOT a space here
    }

    #[test]
    fn compile_flags_greedy_and_single_segment_params() {
        let compiled = compile_route(RouteEntry::new(
            http::Method::GET,
            "/:name+/manifests/:reference",
            "getManifest",
        ));
        assert_eq!(
            compiled.params,
            vec![
                CompiledRouteParam { name: "name".into(), greedy: true },
                CompiledRouteParam { name: "reference".into(), greedy: false },
            ]
        );
        assert!(compiled.regex.is_match("/a/b/manifests/latest"));
    }

    #[test]
    fn literal_pattern_escapes_regex_metacharacters() {
        let routes = vec![
            RouteEntry::new(http::Method::GET, "/health/", "health"),
            RouteEntry::new(http::Method::GET, "/literal.path", "literal"),
        ];
        let compiled = compile_routes(routes);
        assert_eq!(get(&compiled, "/literal.path").unwrap().entry.handler_id, "literal");
        assert!(get(&compiled, "/literalXpath").is_none());
    }

    #[test]
    fn trailing_slash_in_pattern_is_optional() {
        let routes = vec![RouteEntry::new(http::Method::GET, "/health/", "health")];
        let compiled = compile_routes(routes);
        assert_eq!(get(&compiled, "/health").unwrap().entry.handler_id, "health");
        assert_eq!(get(&compiled, "/health/").unwrap().entry.handler_id, "health");
        assert!(get(&compiled, "/health//").is_none());
    }

    #[test]
    fn unrelated_path_matches_nothing() {
        let compiled =
            compile_routes(vec![RouteEntry::new(http::Method::GET, "/literal.path", "literal")]);
        assert!(get(&compiled, "/nope").is_none());
    }

    #[test]
    fn first_declared_match_wins_over_later_equivalent() {
        let routes = vec![
            RouteEntry::new(http::Method::GET, "/x/:id+", "first"),
            RouteEntry::new(http::Method::GET, "/x/:id+", "second"),
        ];
        let compiled = compile_routes(routes);
        let m = get(&compiled, "/x/y/z").unwrap();
        assert_eq!(m.entry.handler_id, "first");
    }

    #[test]
    fn head_requests_fall_back_to_get_routes() {
        let compiled = compile_routes(docker_routes());
        let direct = match_route(&compiled, &http::Method::HEAD, "/img/manifests/latest");
        assert_eq!(direct.unwrap().entry.handler_id, "headManifest");

        // No HEAD /blobs/:digest declared — the fallback resolves the GET one.
        let fb =
            match_route_with_head_fallback(&compiled, &http::Method::HEAD, "/img/blobs/sha256:aa")
                .unwrap();
        assert_eq!(fb.entry.handler_id, "getBlob");

        // Non-HEAD methods never fall back.
        assert!(
            match_route_with_head_fallback(&compiled, &http::Method::DELETE, "/x/tags/list")
                .is_none()
        );
    }

    #[test]
    fn duplicate_param_names_resolve_last_wins_like_js_objects() {
        let compiled = compile_routes(vec![RouteEntry::new(http::Method::GET, "/:p/:p", "dupe")]);
        let m = get(&compiled, "/one/two").unwrap();
        assert_eq!(m.param("p"), Some("two"));
        assert_eq!(m.params.len(), 2);
    }

    #[test]
    fn route_entry_package_param_defaults_to_pkg() {
        let e = RouteEntry::new(http::Method::GET, "/:pkg+", "h");
        assert_eq!(e.package_param(), "pkg");
        let e = RouteEntry::with_flags(
            http::Method::GET,
            "/:crate+",
            "h",
            RouteFlags { package_param: Some("crate"), ..RouteFlags::none() },
        );
        assert_eq!(e.package_param(), "crate");

        let imm = RouteEntry::immutable_content_addressed(
            http::Method::GET,
            "/:name+/blobs/:digest",
            "getBlob",
        );
        assert!(imm.flags.immutable_content_addressed);
    }

    #[test]
    fn root_and_empty_patterns_match_ts_anchors() {
        // Pattern "/" must behave exactly like the TS regex ^/?$: it accepts
        // both "" and "/" and nothing deeper — pinning the special case that
        // keeps the trailing-slash rewrite from producing "?/".
        let compiled = compile_routes(vec![RouteEntry::new(http::Method::GET, "/", "root")]);
        assert!(compiled[0].regex.is_match(""));
        assert!(compiled[0].regex.is_match("/"));
        assert!(!compiled[0].regex.is_match("//"));
        let m = get(&compiled, "/").unwrap();
        assert_eq!(m.entry.handler_id, "root");
        assert!(get(&compiled, "").is_some());
    }
}
