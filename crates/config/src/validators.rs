//! Port of `packages/config/src/validators.ts`: coercion + validation helpers.
//!
//! Each function parses one environment value and appends a [`FieldIssue`]
//! on failure, mirroring zod's `ctx.addIssue`. Custom messages that are part
//! of the observable contract are copied verbatim from the TS source.

use std::net::IpAddr;

use crate::error::FieldIssue;

pub(crate) type IssueSink<'a> = &'a mut Vec<FieldIssue>;

fn push(sink: IssueSink<'_>, field: &str, message: impl Into<String>) {
    sink.push(FieldIssue { path: field.to_owned(), message: message.into() });
}

/// `boolish`: coerce common boolean strings case-insensitively (after
/// trimming). Unrecognized values fail loudly — never a silent false.
pub(crate) fn boolish(raw: &str, field: &str, sink: IssueSink<'_>) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" | "y" => true,
        "false" | "0" | "no" | "off" | "n" | "" => false,
        _ => {
            push(sink, field, format!(r#"expected a boolean, got "{raw}""#));
            false
        }
    }
}

/// JS-style numeric coercion (`z.coerce.number()`): trims whitespace, empty
/// string coerces to 0, non-finite values rejected. Only ever called with a
/// *present* value — absent keys take the zod `.default()` path instead.
fn coerce_number(raw: &str, field: &str, sink: IssueSink<'_>) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(0.0);
    }
    match trimmed.parse::<f64>() {
        Ok(v) if v.is_finite() => Some(v),
        _ => {
            push(sink, field, "must be a number");
            None
        }
    }
}

fn int_value(
    raw: Option<&str>,
    def: u64,
    field: &str,
    sink: IssueSink<'_>,
    range_check: impl Fn(f64) -> Option<String>,
) -> u64 {
    // zod `.default(def)`: an absent key short-circuits to the default before
    // any coercion runs. A present empty string still coerces (Number("") === 0)
    // and fails range checks like TS.
    let Some(raw) = raw else { return def };
    let Some(v) = coerce_number(raw, field, sink) else {
        return def;
    };
    if v.fract() != 0.0 || v < 0.0 || v > i64::MAX as f64 {
        push(sink, field, "must be an integer");
        return def;
    }
    if let Some(message) = range_check(v) {
        push(sink, field, message);
        return def;
    }
    v as u64
}

/// `positiveInt(def)` with zod `.default()` semantics: `None` (unset env var)
/// yields `def` unvalidated; `Some("")` coerces to 0 and fails the check.
pub(crate) fn positive_int(raw: Option<&str>, def: u64, field: &str, sink: IssueSink<'_>) -> u64 {
    int_value(raw, def, field, sink, |v| {
        if v <= 0.0 { Some("must be a positive integer".to_owned()) } else { None }
    })
}

/// `nonNegativeInt(def)`; same unset-vs-empty distinction as `positive_int`.
pub(crate) fn non_negative_int(
    raw: Option<&str>,
    def: u64,
    field: &str,
    sink: IssueSink<'_>,
) -> u64 {
    int_value(raw, def, field, sink, |v| {
        if v < 0.0 { Some("must be at least 0".to_owned()) } else { None }
    })
}

/// Coerced integer with an inclusive lower bound (e.g. `min(60)`).
pub(crate) fn int_with_min(
    raw: Option<&str>,
    min: u64,
    def: u64,
    field: &str,
    sink: IssueSink<'_>,
) -> u64 {
    int_value(raw, def, field, sink, |v| {
        if v < min as f64 { Some(format!("must be at least {min}")) } else { None }
    })
}

/// `secondsWithMin(min, def)`: fractional seconds allowed; same
/// unset-takes-default semantics as the integer helpers.
pub(crate) fn seconds_with_min(
    raw: Option<&str>,
    min: f64,
    def: f64,
    field: &str,
    sink: IssueSink<'_>,
) -> f64 {
    let Some(raw) = raw else { return def };
    let Some(v) = coerce_number(raw, field, sink) else {
        return def;
    };
    if v < min {
        push(sink, field, format!("must be at least {min}"));
        return def;
    }
    v
}

/// Strip ALL trailing `/` characters, mirroring `.replace(/\/+$/, "")`.
pub(crate) fn strip_trailing_slashes(value: &str) -> String {
    value.trim_end_matches('/').to_owned()
}

/// `absoluteUrl`: any URL-parseable scheme; trailing slashes stripped.
/// Uses the pragmatic parser in [`crate::url`] (no `url` crate pinned).
pub(crate) fn absolute_url(raw: &str, field: &str, sink: IssueSink<'_>) -> String {
    let stripped = strip_trailing_slashes(raw);
    if crate::url::parse_url(&stripped).is_err() {
        push(sink, field, "must be a valid URL");
    }
    stripped
}

/// `httpUrl`: absolute URL restricted to http/https.
pub(crate) fn http_url(raw: &str, field: &str, sink: IssueSink<'_>) -> String {
    let stripped = strip_trailing_slashes(raw);
    match crate::url::parse_url(&stripped) {
        Ok(parsed) if parsed.scheme == "http" || parsed.scheme == "https" => {}
        _ => push(sink, field, "must be an http(s) URL"),
    }
    stripped
}

/// Optional httpUrl: blank string counts as unset.
pub(crate) fn optional_http_url(raw: &str, field: &str, sink: IssueSink<'_>) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    Some(http_url(raw, field, sink))
}

/// `optionalNonEmptyString`: blank counts as unset; otherwise ≥1 char.
pub(crate) fn optional_non_empty_string(
    raw: Option<&str>,
    field: &str,
    sink: IssueSink<'_>,
) -> Option<String> {
    let raw = raw?;
    if raw.trim().is_empty() {
        return None;
    }
    if raw.is_empty() {
        push(sink, field, "must contain at least 1 character(s)");
        return None;
    }
    Some(raw.to_owned())
}

/// `dockerSize`: `\d+([kmgKMG])?` after trimming.
pub(crate) fn docker_size(raw: &str, field: &str, sink: IssueSink<'_>) -> String {
    let s = raw.trim();
    let plain_digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let with_suffix = match s.len() {
        0 => false,
        // One trailing k/m/g/K/M/G preceded by at least one digit.
        _ => {
            let (digits, suffix) = s.split_at(s.len() - 1);
            matches!(suffix, "k" | "m" | "g" | "K" | "M" | "G")
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
        }
    };
    if !(plain_digits || with_suffix) {
        push(sink, field, format!("{field} must be a Docker size value such as 512m or 1g"));
    }
    s.to_owned()
}

/// Optional docker size: blank counts as unset.
pub(crate) fn optional_docker_size(raw: &str, field: &str, sink: IssueSink<'_>) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    Some(docker_size(raw, field, sink))
}

/// `dockerCpus`: `\d+(\.\d+)?` trimmed AND strictly greater than zero.
pub(crate) fn docker_cpus(raw: &str, field: &str, sink: IssueSink<'_>) -> String {
    let s = raw.trim();
    let (int_part, frac_part) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let shape_ok = !int_part.is_empty()
        && int_part.bytes().all(|b| b.is_ascii_digit())
        && frac_part.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    let value = if shape_ok { s.parse::<f64>().ok() } else { None };
    match value {
        Some(v) if v > 0.0 => {}
        Some(_) => push(sink, field, format!("{field} must be greater than zero")),
        None => push(sink, field, format!("{field} must be a positive CPU count such as 1 or 1.5")),
    }
    s.to_owned()
}

/// Plain string with default (no validation, no trimming).
pub(crate) fn plain_string(raw: Option<&str>, def: &str) -> String {
    raw.unwrap_or(def).to_owned()
}

/// Optional plain string: present values kept verbatim (even empty).
pub(crate) fn optional_plain_string(raw: Option<&str>) -> Option<String> {
    raw.map(str::to_owned)
}

/// `trimmedString(def)`: present-but-blank is an ERROR (default only when absent).
pub(crate) fn trimmed_string(
    raw: Option<&str>,
    def: &str,
    field: &str,
    sink: IssueSink<'_>,
) -> String {
    match raw {
        None => def.to_owned(),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                push(sink, field, format!("{field} must contain at least 1 character(s)"));
            }
            trimmed.to_owned()
        }
    }
}

/// `originList`: comma-separated http(s) origins normalized via URL origin
/// (scheme/host lowercased, default port elided), deduplicated in order.
pub(crate) fn origin_list(raw: &str, field: &str, sink: IssueSink<'_>) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        match crate::url::parse_url(item).ok().and_then(|u| crate::url::origin(&u)) {
            Some(o) => {
                if !origins.contains(&o) {
                    origins.push(o);
                }
            }
            None => {
                push(sink, field, format!("invalid trusted origin \"{item}\""));
                return origins;
            }
        }
    }
    origins
}

/// Normalizes textual IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/p`) down to
/// `a.b.c.d/(p-96)` when `p >= 96`. The mapped form matches the exact
/// lowercase `::ffff:` spelling — TS's regex is case-sensitive, so an
/// uppercase `::FFFF:` address is returned verbatim. Unlike node's `isIP`,
/// `std::net` rejects leading-zero IPv4 octets (`01.2.3.4`) — a strictly
/// safer divergence.
pub(crate) fn normalize_ip_or_cidr(value: &str) -> Option<String> {
    let (address, prefix) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    let ip: IpAddr = address.parse().ok()?;
    let Some(prefix) = prefix else {
        return Some(value.to_owned());
    };
    // /^\d{1,3}$/ (leading zeros tolerated, like Number() would).
    if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix_num: u32 = prefix.parse().ok()?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_num > max {
        return None;
    }
    // Exact textual ::ffff:a.b.c.d form (case-sensitive, like the TS regex).
    if matches!(ip, IpAddr::V6(_)) && address.len() >= 12 && &address[..7] == "::ffff:" {
        let v4 = &address[7..];
        let octets: Vec<&str> = v4.split('.').collect();
        let dotted_quad = octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && o.bytes().all(|b| b.is_ascii_digit()));
        if dotted_quad {
            if prefix_num < 96 {
                return None;
            }
            let v4_prefix = prefix_num - 96;
            if v4_prefix > 32 {
                return None;
            }
            return Some(format!("{v4}/{v4_prefix}"));
        }
    }
    Some(value.to_owned())
}

/// `ipOrCidrList`: comma-separated IPs/CIDRs, trimmed, deduplicated in order.
pub(crate) fn ip_or_cidr_list(raw: &str, field: &str, sink: IssueSink<'_>) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        match normalize_ip_or_cidr(item) {
            Some(normalized) => {
                if !entries.contains(&normalized) {
                    entries.push(normalized);
                }
            }
            None => {
                push(sink, field, format!("invalid IP or CIDR \"{item}\""));
                return entries;
            }
        }
    }
    entries
}

/// `pluginAllowlist`: unset/blank → `None`; otherwise trimmed deduped entries.
pub(crate) fn plugin_allowlist(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw?;
    if raw.trim().is_empty() {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        if !out.contains(&entry.to_owned()) {
            out.push(entry.to_owned());
        }
    }
    Some(out)
}

/// Canonical RFC-9562 textual UUID check (8-4-4-4-12 hex), matching zod's
/// `uuid()` acceptance without pulling in the uuid crate.
fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 if *b != b'-' => return false,
            8 | 13 | 18 | 23 => {}
            _ if !b.is_ascii_hexdigit() => return false,
            _ => {}
        }
    }
    true
}

/// `uuidList`: comma-separated canonical UUIDs, kept verbatim, deduplicated.
pub(crate) fn uuid_list(raw: &str, field: &str, sink: IssueSink<'_>) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for id in raw.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        if !is_canonical_uuid(id) {
            push(sink, field, format!("invalid user id \"{id}\""));
            return ids;
        }
        if !ids.contains(&id.to_owned()) {
            ids.push(id.to_owned());
        }
    }
    ids
}

/// `oidcScopes(default)`: whitespace-split, deduplicated; must include openid.
pub(crate) fn oidc_scopes(raw: &str, field: &str, sink: IssueSink<'_>) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in raw.split_whitespace() {
        if !scopes.iter().any(|s| s == scope) {
            scopes.push(scope.to_owned());
        }
    }
    if !scopes.iter().any(|s| s == "openid") {
        push(sink, field, "AUTH_OIDC_SCOPES must include openid");
    }
    scopes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boolish_coerces_common_forms() -> Result<(), Box<dyn std::error::Error>> {
        let mut sink = Vec::new();
        for truthy in ["TRUE", "1", "Yes", "on", "Y"] {
            assert!(boolish(truthy, "X", &mut sink), "{truthy}");
        }
        for falsy in ["false", "0", "NO", "off", "n", "", "   "] {
            assert!(!boolish(falsy, "X", &mut sink), "{falsy:?}");
        }
        assert!(sink.is_empty(), "no issues for recognized forms");
        assert!(!boolish("ture", "X", &mut sink));
        let issue = sink.last().ok_or("expected issue")?;
        assert_eq!(issue.path, "X");
        assert_eq!(issue.message, r#"expected a boolean, got "ture""#);
        Ok(())
    }

    #[test]
    fn maps_ipv4_mapped_cidrs_down_to_v4() {
        assert_eq!(normalize_ip_or_cidr("::ffff:10.0.0.5/128"), Some("10.0.0.5/32".to_owned()));
        // Uppercase ::FFFF: does not match the case-sensitive TS regex and is
        // kept verbatim; /96 maps to the verbatim host address with /0.
        assert_eq!(
            normalize_ip_or_cidr("::FFFF:192.168.1.1/120"),
            Some("::FFFF:192.168.1.1/120".to_owned())
        );
        assert_eq!(
            normalize_ip_or_cidr("::ffff:192.168.1.1/120"),
            Some("192.168.1.1/24".to_owned())
        );
        assert_eq!(normalize_ip_or_cidr("::ffff:10.0.0.5"), Some("::ffff:10.0.0.5".to_owned()));
        assert_eq!(normalize_ip_or_cidr("::ffff:10.0.0.5/95"), None);
        assert_eq!(normalize_ip_or_cidr("::ffff:10.0.0.5/96"), Some("10.0.0.5/0".to_owned()));
        // Prefix below 96 or above 128-equivalent rejected.
        assert_eq!(normalize_ip_or_cidr("::ffff:10.0.0.5/200"), None);
        // Non-dotted-quad v6 keeps the original form.
        assert_eq!(normalize_ip_or_cidr("::ffff:abcd/128"), Some("::ffff:abcd/128".to_owned()));
        assert_eq!(normalize_ip_or_cidr("10.0.0.0/8"), Some("10.0.0.0/8".to_owned()));
        assert_eq!(normalize_ip_or_cidr("203.0.113.7"), Some("203.0.113.7".to_owned()));
        assert_eq!(normalize_ip_or_cidr("2001:db8::/32"), Some("2001:db8::/32".to_owned()));
        assert_eq!(normalize_ip_or_cidr("::1"), Some("::1".to_owned()));
        assert_eq!(normalize_ip_or_cidr("not-an-ip"), None);
        assert_eq!(normalize_ip_or_cidr("10.0.0.0/33"), None);
        assert_eq!(normalize_ip_or_cidr("2001:db8::/129"), None);
        assert_eq!(normalize_ip_or_cidr("10.0.0.0/x"), None);
        assert_eq!(normalize_ip_or_cidr("10.0.0.0/"), None);
    }

    #[test]
    fn lists_trim_dedupe_and_fail_fast() -> Result<(), Box<dyn std::error::Error>> {
        let mut sink = Vec::new();
        assert_eq!(
            origin_list("http://localhost:5173/, https://app.example/path", "X", &mut sink),
            ["http://localhost:5173", "https://app.example"]
        );
        assert_eq!(
            ip_or_cidr_list(
                " 10.0.0.0/8, 203.0.113.7 ,10.0.0.0/8, ::ffff:192.168.1.1/120 ",
                "X",
                &mut sink
            ),
            ["10.0.0.0/8", "203.0.113.7", "192.168.1.1/24"]
        );
        assert!(sink.is_empty());

        let mut sink = Vec::new();
        assert_eq!(
            plugin_allowlist(Some("grype, trivy ,grype,osv")),
            Some(["grype".to_owned(), "trivy".to_owned(), "osv".to_owned()].to_vec())
        );
        assert_eq!(plugin_allowlist(Some("   ")), None);
        assert_eq!(plugin_allowlist(None), None);

        assert_eq!(
            uuid_list(
                "11111111-1111-4111-8111-111111111111,22222222-2222-4222-8222-222222222222",
                "AUTH_SYSTEM_ADMIN_USER_IDS",
                &mut sink
            ),
            ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"]
        );
        assert_eq!(
            uuid_list("admin@example.test", "AUTH_SYSTEM_ADMIN_USER_IDS", &mut sink),
            Vec::<String>::new()
        );
        let issue = sink.last().ok_or("expected issue")?;
        assert_eq!(issue.message, r#"invalid user id "admin@example.test""#);
        Ok(())
    }

    #[test]
    fn numeric_coercions_match_zod_semantics() {
        let mut sink = Vec::new();
        assert_eq!(positive_int(Some("1048576"), 1, "X", &mut sink), 1_048_576);
        // Number("") === 0 → not positive → issue recorded, default returned.
        assert_eq!(positive_int(Some(""), 42, "X", &mut sink), 42);
        assert_eq!(sink.pop().map(|i| i.message), Some("must be a positive integer".to_owned()));
        assert_eq!(positive_int(None, 42, "X", &mut sink), 42);
        assert_eq!(positive_int(Some("-1"), 42, "X", &mut sink), 42);
        assert_eq!(positive_int(Some("2.5"), 42, "X", &mut sink), 42);
        assert_eq!(non_negative_int(Some("0"), 60, "X", &mut sink), 0);
        assert_eq!(non_negative_int(None, 60, "X", &mut sink), 60);
        assert_eq!(seconds_with_min(Some("0.75"), 0.5, 0.5, "X", &mut sink), 0.75);
        assert_eq!(seconds_with_min(Some("0.25"), 0.5, 0.5, "X", &mut sink), 0.5);
        assert_eq!(seconds_with_min(None, 0.5, 0.5, "X", &mut sink), 0.5);
        assert_eq!(int_with_min(Some("900"), 60, 900, "X", &mut sink), 900);
        assert_eq!(int_with_min(Some("30"), 60, 900, "X", &mut sink), 900);
        assert_eq!(docker_cpus("0", "SCANNER_DOCKER_CPUS", &mut sink), "0");
        assert_eq!(docker_size("512m", "S", &mut sink), "512m");
        assert_eq!(docker_size("1G", "S", &mut sink), "1G");
        assert_eq!(docker_size("large", "S", &mut sink), "large");
        assert_eq!(optional_docker_size("", "S", &mut sink), None);
        assert_eq!(strip_trailing_slashes("https://x.test/a//"), "https://x.test/a");
    }

    #[test]
    fn oidc_scopes_require_openid() {
        let mut sink = Vec::new();
        assert_eq!(
            oidc_scopes("openid email profile groups email", "AUTH_OIDC_SCOPES", &mut sink),
            ["openid", "email", "profile", "groups"]
        );
        assert!(sink.is_empty());
        assert_eq!(
            oidc_scopes("email profile", "AUTH_OIDC_SCOPES", &mut sink),
            ["email", "profile"]
        );
        assert_eq!(
            sink.last().map(|i| i.message.clone()),
            Some("AUTH_OIDC_SCOPES must include openid".to_owned())
        );
    }

    #[test]
    fn urls_validate_and_strip_trailing_slashes() {
        let mut sink = Vec::new();
        assert_eq!(
            http_url("https://cdn.example.test/s3/", "X", &mut sink),
            "https://cdn.example.test/s3"
        );
        assert_eq!(http_url("http://localhost:3000/", "X", &mut sink), "http://localhost:3000");
        assert_eq!(optional_http_url("   ", "X", &mut sink), None);
        assert!(sink.is_empty());
        let _ = http_url("notaurl", "X", &mut sink);
        assert_eq!(
            sink.last().map(|i| i.message.clone()),
            Some("must be an http(s) URL".to_owned())
        );
        assert_eq!(
            optional_non_empty_string(Some("  "), "X", &mut sink),
            None,
            "blank counts as unset"
        );
    }
}
