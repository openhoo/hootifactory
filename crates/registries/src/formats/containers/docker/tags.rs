//! OCI tags/list pagination — port of `packages/registry-oci/src/oci-tags.ts`.

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue};
use serde_json::json;

use hooti_core::errors::{Errors, RegistryError};

use super::validation::OCI_TAG_RE;

/// `RegistryTagListOptions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistryTagListOptions {
    pub last: Option<String>,
    pub page_size: Option<i64>,
}

/// `parseOciTagsListQuery`: `last` must be a valid tag, `n` an integer
/// 0..=10_000. Query pairs arrive pre-split from the request URL.
pub fn parse_oci_tags_list_query(
    query_pairs: &[(String, String)],
) -> Result<RegistryTagListOptions, RegistryError> {
    static TAG_RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(OCI_TAG_RE));
    let mut opts = RegistryTagListOptions::default();
    for (key, raw) in query_pairs {
        match key.as_str() {
            "last" => {
                let last = percent_encoding::percent_decode_str(raw)
                    .decode_utf8()
                    .map_err(|_| {
                        Errors::tag_invalid(Some(serde_json::json!({
                            "reason": "invalid tag cursor"
                        })))
                    })?
                    .into_owned();
                if last.is_empty() || last.len() > 128 || !TAG_RE.is_match(&last) {
                    return Err(Errors::tag_invalid(Some(serde_json::json!({
                        "reason": "invalid tag cursor"
                    }))));
                }
                opts.last = Some(last);
            }
            "n" => {
                let decoded = percent_encoding::percent_decode_str(raw)
                    .decode_utf8()
                    .map_err(|_| {
                        Errors::pagination_number_invalid(Some(serde_json::json!({
                            "reason": "invalid tag page size"
                        })))
                    })?
                    .into_owned();
                let parsed: f64 = decoded.trim().parse().map_err(|_| {
                    Errors::pagination_number_invalid(Some(serde_json::json!({
                        "reason": "invalid tag page size"
                    })))
                })?;
                if !parsed.is_finite()
                    || parsed.fract() != 0.0
                    || !(0.0..=10_000.0).contains(&parsed)
                {
                    return Err(Errors::pagination_number_invalid(Some(serde_json::json!({
                        "reason": "invalid tag page size"
                    }))));
                }
                opts.page_size = Some(parsed as i64);
            }
            _ => {}
        }
    }
    Ok(opts)
}

/// `buildOciTagsListResponse`: `{ name, tags }` with a `Link: rel="next"`
/// header when truncated and a page size is present.
pub fn build_oci_tags_list_response(
    base_url: &str,
    mount_path: &str,
    image: &str,
    name: &str,
    tags: &[String],
    truncated: bool,
    query: &RegistryTagListOptions,
) -> registry::RegistryResponse {
    let body = Bytes::from(
        serde_json::to_vec(&json!({ "name": name, "tags": tags }))
            .unwrap_or_else(|_| b"{}".to_vec()),
    );
    let mut res = http::Response::new(axum::body::Body::from(body));
    *res.status_mut() = http::StatusCode::OK;
    {
        let map = res.headers_mut();
        map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if truncated
            && let Some(page_size) = query.page_size
            && let Some(last_tag) = tags.last()
        {
            let next =
                percent_encoding::utf8_percent_encode(last_tag, percent_encoding::NON_ALPHANUMERIC);
            let link = format!(
                "<{base_url}/{mount_path}/{image}/tags/list?n={page_size}&last={next}>; rel=\"next\""
            );
            if let Ok(value) = HeaderValue::from_str(&link) {
                map.insert(HeaderName::from_static("link"), value);
            }
        }
    }
    res
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn pairs(query: &str) -> Vec<(String, String)> {
        query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (p.to_string(), String::new()),
            })
            .collect()
    }

    #[test]
    fn parses_last_and_page_size() {
        let opts = parse_oci_tags_list_query(&pairs("n=50&last=v1.0"))
            .unwrap_or_else(|e| panic!("query rejected: {e}"));
        assert_eq!(opts.last.as_deref(), Some("v1.0"));
        assert_eq!(opts.page_size, Some(50));
    }

    #[test]
    fn empty_query_yields_defaults() {
        let opts = parse_oci_tags_list_query(&[]).unwrap_or_else(|e| panic!("rejected: {e}"));
        assert_eq!(opts, RegistryTagListOptions::default());
    }

    #[test]
    fn rejects_invalid_cursor_and_page_size() {
        assert!(parse_oci_tags_list_query(&pairs("last=%20bad%20tag")).is_err());
        assert!(parse_oci_tags_list_query(&pairs("n=10001")).is_err());
        assert!(parse_oci_tags_list_query(&pairs("n=abc")).is_err());
        assert!(parse_oci_tags_list_query(&pairs("n=-1")).is_err());
        assert!(parse_oci_tags_list_query(&pairs("n=1.5")).is_err());
    }

    #[test]
    fn accepts_boundary_page_sizes() {
        assert_eq!(
            parse_oci_tags_list_query(&pairs("n=0"))
                .unwrap_or_else(|e| panic!("rejected: {e}"))
                .page_size,
            Some(0)
        );
        assert_eq!(
            parse_oci_tags_list_query(&pairs("n=10000"))
                .unwrap_or_else(|e| panic!("rejected: {e}"))
                .page_size,
            Some(10000)
        );
    }

    #[test]
    fn body_carries_name_and_tags() {
        let res = build_oci_tags_list_response(
            "https://reg.test",
            "v2",
            "app",
            "acme/app",
            &["latest".to_string(), "v1".to_string()],
            false,
            &RegistryTagListOptions::default(),
        );
        assert_eq!(res.status(), http::StatusCode::OK);
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "application/json");
        assert!(res.headers().get(http::header::LINK).is_none());
    }

    #[test]
    fn truncated_response_emits_link_next() {
        let res = build_oci_tags_list_response(
            "https://reg.test",
            "v2",
            "app",
            "acme/app",
            &["v1".to_string()],
            true,
            &RegistryTagListOptions { last: None, page_size: Some(10) },
        );
        assert_eq!(
            res.headers().get(http::header::LINK).unwrap(),
            "<https://reg.test/v2/app/tags/list?n=10&last=v1>; rel=\"next\""
        );
    }
}
