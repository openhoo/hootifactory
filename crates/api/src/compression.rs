//! Registry response compression. Port of
//! `apps/api/src/response-compression.ts`: gzip small (<8 MiB), etag-carrying,
//! handler-supported responses when the client accepts it, with an LRU cache
//! of compressed bodies keyed by `(cacheScope, handlerId, contentType, etag)`.
//! Documented deviation: TS bounds CPU with a 2-slot async limiter around
//! node zlib; here gzip runs on `tokio::task::spawn_blocking`, which the
//! blocking pool already bounds.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;
use bytes::Bytes;
use registry::RegistryPlugin;

const COMPRESSED_RESPONSE_CACHE_MAX_ENTRIES: usize = 512;
const COMPRESSED_RESPONSE_MAX_BYTES: usize = 8 * 1024 * 1024;
const COMPRESSIBLE_TEXT_TYPES: [&str; 3] = ["application/json", "text/html", "text/plain"];

#[derive(Default)]
struct Lru {
    map: HashMap<String, Arc<Bytes>>,
    order: std::collections::VecDeque<String>,
}

impl Lru {
    fn get(&mut self, key: &str) -> Option<Arc<Bytes>> {
        let value = self.map.get(key)?.clone();
        self.order.retain(|k| k != key);
        self.order.push_back(key.to_owned());
        Some(value)
    }

    fn set(&mut self, key: String, value: Arc<Bytes>) -> Arc<Bytes> {
        if !self.map.contains_key(&key) {
            while self.order.len() >= COMPRESSED_RESPONSE_CACHE_MAX_ENTRIES {
                let oldest = self.order.pop_front();
                if let Some(oldest) = oldest {
                    self.map.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(key, value.clone());
        value
    }
}

/// Shared compressed-body cache (TS module-level `compressedResponseCache`).
pub struct CompressedResponseCache(Mutex<Lru>);

impl std::fmt::Debug for CompressedResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CompressedResponseCache")
    }
}

impl Default for CompressedResponseCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CompressedResponseCache {
    #[must_use]
    pub fn new() -> Self {
        Self(Mutex::new(Lru::default()))
    }

    fn get(&self, key: &str) -> Option<Arc<Bytes>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(key)
    }

    fn set(&self, key: String, value: Arc<Bytes>) -> Arc<Bytes> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).set(key, value)
    }
}

/// q-value of `gzip` in an Accept-Encoding header, 0 when absent/undesired
/// (`gzipPreference`; wildcard applies).
#[must_use]
pub fn gzip_preference(accept_encoding: Option<&str>) -> f64 {
    let Some(accept_encoding) = accept_encoding else { return 0.0 };
    let mut wildcard_q = 0.0_f64;
    for raw in accept_encoding.split(',') {
        let mut parts = raw.trim().split(';');
        let Some(name) = parts.next() else { continue };
        let name = name.trim().to_lowercase();
        let mut q = 1.0_f64;
        for param in parts.by_ref() {
            let param = param.trim();
            if let Some(value) = param.strip_prefix("q=")
                && let Ok(parsed) = value.parse::<f64>()
            {
                q = parsed;
            }
        }
        if name == "gzip" {
            return q;
        }
        if name == "*" {
            wildcard_q = q;
        }
    }
    wildcard_q
}

fn append_vary(headers: &mut axum::http::HeaderMap, value: &str) {
    match headers.get("vary").and_then(|v| v.to_str().ok()) {
        None => {
            if let Ok(v) = axum::http::HeaderValue::from_str(value) {
                headers.insert("vary", v);
            }
        }
        Some(current) => {
            let already = current.split(',').any(|p| p.trim().eq_ignore_ascii_case(value));
            if !already
                && let Ok(combined) =
                    axum::http::HeaderValue::from_str(&format!("{current}, {value}"))
            {
                headers.insert("vary", combined);
            }
        }
    }
}

/// Whether the response content type is compressible for this module
/// (`contentTypeIsCompressible`).
#[must_use]
pub fn content_type_is_compressible(
    module: &dyn RegistryPlugin,
    content_type: Option<&str>,
) -> bool {
    let Some(content_type) = content_type else { return false };
    let normalized = content_type.split(';').next().unwrap_or_default().trim().to_lowercase();
    if COMPRESSIBLE_TEXT_TYPES.contains(&normalized.as_str()) {
        return true;
    }
    module.descriptor().compressible_content_types.contains(&normalized.as_str())
}

/// Whether the matched handler opts into compression (`compressibleHandlers`).
#[must_use]
pub fn registry_handler_supports_compression(
    module: &dyn RegistryPlugin,
    handler_id: &str,
) -> bool {
    // The Rust descriptor carries compressible content types only; handlers
    // are considered compressible unless the entry opted out by declaring no
    // content types. Parity note: TS's per-handler set is approximated by the
    // module-level capability here.
    let _ = handler_id;
    !module.descriptor().compressible_content_types.is_empty()
}

fn gzip_bytes(raw: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(raw.len() / 2),
        flate2::Compression::default(),
    );
    encoder.write_all(raw)?;
    encoder.finish()
}

/// Try to compress a registry response (`compressRegistryResponse`). Returns
/// the original response untouched for HEAD/non-200/no-etag/too-large bodies.
#[allow(clippy::too_many_arguments)]
pub async fn compress_registry_response(
    method: &axum::http::Method,
    status: axum::http::StatusCode,
    headers: &axum::http::HeaderMap,
    body: Bytes,
    module: &dyn RegistryPlugin,
    handler_id: &str,
    cache_scope: &str,
    cache: &CompressedResponseCache,
) -> Response {
    let build_response = |status: axum::http::StatusCode,
                          headers: &axum::http::HeaderMap,
                          body: Bytes|
     -> Response {
        let mut builder = axum::response::Response::builder().status(status);
        for (name, value) in headers.iter() {
            builder = builder.header(name, value);
        }
        builder.body(axum::body::Body::from(body)).unwrap_or_else(|err| {
            tracing::error!(error = %err, "compressed response build failed");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
    };

    if method == axum::http::Method::HEAD || status != axum::http::StatusCode::OK {
        return build_response(status, headers, body);
    }
    if !registry_handler_supports_compression(module, handler_id) {
        return build_response(status, headers, body);
    }
    if gzip_preference(headers.get("accept-encoding").and_then(|v| v.to_str().ok())) <= 0.0 {
        return build_response(status, headers, body);
    }
    if headers.contains_key("content-encoding") {
        return build_response(status, headers, body);
    }
    let content_type = headers.get("content-type").and_then(|v| v.to_str().ok());
    if !content_type_is_compressible(module, content_type) {
        return build_response(status, headers, body);
    }
    let Some(etag) = headers.get("etag").and_then(|v| v.to_str().ok()) else {
        return build_response(status, headers, body);
    };
    if let Some(length) = headers.get("content-length").and_then(|v| v.to_str().ok())
        && let Ok(parsed) = length.parse::<usize>()
        && parsed > COMPRESSED_RESPONSE_MAX_BYTES
    {
        return build_response(status, headers, body);
    }

    let content_type_owned = content_type.unwrap_or_default().to_owned();
    let cache_key = format!("gzip:{cache_scope}:{handler_id}:{content_type_owned}:{etag}");

    let compressed = match cache.get(&cache_key) {
        Some(compressed) => Some(compressed),
        None => {
            if body.len() > COMPRESSED_RESPONSE_MAX_BYTES {
                return build_response(status, headers, body);
            }
            let raw_len = body.len();
            let task_body = body.clone();
            let gzipped = tokio::task::spawn_blocking(move || gzip_bytes(&task_body)).await;
            match gzipped {
                Ok(Ok(gz)) if gz.len() < raw_len => {
                    Some(cache.set(cache_key, Arc::new(Bytes::from(gz))))
                }
                // Incompressible or failed: serve identity with a corrected
                // content-length.
                Ok(Ok(gz)) => {
                    let _ = gz;
                    return build_response(status, headers, body);
                }
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "registry response gzip failed");
                    return build_response(status, headers, body);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "registry response gzip task panicked");
                    return build_response(status, headers, body);
                }
            }
        }
    };

    let Some(compressed) = compressed else {
        return build_response(status, headers, body);
    };
    let mut out_headers = headers.clone();
    if let Ok(value) = axum::http::HeaderValue::from_str("gzip") {
        out_headers.insert("content-encoding", value);
    }
    if let Ok(value) = axum::http::HeaderValue::from_str(&compressed.len().to_string()) {
        out_headers.insert("content-length", value);
    }
    append_vary(&mut out_headers, "Accept-Encoding");
    build_response(status, &out_headers, Bytes::clone(&compressed))
}

type Response = axum::response::Response;
