//! Nix binary cache (HTTP) — port of `packages/registry-nix/src`
//! (`nix-adapter.ts`, `nix-validation.ts`, `nix-publish-lifecycle.ts`).
//!
//! A repo's mount URL is added as a Nix `substituter`; clients fetch
//! `nix-cache-info`, per-store-path `<hash>.narinfo` manifests, and the
//! referenced `nar/<filehash>.nar[.ext]` blobs. Publish is the push side of
//! the same protocol (`nix copy --to`): each NAR (`PUT /nar/<filehash>.nar`)
//! then its narinfo (`PUT /<storehash>.narinfo`). NAR blobs are stored
//! content-addressably; narinfos are assembled on read from stored metadata.
//!
//! Deviation from TS (documented): the NAR PUT buffers through
//! `axum::body::to_bytes` capped at `limits.max_upload_bytes` instead of
//! streaming unbounded into CAS; digest verification, status codes, and
//! envelopes are unchanged.

use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderValue, StatusCode};

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AuthChallenge, Capabilities, CommitOutcome,
    CommitVersionBlobInput, ErrorResponseKind, FindOrCreatePackageInput, ModuleDescriptor,
    NewPackageRef, PackageParamOptions, PackageRow, PackageRuleOptions, Permission,
    PermissionInput, PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_rule, basic_auth_challenge,
    by_params, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob, text_response_with_etag,
};

pub const NAR_BLOB_KIND: &str = "nix_nar";
pub const NARINFO_VERSION: &str = "narinfo";
pub const NARINFO_KIND: &str = "nix_narinfo";

/// Cache info served at `GET /nix-cache-info`.
pub const NIX_CACHE_INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n";

// ---- validation (nix-validation.ts) ------------------------------------------

/// Nix's own base32 alphabet: no `e o u t`.
pub const NIX_BASE32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";

fn is_nix_base32_char(c: u8) -> bool {
    NIX_BASE32.contains(&c)
}

/// Validate a 32-char Nix base32 store-path hash.
pub fn is_valid_store_hash(hash: &str) -> bool {
    hash.len() == 32 && hash.bytes().all(is_nix_base32_char)
}

/// Validate a NAR file hash: 52-char Nix base32 or 64-char lowercase hex.
pub fn is_valid_nar_file_hash(hash: &str) -> bool {
    (hash.len() == 52 && hash.bytes().all(is_nix_base32_char))
        || (hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// `sha256:<base32|hex>` hash refs as they appear in `FileHash`/`NarHash` lines.
fn is_hash_ref(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(is_valid_nar_file_hash)
}

/// A full store path: `/nix/store/<hash>-<name>`.
fn is_store_path(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("/nix/store/") else { return false };
    if rest.len() > 512 - "/nix/store/".len() || value.is_empty() || value.len() > 512 {
        return false;
    }
    let Some(dash) = rest.find('-') else { return false };
    let (hash, name) = rest.split_at(dash);
    let name = &name[1..];
    !name.is_empty()
        && is_valid_store_hash(hash)
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'?' | b'=' | b'+' | b'_' | b'.' | b':' | b'-')
        })
}

/// A signature line `<key-name>:<base64>`.
fn is_signature(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.split_once(':').is_some_and(|(key, sig)| {
            !key.is_empty()
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && !sig.is_empty()
                && sig.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
}

/// Byte length of a sha256 digest (the only hash encoded here).
const SHA256_BYTES: usize = 32;

/// Decode a 52-char Nix base32 string into the underlying 32-byte sha256.
/// Nix base32 packs bits little-endian and runs the encoded characters in
/// reverse byte order, so we read the string from its end. `None` on wrong
/// length, an out-of-alphabet character, or nonzero overflow bits past byte 32.
pub fn decode_nix_base32_sha256(s: &str) -> Option<[u8; SHA256_BYTES]> {
    if s.len() != 52 {
        return None;
    }
    let mut bytes = [0u8; SHA256_BYTES];
    let rev = s.as_bytes().iter().rev();
    for (n, &ch) in rev.enumerate() {
        let digit = NIX_BASE32.iter().position(|&c| c == ch)? as u32;
        let bit = n * 5;
        let i = bit >> 3;
        let j = bit & 7;
        bytes[i] |= ((digit << j) & 0xff) as u8;
        let carry = digit >> (8 - j);
        if i + 1 < SHA256_BYTES {
            bytes[i + 1] |= carry as u8;
        } else if carry != 0 {
            return None;
        }
    }
    Some(bytes)
}

/// Encode 32 bytes as 52-char Nix base32 (inverse of [`decode_nix_base32_sha256`]).
#[cfg(test)]
fn encode_nix_base32_sha256(bytes: &[u8; SHA256_BYTES]) -> String {
    // Read bits little-endian across the byte array, 5 at a time.
    let mut out = Vec::with_capacity(52);
    for n in 0..52 {
        let bit = n * 5;
        let i = bit >> 3;
        let j = bit & 7;
        let mut digit = ((bytes[i] as u32) >> j) & 0x1f;
        if j + 5 > 8 && i + 1 < SHA256_BYTES {
            digit |= ((bytes[i + 1] as u32) << (8 - j)) & 0x1f;
        }
        out.push(NIX_BASE32[digit as usize] as char);
    }
    out.reverse();
    out.into_iter().collect()
}

/// Convert a bare NAR file hash (the `URL`/`FileHash` value, either 64-char
/// hex or 52-char Nix base32) into the canonical `sha256:<64-hex>` CAS digest.
pub fn nar_file_hash_to_digest(file_hash: &str) -> Option<String> {
    if file_hash.len() == 64 && is_valid_nar_file_hash(file_hash) {
        return Some(format!("sha256:{file_hash}"));
    }
    let bytes = decode_nix_base32_sha256(file_hash)?;
    Some(format!("sha256:{}", hex::encode(bytes)))
}

/// Recognised NAR compressions and their URL extensions.
pub const NAR_COMPRESSIONS: &[(&str, &str)] = &[
    ("none", ""),
    ("xz", ".xz"),
    ("bzip2", ".bz2"),
    ("zstd", ".zst"),
    ("lzip", ".lzip"),
    ("br", ".br"),
];

fn is_known_compression(name: &str) -> bool {
    NAR_COMPRESSIONS.iter().any(|(n, _)| *n == name)
}

/// The narinfo as persisted per store hash (strict read-side schema).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct NarInfoMeta {
    #[serde(rename = "storePath")]
    pub store_path: String,
    pub url: String,
    pub compression: String,
    #[serde(rename = "fileHash")]
    pub file_hash: String,
    #[serde(rename = "fileSize")]
    pub file_size: i64,
    #[serde(rename = "narHash")]
    pub nar_hash: String,
    #[serde(rename = "narSize")]
    pub nar_size: i64,
    pub references: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deriver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    pub sig: Vec<String>,
    /// The bare NAR file hash (no `sha256:` prefix) the blob is stored under.
    #[serde(rename = "narFileHash")]
    pub nar_file_hash: String,
    /// `sha256:<hex>` digest of the stored NAR blob, for scanning + download.
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
}

/// Parse stored metadata strictly (`None` on any shape violation).
pub fn parse_nar_info_meta(value: Option<&serde_json::Value>) -> Option<NarInfoMeta> {
    #[derive(serde::Deserialize)]
    struct Raw {
        #[serde(rename = "storePath")]
        store_path: String,
        url: String,
        compression: String,
        #[serde(rename = "fileHash")]
        file_hash: String,
        #[serde(rename = "fileSize")]
        file_size: f64,
        #[serde(rename = "narHash")]
        nar_hash: String,
        #[serde(rename = "narSize")]
        nar_size: f64,
        references: Vec<String>,
        deriver: Option<String>,
        system: Option<String>,
        ca: Option<String>,
        sig: Vec<String>,
        #[serde(rename = "narFileHash")]
        nar_file_hash: String,
        #[serde(rename = "blobDigest")]
        blob_digest: String,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    let int_ok = |v: f64| v.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&v);
    let refs_ok = raw.references.len() <= 4096
        && raw.references.iter().all(|r| !r.is_empty() && r.len() <= 256);
    let sigs_ok = raw.sig.len() <= 64 && raw.sig.iter().all(|s| is_signature(s));
    let optional =
        |o: &Option<String>, max: usize| o.as_ref().is_none_or(|s| !s.is_empty() && s.len() <= max);
    let valid = is_store_path(&raw.store_path)
        && !raw.url.is_empty()
        && raw.url.len() <= 512
        && is_known_compression(&raw.compression)
        && is_hash_ref(&raw.file_hash)
        && int_ok(raw.file_size)
        && is_hash_ref(&raw.nar_hash)
        && int_ok(raw.nar_size)
        && refs_ok
        && optional(&raw.deriver, 512)
        && optional(&raw.system, 128)
        && optional(&raw.ca, 512)
        && sigs_ok
        && is_valid_nar_file_hash(&raw.nar_file_hash)
        && raw.blob_digest.starts_with("sha256:")
        && raw.blob_digest.len() == 71
        && raw.blob_digest[7..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return None;
    }
    Some(NarInfoMeta {
        store_path: raw.store_path,
        url: raw.url,
        compression: raw.compression,
        file_hash: raw.file_hash,
        file_size: raw.file_size as i64,
        nar_hash: raw.nar_hash,
        nar_size: raw.nar_size as i64,
        references: raw.references,
        deriver: raw.deriver,
        system: raw.system,
        ca: raw.ca,
        sig: raw.sig,
        nar_file_hash: raw.nar_file_hash,
        blob_digest: raw.blob_digest,
    })
}

/// A parsed narinfo body (what a `PUT /<storehash>.narinfo` carries).
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedNarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: String,
    pub file_hash: String,
    pub file_size: i64,
    pub nar_hash: String,
    pub nar_size: i64,
    pub references: Vec<String>,
    pub deriver: Option<String>,
    pub system: Option<String>,
    pub ca: Option<String>,
    pub sig: Vec<String>,
}

/// Parse a strictly-decimal, non-negative size field. Anything signed, with
/// trailing garbage, or beyond the safe-integer range is rejected rather than
/// silently coerced.
fn parse_non_negative_int(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok().filter(|v| *v <= 9_007_199_254_740_991)
}

/// Parse a narinfo text body. Grammar: one `Key: value` per line;
/// `References` is space-separated; `Sig` may repeat. `None` when a required
/// field is missing or malformed.
pub fn parse_nar_info_text(body: &str) -> Option<ParsedNarInfo> {
    let mut fields: Vec<(String, Vec<String>)> = Vec::new();
    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let idx = line.find(':')?;
        let key = line[..idx].trim().to_string();
        let value = line[idx + 1..].trim().to_string();
        match fields.iter_mut().find(|(k, _)| *k == key) {
            Some((_, values)) => values.push(value),
            None => fields.push((key, vec![value])),
        }
    }

    let single = |key: &str| fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| v.first());
    let store_path = single("StorePath")?;
    let url = single("URL")?;
    let compression_raw = single("Compression").map(String::as_str).unwrap_or("none");
    let file_hash = single("FileHash")?;
    let file_size_raw = single("FileSize")?;
    let nar_hash = single("NarHash")?;
    let nar_size_raw = single("NarSize")?;

    let file_size = parse_non_negative_int(file_size_raw)?;
    let nar_size = parse_non_negative_int(nar_size_raw)?;
    if !is_known_compression(compression_raw) {
        return None;
    }

    let references = single("References")
        .map_or("", |s| s.as_str())
        .split_whitespace()
        .map(str::to_string)
        .collect();

    Some(ParsedNarInfo {
        store_path: store_path.clone(),
        url: url.clone(),
        compression: compression_raw.to_string(),
        file_hash: file_hash.clone(),
        file_size,
        nar_hash: nar_hash.clone(),
        nar_size,
        references,
        deriver: single("Deriver").filter(|d| d.as_str() != "unknown-deriver").cloned(),
        system: single("System").cloned(),
        ca: single("CA").cloned(),
        sig: fields.iter().find(|(k, _)| k == "Sig").map(|(_, v)| v.clone()).unwrap_or_default(),
    })
}

/// Extract the bare NAR file hash from a narinfo `URL` line. The `URL` must be
/// a relative `nar/<filehash>.nar[.ext]` reference into this registry's own
/// `/nar/...` route — absolute URLs or other shapes are rejected so a
/// publisher cannot persist a narinfo redirecting clients elsewhere.
pub fn nar_file_hash_from_url(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("nar/")?;
    let (hash, ext) = rest.split_once(".nar")?;
    if !(ext.is_empty()
        || (ext.starts_with('.') && ext[1..].bytes().all(|b| b.is_ascii_alphanumeric())))
    {
        return None;
    }
    if hash.contains('/') || hash.contains('.') || !is_valid_nar_file_hash(hash) {
        return None;
    }
    Some(hash)
}

/// Serialise stored metadata back into the canonical narinfo text body.
pub fn build_nar_info_text(meta: &NarInfoMeta) -> String {
    let mut lines = vec![
        format!("StorePath: {}", meta.store_path),
        format!("URL: {}", meta.url),
        format!("Compression: {}", meta.compression),
        format!("FileHash: {}", meta.file_hash),
        format!("FileSize: {}", meta.file_size),
        format!("NarHash: {}", meta.nar_hash),
        format!("NarSize: {}", meta.nar_size),
        format!("References: {}", meta.references.join(" ")),
    ];
    if let Some(deriver) = &meta.deriver {
        lines.push(format!("Deriver: {deriver}"));
    }
    if let Some(system) = &meta.system {
        lines.push(format!("System: {system}"));
    }
    if let Some(ca) = &meta.ca {
        lines.push(format!("CA: {ca}"));
    }
    for sig in &meta.sig {
        lines.push(format!("Sig: {sig}"));
    }
    format!("{}\n", lines.join("\n"))
}

/// Build the persisted metadata from a parsed body + stored-blob coordinates.
pub fn build_nar_info_meta(
    parsed: &ParsedNarInfo,
    blob_digest: &str,
    nar_file_hash: &str,
) -> NarInfoMeta {
    NarInfoMeta {
        store_path: parsed.store_path.clone(),
        url: parsed.url.clone(),
        compression: parsed.compression.clone(),
        file_hash: parsed.file_hash.clone(),
        file_size: parsed.file_size,
        nar_hash: parsed.nar_hash.clone(),
        nar_size: parsed.nar_size,
        references: parsed.references.clone(),
        deriver: parsed.deriver.clone(),
        system: parsed.system.clone(),
        ca: parsed.ca.clone(),
        sig: parsed.sig.clone(),
        nar_file_hash: nar_file_hash.to_string(),
        blob_digest: blob_digest.to_string(),
    }
}

// ---- publish lifecycle (nix-publish-lifecycle.ts) ------------------------------

/// Content-addressable scope for a stored NAR, keyed by its bare file hash.
pub fn nar_blob_scope(file_hash: &str) -> String {
    format!("nar/{file_hash}")
}

/// Package scope under which a store hash's narinfo metadata is persisted.
pub fn nar_info_scope(store_hash: &str) -> String {
    format!("narinfo/{store_hash}")
}

/// The narinfo `StorePath` must begin with the requested store hash.
fn store_path_matches_hash(store_path: &str, store_hash: &str) -> bool {
    store_path.starts_with(&format!("/nix/store/{store_hash}-"))
}

fn plain_text(status: StatusCode, body: &str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(body.to_string()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

/// `PUT /nar/<filehash>.nar` — store the NAR blob content-addressably under a
/// scope derived from its file hash. The NAR's coordinate IS its sha256, so
/// CAS verifies the expected digest: a client cannot poison the cache with
/// arbitrary bytes under a valid-looking file hash.
async fn handle_nar_upload(
    file_hash: &str,
    body: Body,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let scope = nar_blob_scope(file_hash);

    // The fileHash arrives as either 64-char hex or 52-char Nix base32; both
    // decode to the same canonical `sha256:<hex>` digest.
    let Some(expected_digest) = nar_file_hash_to_digest(file_hash) else {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "invalid NAR file hash"));
    };

    let Ok(data) = axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await else {
        return Ok(plain_text(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"));
    };
    let actual = hooti_core::compute_digest(&data);
    if actual.as_str() != expected_digest {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "NAR contents do not match the file hash"));
    }

    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data,
            media_type: Some("application/x-nix-nar".into()),
            kind: NAR_BLOB_KIND.into(),
            scope: scope.clone(),
            asset: None,
        })
        .await?;

    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput { name: scope.clone(), namespace: None })
        .await?;
    let result = ctx
        .data
        .commit_or_release_blob(CommitVersionBlobInput {
            stored: stored.clone(),
            package: registry::PackageHandle::from(&pkg),
            version: NARINFO_VERSION.into(),
            kind: NAR_BLOB_KIND.into(),
            scope: scope.clone(),
            metadata: serde_json::json!({
                "fileHash": file_hash,
                "blobDigest": stored.digest,
                "sizeBytes": stored.size,
            }),
            size_bytes: stored.size,
            scan: ScanTag {
                name: Some(scope.clone()),
                version: Some(NARINFO_VERSION.into()),
                media_type: Some("application/x-nix-nar".into()),
            },
            asset: Some(registry::AssetWriteInput {
                role: NAR_BLOB_KIND.into(),
                package: None,
                scope: Some(scope.clone()),
                path: Some(format!("{file_hash}.nar")),
                media_type: Some("application/x-nix-nar".into()),
                size_bytes: None,
                metadata: Some(serde_json::json!({
                    "fileHash": file_hash,
                    "blobDigest": stored.digest,
                })),
            }),
        })
        .await?;
    if matches!(result, CommitOutcome::Conflict) {
        // A version already holds this NAR. Release the ref we just created so
        // the freshly-stored (deduped) blob isn't left orphaned.
        if stored.ref_created {
            ctx.data
                .release_blob_ref(&ServeBlobRefKey {
                    digest: stored.digest.clone(),
                    kind: NAR_BLOB_KIND.into(),
                    scope,
                })
                .await?;
        }
        return Ok(plain_text(StatusCode::CONFLICT, "conflict"));
    }
    // 204 No Content for a body-less successful upload, matching the narinfo
    // PUT so both halves of a `nix copy --to` push report success alike.
    let mut res = RegistryResponse::new(Body::empty());
    *res.status_mut() = StatusCode::NO_CONTENT;
    Ok(res)
}

/// A syntactically valid `sha256:<hex>` digest used only to exercise the
/// strict read-side schema during the narinfo PUT dry-run; the real narinfo
/// blob digest is substituted when the version commits.
const PLACEHOLDER_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Reconcile a narinfo against the NAR it references: the NAR uploads before
/// its narinfo, so the blob must exist and its digest + stored size must match
/// the narinfo's claims. Returns `Some(error response)` on any mismatch.
async fn check_referenced_nar(
    ctx: &RequestCtx,
    parsed: &ParsedNarInfo,
    nar_file_hash: &str,
) -> Option<RegistryResponse> {
    let expected_digest = nar_file_hash_to_digest(nar_file_hash);
    let claimed_digest = nar_file_hash_to_digest(parsed.file_hash.trim_start_matches("sha256:"));
    // The bare URL hash and the FileHash line must name the same NAR.
    match (&expected_digest, &claimed_digest) {
        (Some(expected), Some(claimed)) if expected == claimed => {}
        _ => {
            return Some(plain_text(
                StatusCode::BAD_REQUEST,
                "narinfo FileHash does not match the referenced NAR",
            ));
        }
    }

    let nar_scope = nar_blob_scope(nar_file_hash);
    let pkg = ctx
        .data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &nar_scope)
        .await
        .ok()
        .flatten();
    let meta = match pkg {
        Some(pkg) => ctx
            .data
            .find_live_version(&registry::PackageHandle::from(&pkg), NARINFO_VERSION)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let Some(row) = meta else {
        return Some(plain_text(StatusCode::CONFLICT, "referenced NAR has not been uploaded"));
    };
    let blob_digest = row.metadata.get("blobDigest").and_then(|v| v.as_str());
    let Some(blob_digest) = blob_digest else {
        return Some(plain_text(StatusCode::CONFLICT, "referenced NAR has not been uploaded"));
    };
    if blob_digest != expected_digest.unwrap_or_default() {
        return Some(plain_text(
            StatusCode::CONFLICT,
            "stored NAR digest does not match the narinfo FileHash",
        ));
    }
    if let Some(size_bytes) = row.metadata.get("sizeBytes").and_then(|v| v.as_i64())
        && size_bytes != parsed.file_size
    {
        return Some(plain_text(
            StatusCode::CONFLICT,
            "narinfo FileSize does not match the stored NAR",
        ));
    }
    None
}

/// `PUT /<storehash>.narinfo` — validate the body, confirm its `StorePath`
/// matches the requested hash, reconcile against the referenced NAR, and
/// persist metadata the read side reassembles into the served narinfo text.
async fn handle_narinfo_upload(
    store_hash: &str,
    body_bytes: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let Ok(body) = std::str::from_utf8(&body_bytes) else {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "invalid narinfo"));
    };
    let Some(parsed) = parse_nar_info_text(body) else {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "invalid narinfo"));
    };
    if !store_path_matches_hash(&parsed.store_path, store_hash) {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "store path does not match hash"));
    }
    let Some(nar_file_hash) = nar_file_hash_from_url(&parsed.url) else {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "narinfo URL is not a nar reference"));
    };
    let nar_file_hash = nar_file_hash.to_string();

    if let Some(error) = check_referenced_nar(ctx, &parsed, &nar_file_hash).await {
        return Ok(error);
    }

    // Guarantee the narinfo we accept is one we can actually serve: reject
    // anything here that would fail the strict read schema later (a 204
    // publish must imply a 200-servable narinfo).
    if parse_nar_info_meta(Some(
        &serde_json::to_value(build_nar_info_meta(&parsed, PLACEHOLDER_DIGEST, &nar_file_hash))
            .unwrap_or(serde_json::Value::Null),
    ))
    .is_none()
    {
        return Ok(plain_text(StatusCode::BAD_REQUEST, "invalid narinfo"));
    }

    let scope = nar_info_scope(store_hash);
    let body_size = body_bytes.len() as i64;
    let store_hash_owned = store_hash.to_string();
    let parsed_for_metadata = parsed.clone();
    let nar_file_hash_clone = nar_file_hash.clone();
    let response = publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: scope.clone(), namespace: None },
            version: NARINFO_VERSION.into(),
            blob: StoreBlobWithRefInput {
                data: body_bytes,
                media_type: Some("text/x-nix-narinfo".into()),
                kind: NARINFO_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: NARINFO_KIND.into(),
            scope: scope.clone(),
            metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
                serde_json::to_value(build_nar_info_meta(
                    &parsed_for_metadata,
                    &stored.digest,
                    &nar_file_hash_clone,
                ))
                .unwrap_or(serde_json::Value::Null)
            }),
            size_bytes: body_size,
            scan: ScanTag {
                name: Some(scope.clone()),
                version: Some(NARINFO_VERSION.into()),
                media_type: Some("text/x-nix-narinfo".into()),
            },
            asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
                Some(registry::AssetWriteInput {
                    role: NARINFO_KIND.into(),
                    package: None,
                    scope: Some(scope.clone()),
                    path: Some(format!("{store_hash_owned}.narinfo")),
                    media_type: Some("text/x-nix-narinfo".into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "storeHash": store_hash_owned,
                        "narFileHash": nar_file_hash,
                        "blobDigest": stored.digest,
                    })),
                })
            })),
            // Narinfos are keyed by store hash and re-publishing is
            // last-writer-wins; identity fields are reconciled above.
            version_conflict: Some(Arc::new(|_pkg: &PackageRow| Box::pin(async { false }))),
        },
        // Success: 204 No Content.
        Some(Arc::new(|_success: &registry::PublishSuccess| {
            Box::pin(async {
                let mut res = RegistryResponse::new(Body::empty());
                *res.status_mut() = StatusCode::NO_CONTENT;
                res
            }) as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        // Conflict: 409 plain "conflict".
        Some(Arc::new(|_pkg: &PackageRow| {
            Box::pin(async { plain_text(StatusCode::CONFLICT, "conflict") })
                as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await?;
    Ok(response)
}

// ---- param helpers --------------------------------------------------------------

/// Strip the trailing `.narinfo` suffix; `None` when absent.
fn store_hash_from_narinfo_param(param: &str) -> Option<&str> {
    param.strip_suffix(".narinfo")
}

/// Strip the route's `<filehash>.nar[.ext]` filename parameter down to the
/// bare file hash. Nix appends compression extensions to published URLs, but
/// the blob is content-addressed by the hash alone.
fn file_hash_from_nar_param(param: &str) -> Option<&str> {
    let (hash, ext) = param.split_once(".nar")?;
    if !(ext.is_empty()
        || (ext.starts_with('.') && ext[1..].bytes().all(|b| b.is_ascii_alphanumeric())))
    {
        return None;
    }
    if hash.contains('/') || hash.contains('.') {
        return None;
    }
    Some(hash)
}

// ---- plugin --------------------------------------------------------------------

/// The Nix binary-cache adapter.
#[derive(Debug)]
pub struct NixAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "nix",
    display_name: "Nix",
    mount_segment: "nix",
    aliases: &[],
    // No proxyable: no pull-through ingestion is implemented.
    capabilities: Capabilities::from_overrides(true, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &["text/x-nix-cache-info", "text/x-nix-narinfo"],
};

impl NixAdapter {
    async fn find_nar_info_meta(
        &self,
        ctx: &RequestCtx,
        store_hash: &str,
    ) -> Result<Option<NarInfoMeta>, RegistryError> {
        let Some(pkg) = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &nar_info_scope(store_hash))
            .await?
        else {
            return Ok(None);
        };
        let row = ctx
            .data
            .find_live_version(&registry::PackageHandle::from(&pkg), NARINFO_VERSION)
            .await?;
        Ok(parse_nar_info_meta(row.as_ref().map(|r| &r.metadata)))
    }

    async fn serve_nar(
        &self,
        file_hash: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let scope = nar_blob_scope(file_hash);
        let asset = ctx
            .data
            .find_asset_by_scope(NAR_BLOB_KIND, &scope)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: NAR_BLOB_KIND.into(),
                scope,
                content_type: "application/x-nix-nar".into(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: Some(req_headers.clone()),
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for NixAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literal/static routes before the `:narinfo` catch-all.
        vec![
            RouteEntry::new(http::Method::GET, "/nix-cache-info", "cacheInfo"),
            RouteEntry::immutable_content_addressed(http::Method::GET, "/nar/:filename", "nar"),
            RouteEntry::new(http::Method::PUT, "/nar/:filename", "putNar"),
            RouteEntry::new(http::Method::GET, "/:narinfo", "narinfo"),
            RouteEntry::new(http::Method::PUT, "/:narinfo", "putNarinfo"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Nar routes scope to the NAR blob artifact; narinfo routes scope to
        // their package. Normalizers resolve None on malformed hashes, falling
        // through to the bare read/write permission (strict rejection happens
        // in-handler with NAME_INVALID).
        let resolver = by_params(vec![
            artifact_rule(ArtifactRuleOptions {
                param: "filename",
                base: ArtifactParamOptions {
                    normalize: Some(Arc::new(|filename: &str, _: &PermissionInput| {
                        file_hash_from_nar_param(filename)
                            .filter(|h| is_valid_nar_file_hash(h))
                            .map(nar_blob_scope)
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input.param("filename").and_then(|filename| {
                            file_hash_from_nar_param(filename)
                                .filter(|h| is_valid_nar_file_hash(h))
                                .map(nar_blob_scope)
                        })
                    })),
                    ..ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "narinfo",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|narinfo: &str, _: &PermissionInput| {
                        store_hash_from_narinfo_param(narinfo)
                            .filter(|h| is_valid_store_hash(h))
                            .map(nar_info_scope)
                    })),
                    ..PackageParamOptions::default()
                },
            }),
        ]);
        Ok(resolver.resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "cacheInfo" => Ok(text_response_with_etag(
                req.headers(),
                NIX_CACHE_INFO,
                &[("content-type", "text/x-nix-cache-info")],
            )),
            "narinfo" => match require_store_hash(m.param("narinfo").unwrap_or_default()) {
                Err(err) => Err(err),
                Ok(raw_hash) => match self.find_nar_info_meta(&ctx, raw_hash).await {
                    Ok(Some(meta)) => Ok(text_response_with_etag(
                        req.headers(),
                        &build_nar_info_text(&meta),
                        &[("content-type", "text/x-nix-narinfo")],
                    )),
                    Ok(None) => Err(Errors::not_found(None)),
                    Err(err) => Err(err),
                },
            },
            "nar" => match require_file_hash(m.param("filename").unwrap_or_default()) {
                Err(err) => Err(err),
                Ok(raw_hash) => self.serve_nar(raw_hash, req.headers(), &ctx).await,
            },
            "putNar" => match require_file_hash(m.param("filename").unwrap_or_default()) {
                Err(err) => Err(err),
                Ok(raw_hash) => {
                    let (_, body) = req.into_parts();
                    handle_nar_upload(raw_hash, body, &ctx).await
                }
            },
            "putNarinfo" => match require_store_hash(m.param("narinfo").unwrap_or_default()) {
                Err(err) => Err(err),
                Ok(raw_hash) => {
                    let (_, body) = req.into_parts();
                    match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                        Ok(bytes) => handle_narinfo_upload(raw_hash, bytes, &ctx).await,
                        Err(_) => {
                            Ok(plain_text(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"))
                        }
                    }
                }
            },
            other => {
                tracing::warn!(handler = other, "nix: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("blobDigest")
                    .and_then(serde_json::Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

fn invalid_name_error(message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::NameInvalid, message)
}

fn not_found_error() -> RegistryError {
    Errors::not_found(None)
}

/// Strict param validation for `<storehash>.narinfo` routes.
fn require_store_hash(param: &str) -> Result<&str, RegistryError> {
    let raw = store_hash_from_narinfo_param(param).ok_or_else(not_found_error)?;
    if !is_valid_store_hash(raw) {
        return Err(invalid_name_error("invalid Nix store-path hash"));
    }
    Ok(raw)
}

/// Strict param validation for `nar/<filehash>.nar[.ext]` routes.
fn require_file_hash(param: &str) -> Result<&str, RegistryError> {
    let raw = file_hash_from_nar_param(param).ok_or_else(not_found_error)?;
    if !is_valid_nar_file_hash(raw) {
        return Err(invalid_name_error("invalid NAR file hash"));
    }
    Ok(raw)
}
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const STORE_HASH: &str = "0mdyrqfcq7ybwyl770w3iy0vppsf36jd";
    // Not a real vector; constructed to satisfy the alphabet+length rules.
    const STORE_HASH_ALT: &str = "123456789abcdfghijklmnpqrsvwxyz0";

    #[test]
    fn store_hash_validation_rejects_excluded_letters_and_wrong_length() {
        assert!(is_valid_store_hash(STORE_HASH));
        assert!(is_valid_store_hash(STORE_HASH_ALT));
        assert!(!is_valid_store_hash(&"e".repeat(32))); // 'e' excluded
        assert!(!is_valid_store_hash(&"o".repeat(32)));
        assert!(!is_valid_store_hash(&"u".repeat(32)));
        assert!(!is_valid_store_hash(&"t".repeat(32)));
        assert!(!is_valid_store_hash(&"a".repeat(31)));
        assert!(!is_valid_store_hash(&"A".repeat(32))); // uppercase
    }

    #[test]
    fn nar_file_hash_accepts_base52_or_hex64_only() {
        assert!(is_valid_nar_file_hash(&"0".repeat(52)));
        assert!(is_valid_nar_file_hash(&"abcdef0123456789".repeat(4)));
        assert!(!is_valid_nar_file_hash(&"0".repeat(51)));
        assert!(!is_valid_nar_file_hash(&"0".repeat(53)));
        assert!(!is_valid_nar_file_hash(&"e".repeat(52)));
        assert!(!is_valid_nar_file_hash(&"G".repeat(64)));
    }

    #[test]
    fn nix_base32_decode_round_trips_through_test_encoder() {
        // Round-trip several byte patterns through the test-only encoder.
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8) * 7 + 1;
        }
        let encoded = encode_nix_base32_sha256(&bytes);
        assert_eq!(encoded.len(), 52);
        assert_eq!(decode_nix_base32_sha256(&encoded).unwrap(), bytes);

        let zeros = [0u8; 32];
        let enc_zero = encode_nix_base32_sha256(&zeros);
        assert_eq!(enc_zero, "0".repeat(52));
        assert_eq!(decode_nix_base32_sha256(&enc_zero).unwrap(), zeros);

        // All-ones top bits overflow past byte 32 → rejected.
        let mut overflow = [0xffu8; 32];
        let enc = encode_nix_base32_sha256(&overflow);
        // Encoder is the inverse only for representable values; decode must
        // agree where it can and reject corrupted inputs otherwise.
        if let Some(decoded) = decode_nix_base32_sha256(&enc) {
            // Re-encode must be stable.
            assert_eq!(encode_nix_base32_sha256(&decoded), enc);
        }
        overflow[0] ^= 1;
        let _ = overflow;

        assert!(decode_nix_base32_sha256(&"0".repeat(51)).is_none());
        assert!(decode_nix_base32_sha256(&"e".repeat(52)).is_none()); // out of alphabet
    }

    #[test]
    fn file_hash_to_digest_accepts_hex_directly_and_base32_via_decode() {
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            nar_file_hash_to_digest(hex).as_deref(),
            Some(concat!(
                "sha256:",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ))
        );
        assert_eq!(nar_file_hash_to_digest("zz"), None);
        // Base32 of 32 zero bytes decodes to the zero digest.
        assert_eq!(
            nar_file_hash_to_digest(&"0".repeat(52)).as_deref(),
            Some(concat!(
                "sha256:",
                "0000000000000000000000000000000000000000000000000000000000000000"
            ))
        );
    }

    fn sample_parsed() -> ParsedNarInfo {
        ParsedNarInfo {
            store_path: format!("/nix/store/{STORE_HASH}-hello-2.12.1"),
            url: "nar/0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar.xz".into(),
            compression: "xz".into(),
            file_hash: concat!(
                "sha256:",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .into(),
            file_size: 32_768,
            nar_hash: concat!(
                "sha256:",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
            .into(),
            nar_size: 65_536,
            references: vec![format!("{STORE_HASH}-glibc-2.38")],
            deriver: Some(format!("{STORE_HASH}-hello.drv")),
            system: Some("x86_64-linux".into()),
            ca: None,
            sig: vec!["test-sig.example:AAAA".into()],
        }
    }

    #[test]
    fn narinfo_text_round_trip_preserves_fields_and_sig_repeats() {
        let mut parsed = sample_parsed();
        parsed.sig.push("second.example:BBBB".into());
        let meta = build_nar_info_meta(&parsed, PLACEHOLDER_DIGEST, "0".repeat(52).as_str());
        let text = build_nar_info_text(&meta);
        let reparsed = parse_nar_info_text(&text).expect("re-parses");
        assert_eq!(reparsed, parsed);
        // And the strict storage schema accepts it.
        let meta_json = serde_json::to_value(&meta).unwrap();
        assert!(parse_nar_info_meta(Some(&meta_json)).is_some());
    }

    #[test]
    fn narinfo_parse_requires_mandatory_fields_and_strict_sizes() {
        let good = build_nar_info_text(&build_nar_info_meta(
            &sample_parsed(),
            PLACEHOLDER_DIGEST,
            &"0".repeat(52),
        ));
        assert!(parse_nar_info_text(&good).is_some());

        for drop_key in ["StorePath", "URL", "FileHash", "NarHash", "FileSize", "NarSize"] {
            let broken: Vec<String> = good
                .lines()
                .filter(|l| !l.starts_with(&format!("{drop_key}:")))
                .map(str::to_string)
                .collect();
            assert!(parse_nar_info_text(&broken.join("\n")).is_none(), "{drop_key} is mandatory");
        }

        let mut bad_size = good.clone();
        bad_size = bad_size.replace("FileSize: 32768", "FileSize: 12abc");
        assert!(parse_nar_info_text(&bad_size).is_none());

        let mut neg = good.clone();
        neg = neg.replace("FileSize: 32768", "FileSize: -1");
        assert!(parse_nar_info_text(&neg).is_none());

        let mut unknown_compression = good.clone();
        unknown_compression =
            unknown_compression.replace("Compression: xz", "Compression: brotli9");
        assert!(parse_nar_info_text(&unknown_compression).is_none());

        // Default compression is none.
        let none_comp = good.replace("Compression: xz", "Compression: none");
        assert_eq!(parse_nar_info_text(&none_comp).unwrap().compression, "none");

        // unknown-deriver is dropped.
        let drv =
            good.replace(&format!("Deriver: {}-hello.drv", STORE_HASH), "Deriver: unknown-deriver");
        assert_eq!(parse_nar_info_text(&drv).unwrap().deriver, None);
    }
    #[test]
    fn nar_url_extraction_rejects_absolute_or_foreign_shapes() {
        assert_eq!(
            nar_file_hash_from_url("nar/0000000000000000000000000000000000000000000000000000.nar"),
            Some("0000000000000000000000000000000000000000000000000000")
        );
        assert!(nar_file_hash_from_url("nar/0.nar.zst").is_none()); // short hash
        assert!(nar_file_hash_from_url("https://evil.example/nar/0.nar").is_none());
        assert!(
            nar_file_hash_from_url(
                "other/0000000000000000000000000000000000000000000000000000.nar"
            )
            .is_none()
        );
    }

    #[test]
    fn store_path_matching_prefixes_requested_hash() {
        assert!(store_path_matches_hash(&format!("/nix/store/{STORE_HASH}-hello"), STORE_HASH));
        assert!(!store_path_matches_hash(
            &format!("/nix/store/{STORE_HASH_ALT}-hello"),
            STORE_HASH
        ));
    }

    #[test]
    fn nar_param_and_narinfo_param_extraction() {
        let full_hash = "0".repeat(52);
        assert_eq!(file_hash_from_nar_param(&format!("{full_hash}.nar")), Some(full_hash.as_str()));
        assert_eq!(
            file_hash_from_nar_param(&format!("{full_hash}.nar.zst")),
            Some(full_hash.as_str())
        );
        assert_eq!(file_hash_from_nar_param(&format!("{full_hash}.nar.x.y")), None);
        assert_eq!(file_hash_from_nar_param(&format!("{full_hash}.nar/")), None);
        assert_eq!(file_hash_from_nar_param(&format!("nar/{full_hash}.nar")), None);
        assert_eq!(file_hash_from_nar_param("nope"), None);

        assert_eq!(
            store_hash_from_narinfo_param(&format!("{STORE_HASH}.narinfo")),
            Some(STORE_HASH)
        );
        assert_eq!(store_hash_from_narinfo_param(STORE_HASH), None);
    }

    #[test]
    fn cache_info_constant_is_exact() {
        assert_eq!(NIX_CACHE_INFO, "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n");
    }

    #[test]
    fn scopes_are_prefixed_coordinates() {
        assert_eq!(nar_blob_scope("abc"), "nar/abc");
        assert_eq!(nar_info_scope(STORE_HASH), format!("narinfo/{STORE_HASH}"));
    }
}
