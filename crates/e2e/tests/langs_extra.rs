#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Real-CLI registry round-trips for the "extra language" formats, ported 1:1 from
//! tests/e2e/{cran,pub,swift,conan,conda,opam,luarocks,cocoapods}-cli.spec.ts.
//!
//! Hackage/cabal has NO TS spec to port: tests/e2e/README.md documents that there
//! is no Linux cabal round-trip (`cabal` fetches `/package/<pkgid>.tar.gz`, the
//! adapter serves `/package/:id/:file`), so no test ever existed for it.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use e2e::*;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

// ── Shared helpers ──────────────────────────────────────────────────────────

/// Millisecond timestamp in base36, mirroring the TS specs'
/// `Date.now().toString(36)` dynamic names. Alnum-only output is safe for the
/// CRAN/pub/conda/opam/luarocks/cocoapods name grammars (no separators).
fn ts36() -> String {
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut n =
        SystemTime::now().duration_since(UNIX_EPOCH).expect("clock went backwards").as_millis();
    let mut out = Vec::new();
    while n > 0 {
        out.push(digits[(n % 36) as usize]);
        n /= 36;
    }
    String::from_utf8(out).expect("base36 digits")
}

/// mkdtempSync equivalent: a fresh unique directory under the host tmpdir.
fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("{tag}-{}", ts36()));
    fs::create_dir_all(&d).expect("create temp workdir");
    d
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected string field `{key}` in {v}"))
}

fn expect_status(status: u16, want: u16, what: &str) {
    assert_eq!(status, want, "{what}: HTTP {status}, wanted {want}");
}

fn request(
    client: &reqwest::blocking::Client,
    method: reqwest::Method,
    url: &str,
    headers: &[(&str, String)],
    body: Option<Vec<u8>>,
    what: &str,
) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    if let Some(b) = body {
        req = req.body(b);
    }
    let resp = req.send().unwrap_or_else(|e| panic!("{what}: request failed: {e}"));
    let status = resp.status().as_u16();
    let hdrs = resp.headers().clone();
    let bytes = resp.bytes().unwrap_or_else(|e| panic!("{what}: read body: {e}")).to_vec();
    (status, hdrs, bytes)
}

fn json_body(bytes: &[u8], what: &str) -> Value {
    let text = String::from_utf8_lossy(bytes);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{what}: invalid JSON `{text}`: {e}"))
}

/// One multipart/form-data part (the Playwright `multipart: {...}` equivalent).
struct MpPart {
    name: String,
    filename: Option<String>,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}

fn mp_field(name: &str, value: String) -> MpPart {
    MpPart { name: name.into(), filename: None, content_type: None, body: value.into_bytes() }
}

fn mp_file(name: &str, filename: &str, content_type: &'static str, body: Vec<u8>) -> MpPart {
    MpPart {
        name: name.into(),
        filename: Some(filename.into()),
        content_type: Some(content_type),
        body,
    }
}

/// Build a deterministic multipart/form-data body (the harness reqwest build has
/// no `multipart` feature, so we emit the bytes ourselves).
fn multipart(parts: &[MpPart]) -> (String, Vec<u8>) {
    let boundary = format!("hootie2e{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"", p.name)
                .as_bytes(),
        );
        if let Some(f) = &p.filename {
            body.extend_from_slice(format!("; filename=\"{f}\"").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        if let Some(ct) = p.content_type {
            body.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&p.body);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

// ── Binary builders ported from the TS specs ────────────────────────────────

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn md5_hex(data: &[u8]) -> String {
    let mut h = md5::Md5::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

/// Gunzip and return the decompressed bytes as a lossy string (the TS specs
/// assert substrings against the raw tar stream, never untar).
fn gunzip_text(data: &[u8]) -> String {
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out).expect("gunzip index");
    String::from_utf8_lossy(&out).into_owned()
}

const TAR_BLOCK: usize = 512;

/// One ustar record (regular file `"0"` or directory `"5"`), matching the
/// tarEntry/tarRecord builders in the TS specs byte-for-byte.
fn tar_entry(path: &str, data: &[u8], is_dir: bool) -> Vec<u8> {
    let octal = |v: u64, w: usize| {
        let s = format!("{:o}", v);
        let mut pad = vec![b'0'; w - 1 - s.len()];
        pad.extend_from_slice(s.as_bytes());
        pad.push(b'\0');
        pad
    };
    let mut header = vec![0u8; TAR_BLOCK];
    let put = |h: &mut [u8], off: usize, s: &[u8]| h[off..off + s.len()].copy_from_slice(s);
    put(&mut header, 0, path.as_bytes());
    put(&mut header, 100, &octal(if is_dir { 0o755 } else { 0o644 }, 8));
    put(&mut header, 108, &octal(0, 8));
    put(&mut header, 116, &octal(0, 8));
    put(&mut header, 124, &octal(data.len() as u64, 12));
    put(&mut header, 136, &octal(0, 12));
    header[156] = if is_dir { b'5' } else { b'0' };
    put(&mut header, 257, b"ustar\0");
    put(&mut header, 263, b"00");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    put(&mut header, 148, format!("{:06o}\0 ", sum).as_bytes());

    let padded = data.len().div_ceil(TAR_BLOCK) * TAR_BLOCK;
    let mut out = vec![0u8; TAR_BLOCK + padded];
    out[..TAR_BLOCK].copy_from_slice(&header);
    out[TAR_BLOCK..TAR_BLOCK + data.len()].copy_from_slice(data);
    out
}

/// Minimal tar archive: records + two-block zero trailer.
fn build_tar(entries: &[(String, Vec<u8>, bool)]) -> Vec<u8> {
    let mut out: Vec<u8> = entries.iter().flat_map(|(p, d, dir)| tar_entry(p, d, *dir)).collect();
    out.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// STORE-method (uncompressed) zip, a direct port of the TS buildStoreZip.
fn build_store_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut locals: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let crc = crc32(data);
        let size = data.len() as u32;
        let offset = locals.len() as u32;
        put_u32(&mut locals, 0x0403_4B50);
        put_u16(&mut locals, 20);
        put_u16(&mut locals, 0);
        put_u16(&mut locals, 0);
        put_u16(&mut locals, 0);
        put_u16(&mut locals, 0);
        put_u32(&mut locals, crc);
        put_u32(&mut locals, size);
        put_u32(&mut locals, size);
        put_u16(&mut locals, name.len() as u16);
        put_u16(&mut locals, 0);
        locals.extend_from_slice(name.as_bytes());
        locals.extend_from_slice(data);

        put_u32(&mut central, 0x0201_4B50);
        put_u16(&mut central, 20);
        put_u16(&mut central, 20);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u32(&mut central, crc);
        put_u32(&mut central, size);
        put_u32(&mut central, size);
        put_u16(&mut central, name.len() as u16);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u32(&mut central, 0);
        put_u32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let mut eocd = Vec::new();
    put_u32(&mut eocd, 0x0605_4B50);
    put_u16(&mut eocd, 0);
    put_u16(&mut eocd, 0);
    put_u16(&mut eocd, entries.len() as u16);
    put_u16(&mut eocd, entries.len() as u16);
    put_u32(&mut eocd, central.len() as u32);
    put_u32(&mut eocd, locals.len() as u32);
    put_u16(&mut eocd, 0);
    let mut out = locals;
    out.extend_from_slice(&central);
    out.extend_from_slice(&eocd);
    out
}

/// Minimal valid RFC 8878 zstd frame: one RAW (uncompressed) block — the zstd
/// equivalent of deflate "stored". micromamba decodes these natively at install.
fn zstd_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 128 * 1024, "raw zstd block limit");
    let mut out = Vec::with_capacity(payload.len() + 24);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // magic, little-endian
    out.push(0xE0); // FCS field size code 3 (8-byte size) + Single_Segment_flag
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // frame content size
    let hdr = 1u32 | ((payload.len() as u32) << 3); // last_block=1, type=Raw(0), size
    out.extend_from_slice(&hdr.to_le_bytes()[..3]);
    out.extend_from_slice(payload);
    out
}

// ── CRAN ────────────────────────────────────────────────────────────────────

// CRAN has no Linux publish CLI (uploading is a hootifactory extension, like apt),
// so we build a REAL source tarball with `R CMD build`, PUT it over plain HTTP,
// then consume it with the real R client (`Rscript -e 'install.packages(...)'`).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn cran_build_put_install_packages_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "cran-cli", "moduleId": "cran", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();
    let token = create_token(&o, json!({"name": "cran"}));
    let token = str_field(&token, "secret").to_string();
    assert!(token.starts_with("hoot_"), "token should start with hoot_, got {token}");

    // CRAN names are letters/digits/dots only (no `-`/`_`); a base-36 timestamp is safe.
    let id = ts36();
    let pkg = format!("hootcran{id}");
    let version = "1.0.0";
    let filename = format!("{pkg}_{version}.tar.gz");

    // Build a REAL CRAN source tarball with `R CMD build` so install.packages accepts it.
    let work = fresh_dir("hoot-cran-pub");
    let pkg_dir = work.join(&pkg);
    fs::create_dir_all(pkg_dir.join("R")).expect("pkg dirs");
    fs::write(
        pkg_dir.join("DESCRIPTION"),
        format!(
            "Package: {pkg}\n\
             Version: {version}\n\
             Title: Hootifactory CRAN e2e {id}\n\
             Description: A trivial pure-R package for the hootifactory CRAN round-trip test.\n\
             License: MIT\n\
             Author: e2e <e2e@hootifactory.test>\n\
             Maintainer: e2e <e2e@hootifactory.test>\n"
        ),
    )
    .unwrap();
    fs::write(pkg_dir.join("NAMESPACE"), "exportPattern(\"^[[:alpha:]]+\")\n").unwrap();
    fs::write(pkg_dir.join("R").join("hello.R"), format!("hello <- function() \"{pkg}\"\n"))
        .unwrap();

    // `R CMD build <pkg>` emits `<pkg>_<version>.tar.gz` into the working dir.
    let work_s = work.display().to_string();
    let build_out = docker_run(
        cli_image("cran"),
        &["R", "CMD", "build", &pkg],
        DockerRunOpts {
            cwd: Some(work_s.clone()),
            env: vec![("HOME".into(), work_s.clone())],
            ..Default::default()
        },
    );
    assert!(build_out.contains(&filename), "R CMD build output missing {filename}:\n{build_out}");
    let tarball =
        fs::read(work.join(&filename)).unwrap_or_else(|e| panic!("built tarball {filename}: {e}"));

    // Publish via raw HTTP PUT (owner session authorizes the write); body is the bare
    // gzip, not multipart. Route: PUT /src/contrib/:filename.
    let put_url = format!("{}/{mount}/src/contrib/{filename}", o.base);
    let (put_status, _, put_bytes) = request(
        &o.client,
        reqwest::Method::PUT,
        &put_url,
        &[("content-type", "application/gzip".into())],
        Some(tarball),
        "PUT cran tarball",
    );
    expect_status(put_status, 201, "PUT cran tarball");
    let put_json = json_body(&put_bytes, "PUT cran response");
    assert_eq!(put_json["ok"], json!(true), "PUT cran response ok: {put_json}");
    assert_eq!(put_json["package"], json!(pkg), "PUT cran package: {put_json}");
    assert_eq!(put_json["version"], json!(version), "PUT cran version: {put_json}");

    // The regenerated PACKAGES index advertises the package with an MD5sum line
    // (install.packages verifies the downloaded tarball against it).
    let (idx_status, _, idx_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/src/contrib/PACKAGES", o.base),
        &[],
        None,
        "GET PACKAGES",
    );
    expect_status(idx_status, 200, "GET PACKAGES");
    let index_text = String::from_utf8_lossy(&idx_bytes);
    assert!(
        index_text.contains(&format!("Package: {pkg}")),
        "PACKAGES missing package:\n{index_text}"
    );
    assert!(
        index_text.contains(&format!("Version: {version}")),
        "PACKAGES missing version:\n{index_text}"
    );
    assert!(index_text.contains("MD5sum: "), "PACKAGES missing MD5sum:\n{index_text}");

    // The stored tarball is downloadable as application/gzip.
    let (dl_status, dl_headers, _dl_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/src/contrib/{filename}", o.base),
        &[],
        None,
        "GET cran tarball",
    );
    expect_status(dl_status, 200, "GET cran tarball");
    let ct = dl_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(ct.contains("application/gzip"), "download content-type was {ct}");

    // Consume with the real R client over plain HTTP. install.packages wants the repo
    // ROOT (it appends `src/contrib/...` itself), so pass the URL WITHOUT `/src/contrib`.
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let repo_url = format!("{reachable}/{mount}");
    let consumer = fresh_dir("hoot-cran-c");
    let consumer_s = consumer.display().to_string();
    let script = format!(
        "dir.create('lib'); \
         options(download.file.method='libcurl'); \
         install.packages('{pkg}', repos='{repo_url}', type='source', lib='lib'); \
         library('{pkg}', lib.loc='lib'); \
         stopifnot(hello() == '{pkg}'); \
         cat('INSTALLED_OK\\n')"
    );
    let out = docker_run(
        cli_image("cran"),
        &["Rscript", "-e", &script],
        DockerRunOpts {
            cwd: Some(consumer_s),
            env: vec![("HOME".into(), consumer.display().to_string())],
            ..Default::default()
        },
    );
    assert!(out.contains("INSTALLED_OK"), "R install round-trip failed:\n{out}");
}

// ── pub (Dart) ──────────────────────────────────────────────────────────────

// The real Dart `pub` client both publishes (`dart pub publish`, the 3-step
// newUpload flow) and consumes (`dart pub get` from a `hosted:` dependency).
// pub allows plain HTTP only for loopback hosts; the harness's --network host
// keeps 127.0.0.1, which satisfies that exception, so no TLS is needed.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn pub_publish_and_get_roundtrip_hosted_package() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "pub-cli", "moduleId": "pub", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();
    let tok = create_token(&o, json!({"name": "pub"}));
    let token = str_field(&tok, "secret").to_string();

    // pub matches the stored token by host+path, so the publish_to / token-add /
    // hosted: URL must all be the exact repo-mount origin+path.
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let hosted_url = format!("{reachable}/{mount}");

    let id = ts36();
    let name = format!("hootpkg{id}"); // PubPackageNameSchema: ^[a-z0-9_]+$
    let version = "1.0.0";

    // Scaffold a minimal publishable package on the host.
    let pub_dir = fresh_dir("hoot-pub-pub");
    let pub_s = pub_dir.display().to_string();
    fs::create_dir_all(pub_dir.join("lib")).unwrap();
    fs::write(
        pub_dir.join("pubspec.yaml"),
        format!(
            "name: {name}\n\
             version: {version}\n\
             description: hootifactory pub e2e package\n\
             environment:\n\
             \x20 sdk: '>=3.0.0 <4.0.0'\n\
             publish_to: {hosted_url}\n"
        ),
    )
    .unwrap();
    fs::write(pub_dir.join("lib").join(format!("{name}.dart")), "int hoot() => 1;\n").unwrap();
    fs::write(pub_dir.join("CHANGELOG.md"), format!("## {version}\n\n- initial release\n"))
        .unwrap();
    fs::write(pub_dir.join("README.md"), format!("# {name}\n")).unwrap();
    // `dart pub publish` validation requires a LICENSE file in the package root.
    fs::write(pub_dir.join("LICENSE"), "MIT License\n\nCopyright (c) 2026 hootifactory e2e\n")
        .unwrap();

    // Register the bearer token non-interactively (the --env-var form persists
    // only the host->env-var-NAME mapping; HOOT_PUB_TOKEN must be present on
    // every later dart invocation), then publish with --force (no TTY prompt).
    let pub_env = vec![("HOME".into(), pub_s.clone()), ("HOOT_PUB_TOKEN".into(), token.clone())];
    let script = format!(
        "set -e\n\
         dart pub token add \"{hosted_url}\" --env-var HOOT_PUB_TOKEN\n\
         dart pub publish --force"
    );
    docker_run(
        cli_image("dart"),
        &["-c", &script],
        DockerRunOpts {
            cwd: Some(pub_s.clone()),
            entrypoint: Some("bash".into()),
            env: pub_env,
            ..Default::default()
        },
    );

    // Server-side: the listing surfaces the published version + archive.
    let (list_status, list_headers, list_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/api/packages/{name}", o.base),
        &[],
        None,
        "GET pub listing",
    );
    expect_status(list_status, 200, "GET pub listing");
    let ct = list_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert_eq!(ct, "application/vnd.pub.v2+json", "listing content-type was {ct}");
    let listing = json_body(&list_bytes, "pub listing");
    assert_eq!(listing["name"], json!(name), "listing name: {listing}");
    assert_eq!(listing["latest"]["version"], json!(version), "listing latest: {listing}");
    let archive_url_field = listing["latest"]["archive_url"].as_str().unwrap_or_default();
    assert!(
        archive_url_field.contains(&format!("/api/archives/{name}-{version}.tar.gz")),
        "archive_url was {archive_url_field}"
    );
    let sha_field = listing["latest"]["archive_sha256"].as_str().unwrap_or_default();
    assert!(
        regex::Regex::new(r"^[a-f0-9]{64}$").unwrap().is_match(sha_field),
        "archive_sha256 was {sha_field}"
    );

    // Server-side: the archive download route serves the stored gzip blob.
    let (arch_status, _, arch_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/api/archives/{name}-{version}.tar.gz", o.base),
        &[],
        None,
        "GET pub archive",
    );
    expect_status(arch_status, 200, "GET pub archive");
    assert!(!arch_bytes.is_empty(), "pub archive body empty");

    // Consume with the real pub client from a fresh consumer package. The public
    // repo allows anonymous reads, so no token-add is required here.
    let consumer = fresh_dir("hoot-pub-consumer");
    let consumer_s = consumer.display().to_string();
    fs::write(
        consumer.join("pubspec.yaml"),
        format!(
            "name: consumer\n\
             version: 1.0.0\n\
             environment:\n\
             \x20 sdk: '>=3.0.0 <4.0.0'\n\
             dependencies:\n\
             \x20 {name}:\n\
             \x20   hosted: {hosted_url}\n\
             \x20   version: ^{version}\n"
        ),
    )
    .unwrap();
    let out = docker_run(
        cli_image("dart"),
        &["-c", "dart pub get"],
        DockerRunOpts {
            cwd: Some(consumer_s),
            entrypoint: Some("bash".into()),
            env: vec![
                ("HOME".into(), consumer.display().to_string()),
                ("HOOT_PUB_TOKEN".into(), token),
            ],
            ..Default::default()
        },
    );
    // `dart pub get` resolved + downloaded our package (it prints "+ <name> <ver>"
    // / "Changed 1 dependency!"); the package_config + lockfile below are the proof.
    assert!(out.contains(&name), "dart pub get output missing {name}:\n{out}");

    // Client-side: pub resolved the package config and locked our version.
    let config = consumer.join(".dart_tool/package_config.json");
    let config_text = fs::read_to_string(&config)
        .unwrap_or_else(|e| panic!("package_config.json missing ({e}) — pub did not resolve"));
    assert!(config_text.contains(&name), "package_config.json missing {name}");
    let lock = fs::read_to_string(consumer.join("pubspec.lock")).expect("pubspec.lock");
    assert!(lock.contains(&name), "pubspec.lock missing {name}");
}

// ── Swift ───────────────────────────────────────────────────────────────────

// `swift package-registry publish` cannot authenticate over plain HTTP (its
// `login` force-rewrites the URL to https), so we build the SE-0292 source
// archive with the real `swift package archive-source` and PUT it over raw HTTP
// (multipart `source-archive`, Bearer token), then CONSUME with the real
// `swift package resolve` against the public repo (anonymous reads).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn swift_archive_source_put_resolve_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "swift-cli", "moduleId": "swift", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();
    let tok = create_token(&o, json!({"name": "swift"}));
    let token = str_field(&tok, "secret").to_string();

    // The Swift package identity is `<scope>.<name>` (lowercased server-side).
    let id = ts36();
    let scope = "hoot";
    let name = format!("Widget{id}");
    let version = "1.0.0";
    let package_id = format!("{scope}.{name}");
    let lower_id = package_id.to_lowercase();
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let registry_url = format!("{reachable}/{mount}");

    // A minimal buildable SwiftPM package; `archive-source` zips it.
    let pkg_dir = fresh_dir("hoot-swift-pub");
    let pkg_s = pkg_dir.display().to_string();
    fs::write(
        pkg_dir.join("Package.swift"),
        format!(
            "// swift-tools-version:5.9\n\
             import PackageDescription\n\
             let package = Package(\n\
             \x20 name: \"{name}\",\n\
             \x20 products: [.library(name: \"{name}\", targets: [\"{name}\"])],\n\
             \x20 targets: [.target(name: \"{name}\")]\n\
             )\n"
        ),
    )
    .unwrap();
    fs::create_dir_all(pkg_dir.join("Sources").join(&name)).unwrap();
    fs::write(pkg_dir.join("Sources").join(&name).join("Widget.swift"), "public let widget = 1\n")
        .unwrap();

    // Build the source archive with the real SwiftPM tool (it shells out to `zip`,
    // which the base image lacks — install it in the same container).
    docker_run(
        cli_image("swift"),
        &[
            "-c",
            "apt-get update -qq && apt-get install -y -qq zip >/dev/null && swift package archive-source --output archive.zip",
        ],
        DockerRunOpts {
            cwd: Some(pkg_s),
            entrypoint: Some("bash".into()),
            // Root installs the image's missing `zip`; rootless Podman maps
            // container root to the invoking host user for the bind mount.
            user: Some("root"),
            env: vec![("HOME".into(), pkg_dir.display().to_string())],
            ..Default::default()
        },
    );
    let archive_zip =
        fs::read(pkg_dir.join("archive.zip")).expect("swift archive-source produced archive.zip");

    // Publish via raw HTTP (multipart `source-archive`, Bearer token). The adapter
    // stores the archive, extracts Package.swift, and computes the checksum.
    let (ct, mp_body) =
        multipart(&[mp_file("source-archive", "source.zip", "application/zip", archive_zip)]);
    let (publish_status, _, _) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/{scope}/{name}/{version}", o.base),
        &[("authorization", format!("Bearer {token}")), ("content-type", ct)],
        Some(mp_body),
        "PUT swift release",
    );
    expect_status(publish_status, 201, "PUT swift release");

    // Server-side: the release is listed and exposes the lowercased id + a 64-hex
    // source-archive checksum, and the .zip downloads with a sha-256 digest header.
    let (list_status, list_headers, list_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{scope}/{name}", o.base),
        &[],
        None,
        "GET swift releases",
    );
    expect_status(list_status, 200, "GET swift releases");
    let cv = list_headers.get("content-version").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert_eq!(cv, "1", "content-version header was {cv}");
    let list = json_body(&list_bytes, "swift releases");
    assert!(
        !list["releases"][version]["url"].as_str().unwrap_or_default().is_empty(),
        "releases[{version}].url missing: {list}"
    );

    let (_, _, meta_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{scope}/{name}/{version}", o.base),
        &[],
        None,
        "GET swift metadata",
    );
    let meta = json_body(&meta_bytes, "swift metadata");
    assert_eq!(meta["id"], json!(lower_id), "metadata id: {meta}");
    assert_eq!(meta["version"], json!(version), "metadata version: {meta}");
    assert_eq!(meta["resources"][0]["name"], json!("source-archive"), "resource name: {meta}");
    assert_eq!(meta["resources"][0]["type"], json!("application/zip"), "resource type: {meta}");
    let checksum = meta["resources"][0]["checksum"].as_str().unwrap_or_default();
    assert!(
        regex::Regex::new(r"^[a-f0-9]{64}$").unwrap().is_match(checksum),
        "resource checksum was {checksum}"
    );

    let (arch_status, arch_headers, _) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{scope}/{name}/{version}.zip", o.base),
        &[],
        None,
        "GET swift archive",
    );
    expect_status(arch_status, 200, "GET swift archive");
    let ct = arch_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(ct.contains("application/zip"), "archive content-type was {ct}");
    let digest = arch_headers.get("digest").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(digest.starts_with("sha-256="), "digest header was {digest}");

    // The adapter extracted the manifest from our archive.
    let (_, _, manifest_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{scope}/{name}/{version}/Package.swift", o.base),
        &[],
        None,
        "GET extracted manifest",
    );
    let manifest_text = String::from_utf8_lossy(&manifest_bytes);
    assert!(
        manifest_text.contains(&format!("name: \"{name}\"")),
        "extracted manifest missing name:\n{manifest_text}"
    );

    // --- Consume with the real SwiftPM client in a separate package dir. ---
    let consumer = fresh_dir("hoot-swift-con");
    let consumer_s = consumer.display().to_string();
    fs::write(
        consumer.join("Package.swift"),
        format!(
            "// swift-tools-version:5.9\n\
             import PackageDescription\n\
             let package = Package(\n\
             \x20 name: \"Consumer\",\n\
             \x20 dependencies: [\n\
             \x20   .package(id: \"{package_id}\", .upToNextMajor(from: \"{version}\")),\n\
             \x20 ],\n\
             \x20 targets: [\n\
             \x20   .executableTarget(\n\
             \x20     name: \"Consumer\",\n\
             \x20     dependencies: [.product(name: \"{name}\", package: \"{package_id}\")]\n\
             \x20   ),\n\
             \x20 ]\n\
             )\n"
        ),
    )
    .unwrap();
    fs::create_dir_all(consumer.join("Sources").join("Consumer")).unwrap();
    fs::write(
        consumer.join("Sources").join("Consumer").join("main.swift"),
        format!("import {name}\nprint(widget)\n"),
    )
    .unwrap();

    // Map the `hoot` scope to our registry + record the plain-HTTP allowance.
    docker_run(
        cli_image("swift"),
        &["package-registry", "set", "--scope", scope, "--allow-insecure-http", &registry_url],
        DockerRunOpts {
            cwd: Some(consumer_s.clone()),
            entrypoint: Some("swift".into()),
            env: vec![("HOME".into(), consumer_s.clone())],
            ..Default::default()
        },
    );

    // The archive is unsigned; suppress the default `onUnsigned: prompt` so a
    // non-TTY resolve doesn't block. Merge into the registries.json `set` wrote.
    let registries_path = consumer.join(".swiftpm/configuration/registries.json");
    let registries_text = fs::read_to_string(&registries_path).expect("registries.json");
    let mut registries: Value = serde_json::from_str(&registries_text)
        .unwrap_or_else(|e| panic!("parse registries.json `{registries_text}`: {e}"));
    registries["security"]["default"]["signing"]["onUnsigned"] = json!("silentAllow");
    fs::write(&registries_path, serde_json::to_string_pretty(&registries).unwrap())
        .expect("rewrite registries.json");

    // Resolve drives our read routes (releases, metadata, archive, manifest) and
    // checksum-verifies the downloaded archive. Public repo => no auth needed.
    let out = docker_run(
        cli_image("swift"),
        &["package", "resolve"],
        DockerRunOpts {
            cwd: Some(consumer_s),
            entrypoint: Some("swift".into()),
            env: vec![("HOME".into(), consumer.display().to_string())],
            ..Default::default()
        },
    );

    // Package.resolved records the resolved registry dependency at our version.
    let resolved = fs::read_to_string(consumer.join("Package.resolved"))
        .unwrap_or_else(|e| panic!("Package.resolved missing ({e}) — resolve failed:\n{out}"));
    assert!(resolved.contains(&package_id), "Package.resolved missing {package_id}:\n{resolved}");
    assert!(resolved.contains(version), "Package.resolved missing {version}:\n{resolved}");
}

// ── Conan ───────────────────────────────────────────────────────────────────

// The conanio image ships Conan 1.x, but the adapter only serves the Conan v2
// revision-addressed REST API, so each script installs Conan 2.x (`pip --user`)
// before driving it. Shell state does not persist between dockerRun calls, so
// every dependent step lives in one `sh -c` script with PATH/CONAN_HOME exported.
//
// A minimal recipe with an empty build() so `conan create` invokes no compiler;
// it declares settings so conaninfo.txt is non-empty (the adapter rejects 0-byte
// upload bodies), and just copies a header in package().
const CONANFILE: &str = "\
from conan import ConanFile
from conan.tools.files import copy


class HootlibConan(ConanFile):
    name = \"hootlib\"
    version = \"1.0.0\"
    settings = \"os\", \"arch\", \"compiler\", \"build_type\"
    exports_sources = \"include/*\"
    no_copy_source = True

    def build(self):
        pass

    def package(self):
        copy(self, \"*.h\", self.source_folder, self.package_folder)

    def package_info(self):
        self.cpp_info.bindirs = []
        self.cpp_info.libdirs = []
";

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn conan_upload_download_roundtrip_header_only_package() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "conan-cli", "moduleId": "conan", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();
    let tok = create_token(&o, json!({"name": "conan"}));
    let token = str_field(&tok, "secret").to_string();

    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let repo_url = format!("{reachable}/{mount}");
    let id = ts36();
    // Reference is name/version@user/channel; user+channel are mandatory in the routes.
    let user = format!("acme{id}");
    let channel = "stable";
    let reference = format!("hootlib/1.0.0@{user}/{channel}");

    // Materialize the recipe on the host (mounted into the container).
    let pub_dir = fresh_dir("hoot-conan-pub");
    let pub_s = pub_dir.display().to_string();
    fs::create_dir_all(pub_dir.join("include")).unwrap();
    fs::write(pub_dir.join("conanfile.py"), CONANFILE).unwrap();
    fs::write(
        pub_dir.join("include").join("hootlib.h"),
        "#pragma once\nint hoot() { return 42; }\n",
    )
    .unwrap();

    // Publish: build the recipe + binary locally, point a remote at our mountPath,
    // log in (Basic user:<secret>; the password carries the bearer token), upload.
    let publish_script = String::from(
        "set -e\n\
         pip install --quiet --user \"conan>=2,<3\"\n\
         conan --version\n\
         conan profile detect\n\
         conan create . --user \"$HOOTI_USER\" --channel \"$HOOTI_CHANNEL\" -nr\n\
         conan remote add hooti \"$HOOTI_URL\"\n\
         conan remote login hooti __token__ -p \"$HOOTI_TOKEN\"\n\
         conan upload \"$HOOTI_REF\" -r hooti -c",
    );
    let publish_env = vec![
        ("HOME".into(), pub_s.clone()),
        ("CONAN_HOME".into(), format!("{pub_s}/.conan2")),
        ("PATH".into(), format!("{pub_s}/.local/bin:/usr/local/bin:/usr/bin:/bin")),
        ("HOOTI_URL".into(), repo_url.clone()),
        ("HOOTI_TOKEN".into(), token),
        ("HOOTI_REF".into(), reference.clone()),
        ("HOOTI_USER".into(), user.clone()),
        ("HOOTI_CHANNEL".into(), channel.into()),
    ];
    let publish_out = docker_run(
        cli_image("conan"),
        &["-c", &publish_script],
        DockerRunOpts {
            cwd: Some(pub_s),
            entrypoint: Some("sh".into()),
            env: publish_env,
            ..Default::default()
        },
    );
    // `conan upload` succeeding is guaranteed by docker_run throwing on non-zero
    // exit; the server-side GETs below prove the bytes actually landed. We assert
    // the captured stdout carries the `conan --version` banner.
    assert!(
        publish_out.contains("Conan version 2."),
        "expected Conan 2 banner in publish output:\n{publish_out}"
    );

    // ── Server-side assertions (deterministic, no CLI flakiness) ──────────────
    let recipe_base = format!("/{mount}/v2/conans/hootlib/1.0.0/{user}/{channel}");

    // The newest recipe revision is now resolvable; capture the rrev (a content hash).
    let (latest_status, latest_headers, latest_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}{recipe_base}/latest", o.base),
        &[],
        None,
        "GET recipe latest",
    );
    expect_status(latest_status, 200, "GET recipe latest");
    // Conan does an exact Content-Type compare; the space after the semicolon matters.
    let ct = latest_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert_eq!(ct, "application/json; charset=utf-8", "latest content-type was {ct}");
    let latest = json_body(&latest_bytes, "recipe latest");
    let rrev = latest["revision"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("latest revision missing/empty: {latest}"))
        .to_string();

    // The revisions listing surfaces the same rrev.
    let (_, _, rev_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}{recipe_base}/revisions", o.base),
        &[],
        None,
        "GET recipe revisions",
    );
    let revisions = json_body(&rev_bytes, "recipe revisions");
    let has_rrev = revisions["revisions"]
        .as_array()
        .map(|a| a.iter().any(|r| r["revision"] == json!(rrev)))
        .unwrap_or(false);
    assert!(has_rrev, "revisions missing rrev {rrev}: {revisions}");

    // The recipe-revision file map carries the recipe + its manifest.
    let (_, _, files_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}{recipe_base}/revisions/{rrev}/files", o.base),
        &[],
        None,
        "GET revision files",
    );
    let files = json_body(&files_bytes, "revision files");
    let file_keys: Vec<&str> = files["files"]
        .as_object()
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    assert!(file_keys.contains(&"conanfile.py"), "files missing conanfile.py: {files}");
    assert!(file_keys.contains(&"conanmanifest.txt"), "files missing conanmanifest.txt: {files}");

    // The recipe file is byte-retrievable and is the recipe we published.
    let (_, _, recipe_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}{recipe_base}/revisions/{rrev}/files/conanfile.py", o.base),
        &[],
        None,
        "GET conanfile.py",
    );
    let recipe_text = String::from_utf8_lossy(&recipe_bytes);
    assert!(
        recipe_text.contains("class HootlibConan"),
        "served conanfile.py is not our recipe:\n{recipe_text}"
    );

    // Recipe search returns the canonical name/version@user/channel reference.
    let (_, _, search_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/v2/conans/search?q=hootlib/*", o.base),
        &[],
        None,
        "GET recipe search",
    );
    let search = json_body(&search_bytes, "recipe search");
    let found = search["results"]
        .as_array()
        .map(|a| a.iter().any(|r| r.as_str() == Some(reference.as_str())))
        .unwrap_or(false);
    assert!(found, "search results missing {reference}: {search}");

    // ── Client-side consume on a FRESH cache (public repo => no login needed) ──
    let consumer = fresh_dir("hoot-conan-con");
    let consumer_s = consumer.display().to_string();
    let consume_script = String::from(
        "set -e\n\
         pip install --quiet --user \"conan>=2,<3\"\n\
         conan profile detect\n\
         conan remote add hooti \"$HOOTI_URL\"\n\
         conan download \"$HOOTI_REF\" -r hooti\n\
         conan list \"$HOOTI_REF#*:*\" -c",
    );
    let consume_env = vec![
        ("HOME".into(), consumer_s.clone()),
        ("CONAN_HOME".into(), format!("{consumer_s}/.conan2")),
        ("PATH".into(), format!("{consumer_s}/.local/bin:/usr/local/bin:/usr/bin:/bin")),
        ("HOOTI_URL".into(), repo_url),
        ("HOOTI_REF".into(), reference),
    ];
    let consume_out = docker_run(
        cli_image("conan"),
        &["-c", &consume_script],
        DockerRunOpts {
            cwd: Some(consumer_s),
            entrypoint: Some("sh".into()),
            env: consume_env,
            ..Default::default()
        },
    );
    assert!(
        consume_out.contains("hootlib/1.0.0"),
        "consume output missing hootlib/1.0.0:\n{consume_out}"
    );
    // The package binary (a 40-hex package_id) landed in the fresh cache.
    assert!(
        regex::Regex::new(r"[0-9a-f]{40}").unwrap().is_match(&consume_out),
        "no 40-hex package_id in consume output:\n{consume_out}"
    );
}

// ── Conda ───────────────────────────────────────────────────────────────────

// Conda has no "publish to an arbitrary channel" CLI, so we PUT the package over
// HTTP (multipart `index` + `artifact`, a hootifactory extension) and then CONSUME
// with the real `micromamba` client by adding the repo as a plain-http channel.
#[test]
fn conda_put_micromamba_create_roundtrip_repodata() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "conda-cli", "moduleId": "conda", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();

    let id = ts36();
    let name = format!("hootpkg{id}"); // lowercase [a-z0-9._-], no stray dashes
    let version = "1.0.0";
    let build = "0";
    let subdir = "noarch";
    let filename = format!("{name}-{version}-{build}.conda");

    let blob = build_conda_package(&name, version, build);
    let sha256 = sha256_hex(&blob);
    let md5 = md5_hex(&blob);
    let index_json = json!({
        "name": name,
        "version": version,
        "build": build,
        "build_number": 0,
        "depends": [],
        "subdir": subdir,
    })
    .to_string();

    // Publish via raw multipart HTTP (owner session authorizes the write). The
    // server requires exactly an `index` part (JSON) and an `artifact` part whose
    // filename= equals the URL :filename.
    let (ct, mp_body) = multipart(&[
        mp_field("index", index_json),
        mp_file("artifact", &filename, "application/octet-stream", blob.clone()),
    ]);
    let (put_status, _, put_bytes) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/{subdir}/{filename}", o.base),
        &[("content-type", ct)],
        Some(mp_body),
        "PUT conda package",
    );
    expect_status(put_status, 201, "PUT conda package");
    let put_json = json_body(&put_bytes, "conda publish response");
    assert_eq!(put_json["ok"], json!(true), "conda publish ok: {put_json}");
    assert_eq!(put_json["name"], json!(name), "conda publish name: {put_json}");
    assert_eq!(put_json["version"], json!(version), "conda publish version: {put_json}");
    assert_eq!(put_json["subdir"], json!(subdir), "conda publish subdir: {put_json}");
    assert_eq!(put_json["filename"], json!(filename), "conda publish filename: {put_json}");

    // The regenerated repodata.json advertises the package with real checksums.
    let (rd_status, _, rd_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{subdir}/repodata.json", o.base),
        &[],
        None,
        "GET repodata.json",
    );
    expect_status(rd_status, 200, "GET repodata.json");
    let doc = json_body(&rd_bytes, "repodata.json");
    let entry = &doc["packages.conda"][&filename];
    assert_eq!(entry["name"], json!(name), "repodata entry: {doc}");
    assert_eq!(entry["version"], json!(version), "repodata entry: {doc}");
    assert_eq!(entry["sha256"], json!(sha256), "repodata sha256 mismatch: {doc}");
    assert_eq!(entry["md5"], json!(md5), "repodata md5 mismatch: {doc}");
    assert_eq!(entry["size"], json!(blob.len()), "repodata size mismatch: {doc}");

    // Consume with the real micromamba client. `--override-channels -c <url>`
    // restricts the solve to our channel (no conda-forge/defaults); depends:[]
    // keeps it trivial. conda accepts plain http:// channels with no TLS flag.
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let channel = format!("{reachable}/{mount}");
    let work = "/tmp/hoot-conda";
    let script = format!(
        "set -e\n\
         micromamba create -y -p {work}/env --override-channels -c \"$HOOTI_CHANNEL\" {name}\n\
         micromamba list -p {work}/env",
    );
    let output = docker_run(
        cli_image("conda"),
        &["-c", &script],
        DockerRunOpts {
            entrypoint: Some("sh".into()),
            user: Some("root"),
            env: vec![
                ("HOOTI_CHANNEL".into(), channel),
                ("HOME".into(), work.into()),
                ("MAMBA_ROOT_PREFIX".into(), format!("{work}/mamba")),
                ("CONDA_PKGS_DIRS".into(), format!("{work}/pkgs")),
            ],
            ..Default::default()
        },
    );
    assert!(output.contains(&name), "micromamba output missing {name}:\n{output}");
    assert!(output.contains(version), "micromamba output missing {version}:\n{output}");
}

/// Build a real, minimal `.conda` package (conda v2 format): a zip carrying
/// `metadata.json` plus the zstd-compressed `info-` and `pkg-` tarballs. The
/// server only magic-sniffs the zip header, but the real micromamba client
/// extracts and links the archive at install time, so it must be a genuine
/// `.conda` (a 4-magic-byte stub resolves + downloads but fails to extract).
fn build_conda_package(name: &str, version: &str, build: &str) -> Vec<u8> {
    let index_json = json!({
        "name": name,
        "version": version,
        "build": build,
        "build_number": 0,
        "depends": [],
        "subdir": "noarch",
    })
    .to_string();
    let paths_json = json!({"paths": [], "paths_version": 1}).to_string();
    let info_tar = build_tar(&[
        ("info/index.json".into(), index_json.into_bytes(), false),
        ("info/paths.json".into(), paths_json.into_bytes(), false),
    ]);
    let pkg_tar = build_tar(&[(
        "site-packages/hoot_marker.txt".into(),
        b"hootifactory conda e2e\n".to_vec(),
        false,
    )]);
    let stem = format!("{name}-{version}-{build}");
    build_store_zip(&[
        ("metadata.json".into(), json!({"conda_pkg_format_version": 2}).to_string().into_bytes()),
        (format!("info-{stem}.tar.zst"), zstd_frame(&info_tar)),
        (format!("pkg-{stem}.tar.zst"), zstd_frame(&pkg_tar)),
    ])
}

// ── opam ────────────────────────────────────────────────────────────────────

// opam has no publish command (real opam repos are git trees PR'd by hand), so we
// PUT a manifest + source archive over the hootifactory `PUT /upload` extension
// and then consume with the real `opam` client: `opam repository add` ingests our
// HTTP repo's index.tar.gz, and `opam source` downloads + checksum-verifies +
// unpacks the archive from our /archives route.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn opam_put_upload_repo_add_source_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({"name": "opam-cli", "moduleId": "opam", "visibility": "public"}));
    let mount = str_field(&repo, "mountPath").to_string();

    let id = ts36();
    let name = format!("hootopam{id}"); // [A-Za-z0-9][A-Za-z0-9_-]*
    let version = "1.0.0";
    let filename = format!("{name}-{version}.tar.gz");
    let nv = format!("{name}.{version}");

    // A buildable-shaped opam package inside the source archive (top-level dir).
    let inner_opam = "opam-version: \"2.0\"\nsynopsis: \"hootifactory opam e2e\"\n";
    let tar_gz = gzip_bytes(&build_tar(&[
        (format!("{nv}/"), Vec::new(), true),
        (format!("{nv}/opam"), inner_opam.as_bytes().to_vec(), false),
    ]));
    let sha256 = sha256_hex(&tar_gz);

    // Publish via the hootifactory multipart extension (owner session authorizes
    // the write). Part names are load-bearing: `manifest` (JSON) + `archive`.
    let (ct, mp_body) = multipart(&[
        mp_field(
            "manifest",
            json!({"name": name, "version": version, "synopsis": "hootifactory opam e2e"})
                .to_string(),
        ),
        mp_file("archive", &filename, "application/gzip", tar_gz.clone()),
    ]);
    let (put_status, _, put_bytes) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/upload", o.base),
        &[("content-type", ct)],
        Some(mp_body),
        "PUT opam upload",
    );
    expect_status(put_status, 201, "PUT opam upload");
    let put_json = json_body(&put_bytes, "opam upload response");
    assert_eq!(put_json["ok"], json!(true), "opam upload ok: {put_json}");
    assert_eq!(put_json["name"], json!(name), "opam upload name: {put_json}");
    assert_eq!(put_json["version"], json!(version), "opam upload version: {put_json}");

    // Server-side: the generated index.tar.gz advertises the package, and the opam
    // file embeds the archive URL + the sha256 of the exact bytes we published.
    let (idx_status, idx_headers, idx_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/index.tar.gz", o.base),
        &[],
        None,
        "GET index.tar.gz",
    );
    expect_status(idx_status, 200, "GET index.tar.gz");
    let idx_ct = idx_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(idx_ct.contains("application/gzip"), "index content-type was {idx_ct}");
    let index_text = gunzip_text(&idx_bytes);
    assert!(
        index_text.contains("opam-version: \"2.0\""),
        "index root repo file missing:\n{index_text}"
    );
    assert!(index_text.contains(&format!("name: \"{name}\"")), "index missing name:\n{index_text}");
    assert!(
        index_text.contains(&format!("version: \"{version}\"")),
        "index missing version:\n{index_text}"
    );
    let base_trimmed = o.base.trim_end_matches('/');
    let expected_src = format!("{base_trimmed}/{mount}/archives/{name}/{version}/{filename}");
    assert!(
        index_text.contains(&format!("src: \"{expected_src}\"")),
        "index src missing {expected_src}:\n{index_text}"
    );
    assert!(
        index_text.contains(&format!("checksum: [ \"sha256={sha256}\" ]")),
        "index checksum missing sha256={sha256}:\n{index_text}"
    );

    // Server-side: the archive route serves back the exact published bytes.
    let (_, _, served) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/archives/{name}/{version}/{filename}", o.base),
        &[],
        None,
        "GET opam archive",
    );
    assert_eq!(sha256_hex(&served), sha256, "served archive bytes differ from published bytes");

    // Consume with the real opam client. The image root preconfigures the public
    // archive mirror, which otherwise intercepts every source URL. Disable that
    // mirror inside the ephemeral container, add our HTTP repo, then prove the
    // metadata + archive round-trip via `opam source`.
    let work = fresh_dir("hoot-opam");
    let work_s = work.display().to_string();
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let repo_url = format!("{reachable}/{mount}");
    let script = String::from(
        "set -eux\n\
         sed -i 's|^archive-mirrors:.*|archive-mirrors: []|' \"$OPAMROOT/config\"\n\
         opam repository add hoot \"$REPO_URL\" -y\n\
         opam update hoot\n\
         opam list -a | grep \"$PKG_NAME\"\n\
         opam show \"$PKG_NAME\"\n\
         opam source \"$PKG_NAME.$PKG_VERSION\"",
    );
    let out = docker_run(
        cli_image("opam"),
        &["bash", "-c", &script],
        DockerRunOpts {
            cwd: Some(work_s),
            user: Some("host"),
            env: vec![
                ("HOME".into(), "/home/opam".into()),
                ("OPAMROOT".into(), "/home/opam/.opam".into()),
                ("OPAMYES".into(), "1".into()),
                ("OPAMCONFIRMLEVEL".into(), "unsafe-yes".into()),
                ("REPO_URL".into(), repo_url),
                ("PKG_NAME".into(), name.clone()),
                ("PKG_VERSION".into(), version.into()),
            ],
            ..Default::default()
        },
    );
    assert!(out.contains(&name), "opam output missing {name}:\n{out}");

    // `opam source <pkg>.<ver>` unpacks the downloaded archive into ./<pkg>.<ver>.
    assert!(
        work.join(&nv).join("opam").exists(),
        "opam source did not unpack {nv}/opam into the mounted cwd"
    );
}

// ── LuaRocks ────────────────────────────────────────────────────────────────

// `luarocks upload` sends its api-key only as a URL path segment and carries no
// Authorization header, so the real CLI cannot publish to our auth-gated server.
// We therefore PUT the .rockspec + source .rock over raw HTTP (owner session
// authorizes the write) and then CONSUME with the real `luarocks` client, which
// fetches the regenerated Lua-table manifest over plain HTTP (no TLS flag needed)
// and downloads the artifacts.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn luarocks_put_rockspec_src_download_roundtrip_manifest() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({"name": "luarocks-cli", "moduleId": "luarocks", "visibility": "public"}),
    );
    let mount = str_field(&repo, "mountPath").to_string();

    let id = ts36();
    let rock = format!("hootrock{id}");
    let version = "1.0.0-1";
    let rockspec_name = format!("{rock}-{version}.rockspec");
    let src_rock_name = format!("{rock}-{version}.src.rock");

    // A minimal rockspec: parseRockspec extracts package/version via regex (no Lua
    // execution) and publishLuarocksArtifact requires both to match the filename.
    let rockspec = format!(
        "package = \"{rock}\"\n\
         version = \"{version}\"\n\
         source = {{ url = \"https://example.test/x.tar.gz\" }}\n\
         description = {{ summary = \"hootifactory luarocks e2e\", license = \"MIT\" }}\n\
         dependencies = {{ \"lua >= 5.1\" }}\n\
         build = {{ type = \"builtin\" }}\n"
    );
    let rockspec_bytes = rockspec.clone().into_bytes();
    // A `.rock` is just a zip; any bytes round-trip (digest-addressed). Use the PK
    // header + a small payload, like luarocks-roundtrip.test.ts.
    let rock_bytes: Vec<u8> = vec![0x50, 0x4b, 0x03, 0x04, 1, 2, 3, 4, 5, 6];

    // Publish the rockspec via raw HTTP PUT (owner session authorizes the write).
    let (rs_status, _, rs_resp) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/{rockspec_name}", o.base),
        &[("content-type", "application/octet-stream".into())],
        Some(rockspec_bytes.clone()),
        "PUT rockspec",
    );
    expect_status(rs_status, 201, "PUT rockspec");
    let rs_json = json_body(&rs_resp, "rockspec publish response");
    assert_eq!(rs_json["ok"], json!(true), "rockspec publish ok: {rs_json}");
    assert_eq!(rs_json["rock"], json!(rock), "rockspec publish rock: {rs_json}");
    assert_eq!(rs_json["version"], json!(version), "rockspec publish version: {rs_json}");
    assert_eq!(rs_json["arch"], json!("rockspec"), "rockspec publish arch: {rs_json}");
    assert_eq!(rs_json["filename"], json!(rockspec_name), "rockspec publish filename: {rs_json}");

    // Publish a source rock onto the same version so `download --source` has a `src`.
    let (rk_status, _, rk_resp) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/{src_rock_name}", o.base),
        &[("content-type", "application/octet-stream".into())],
        Some(rock_bytes.clone()),
        "PUT src rock",
    );
    expect_status(rk_status, 201, "PUT src rock");
    let rk_json = json_body(&rk_resp, "rock publish response");
    assert_eq!(rk_json["ok"], json!(true), "rock publish ok: {rk_json}");
    assert_eq!(rk_json["rock"], json!(rock), "rock publish rock: {rk_json}");
    assert_eq!(rk_json["version"], json!(version), "rock publish version: {rk_json}");
    assert_eq!(rk_json["arch"], json!("src"), "rock publish arch: {rk_json}");
    assert_eq!(rk_json["filename"], json!(src_rock_name), "rock publish filename: {rk_json}");

    // Server-side: the regenerated Lua-table manifest advertises the rock, version,
    // both archs, and the parsed dependency.
    let (mf_status, mf_headers, mf_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/manifest", o.base),
        &[],
        None,
        "GET manifest",
    );
    expect_status(mf_status, 200, "GET manifest");
    let mf_ct = mf_headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(mf_ct.contains("text/x-lua"), "manifest content-type was {mf_ct}");
    let manifest = String::from_utf8_lossy(&mf_bytes);
    assert!(manifest.contains("repository = {"), "manifest missing repository table:\n{manifest}");
    assert!(manifest.contains(&format!("{rock} = {{")), "manifest missing rock entry:\n{manifest}");
    assert!(
        manifest.contains(&format!("[\"{version}\"]")),
        "manifest missing version:\n{manifest}"
    );
    assert!(
        manifest.contains("arch = \"rockspec\""),
        "manifest missing rockspec arch:\n{manifest}"
    );
    assert!(manifest.contains("arch = \"src\""), "manifest missing src arch:\n{manifest}");
    assert!(manifest.contains("\"lua >= 5.1\""), "manifest missing dependency:\n{manifest}");

    // Server-side: each artifact downloads back with its exact published bytes.
    let (_, _, rs_dl) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{rockspec_name}", o.base),
        &[],
        None,
        "GET rockspec back",
    );
    assert_eq!(rs_dl, rockspec_bytes, "rockspec round-trip bytes differ");
    let (_, _, rk_dl) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/{src_rock_name}", o.base),
        &[],
        None,
        "GET src rock back",
    );
    assert_eq!(rk_dl, rock_bytes, "src rock round-trip bytes differ");

    // Consume with the real luarocks client over plain HTTP. `--only-server`
    // restricts resolution to our server (no luarocks.org fallback). luarocks GETs
    // <server>/manifest-5.x, finds the rock, then downloads the artifacts into cwd.
    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let server = format!("{reachable}/{mount}");
    let work = fresh_dir("hoot-luarocks");
    let work_s = work.display().to_string();

    // `luarocks download` exits 0 (docker_run throws otherwise) and writes the
    // artifact into cwd; the downloaded file is the round-trip proof.
    let only_server = format!("--only-server={server}");
    docker_run(
        cli_image("luarocks"),
        &["luarocks", "download", &only_server, "--rockspec", &rock],
        DockerRunOpts {
            cwd: Some(work_s.clone()),
            env: vec![("HOME".into(), work_s.clone())],
            ..Default::default()
        },
    );
    assert!(
        work.join(&rockspec_name).exists(),
        "luarocks download --rockspec did not produce {rockspec_name}"
    );

    docker_run(
        cli_image("luarocks"),
        &["luarocks", "download", &only_server, "--source", &rock],
        DockerRunOpts {
            cwd: Some(work_s),
            env: vec![("HOME".into(), work.display().to_string())],
            ..Default::default()
        },
    );
    assert!(
        work.join(&src_rock_name).exists(),
        "luarocks download --source did not produce {src_rock_name}"
    );
}

// ── CocoaPods ───────────────────────────────────────────────────────────────

// There is no real Linux CLI that publishes through this adapter (`pod repo push`
// needs a git Specs remote; `pod trunk push` is the unrelated Trunk REST API), so
// publish is the hootifactory `PUT /:pod` multipart extension done over raw HTTP.
// Consume is the real `pod` CLI's Source::CDN client against our CDN surface.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn cocoapods_put_podspec_source_pod_install_cdn_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({"name": "cocoapods-cli", "moduleId": "cocoapods", "visibility": "public"}),
    );
    let mount = str_field(&repo, "mountPath").to_string();
    let tok = create_token(&o, json!({"name": "cocoapods"}));
    let token = str_field(&tok, "secret").to_string();

    let id = ts36();
    let pod_name = format!("HootPod{id}"); // [A-Za-z0-9][A-Za-z0-9+._-]*
    let version = "1.0.0";

    // A real .tar.gz source: the adapter stores it verbatim and serves a sha256
    // computed over exactly these bytes (the CLI's integrity check passes), and the
    // real `pod install` can untar + rsync it into Pods/<pod>/.
    let gz = gzip_bytes(&build_tar(&[
        (format!("{pod_name}/"), Vec::new(), true),
        (
            format!("{pod_name}/{pod_name}.h"),
            format!("// hootifactory e2e {id}\nint hoot_{id}(void);\n").into_bytes(),
            false,
        ),
        (
            format!("{pod_name}/{pod_name}.m"),
            format!("int hoot_{id}(void) {{ return 42; }}\n").into_bytes(),
            false,
        ),
    ]));
    let sha256 = sha256_hex(&gz);

    // Shard = first three hex chars of md5(podName); never hardcode for a dynamic name.
    let md5 = md5_hex(pod_name.as_bytes());
    let shard: Vec<char> = md5.chars().take(3).collect();
    let (a, b, c) = (shard[0], shard[1], shard[2]);

    let reachable = docker_reachable_url(&o.base);
    let reachable = reachable.trim_end_matches('/');
    let repo_url = format!("{reachable}/{mount}");
    let archive_url = format!("{repo_url}/pods/{pod_name}/{version}/{pod_name}-{version}.tar.gz");

    // Publish via raw multipart HTTP. The podspec carries no `source` (the server
    // strips any publisher source and rewrites it to the hosted {http, sha256}); the
    // podspec.name must equal the `:pod` path segment or publish 400s.
    let podspec_json = json!({
        "name": pod_name,
        "version": version,
        "summary": "hootifactory e2e",
        "homepage": "https://example.test",
        "license": "MIT",
    })
    .to_string();
    let basic_auth = B64.encode(format!("x:{token}"));
    let (ct, mp_body) = multipart(&[
        mp_file("podspec", "podspec", "application/json", podspec_json.into_bytes()),
        mp_file("source", &format!("{pod_name}-{version}.tar.gz"), "application/gzip", gz.clone()),
    ]);
    let (publish_status, _, publish_bytes) = request(
        &o.client,
        reqwest::Method::PUT,
        &format!("{}/{mount}/{pod_name}", o.base),
        &[("authorization", format!("Basic {basic_auth}")), ("content-type", ct)],
        Some(mp_body),
        "PUT pod publish",
    );
    expect_status(publish_status, 201, "PUT pod publish");
    let publish_json = json_body(&publish_bytes, "pod publish response");
    assert_eq!(publish_json["ok"], json!(true), "pod publish ok: {publish_json}");
    assert_eq!(publish_json["pod"], json!(pod_name), "pod publish pod: {publish_json}");
    assert_eq!(publish_json["version"], json!(version), "pod publish version: {publish_json}");

    // Server-side: the sharded podspec rewrites `source` to the hosted url + sha256.
    let (spec_status, _, spec_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!(
            "{}/{mount}/Specs/{a}/{b}/{c}/{pod_name}/{version}/{pod_name}.podspec.json",
            o.base
        ),
        &[],
        None,
        "GET sharded podspec",
    );
    expect_status(spec_status, 200, "GET sharded podspec");
    let spec = json_body(&spec_bytes, "sharded podspec");
    assert_eq!(spec["name"], json!(pod_name), "podspec name: {spec}");
    assert_eq!(spec["version"], json!(version), "podspec version: {spec}");
    assert_eq!(spec["source"]["http"], json!(archive_url), "podspec source http: {spec}");
    assert_eq!(spec["source"]["sha256"], json!(sha256), "podspec source sha256: {spec}");

    // Server-side: the discovery surface lists the pod and the archive is byte-identical.
    let (all_status, _, all_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/all_pods.txt", o.base),
        &[],
        None,
        "GET all_pods.txt",
    );
    expect_status(all_status, 200, "GET all_pods.txt");
    let all_pods = String::from_utf8_lossy(&all_bytes);
    assert!(all_pods.contains(&pod_name), "all_pods.txt missing {pod_name}:\n{all_pods}");

    let (arch_status, _, arch_bytes) = request(
        &o.client,
        reqwest::Method::GET,
        &format!("{}/{mount}/pods/{pod_name}/{version}/{pod_name}-{version}.tar.gz", o.base),
        &[],
        None,
        "GET pod archive",
    );
    expect_status(arch_status, 200, "GET pod archive");
    assert_eq!(arch_bytes, gz, "pod archive round-trip bytes differ");

    // Consume with the real `pod` CLI. Register our repo as a CDN spec source, then a
    // download-only Podfile (:integrate_targets => false) so it resolves + downloads
    // the :http archive (verifying sha256) without needing an Xcode project. State
    // lives under HOME/CP_HOME_DIR so it is isolated per run.
    let work = fresh_dir("hoot-cocoapods");
    let work_s = work.display().to_string();
    fs::write(
        work.join("Podfile"),
        format!(
            "install! 'cocoapods', :integrate_targets => false, :warn_for_unused_master_specs_repo => false\n\
             platform :ios, '13.0'\n\
             source '{repo_url}'\n\
             target 'HootApp' do\n\
             \x20 pod '{pod_name}', '{version}'\n\
             end\n"
        ),
    )
    .unwrap();

    let pod_script =
        format!("set -e\npod repo add-cdn hoot '{repo_url}'\npod install --repo-update --verbose");
    let out = docker_run(
        &built_client_image("cocoapods"),
        &["-c", &pod_script],
        DockerRunOpts {
            cwd: Some(work_s),
            entrypoint: Some("bash".into()),
            env: vec![
                ("HOME".into(), work.display().to_string()),
                ("CP_HOME_DIR".into(), work.join(".cocoapods").display().to_string()),
            ],
            ..Default::default()
        },
    );
    let expected_install = format!("Installing {pod_name} ({version})");
    assert!(
        out.contains(&expected_install),
        "pod install output missing `{expected_install}`:\n{out}"
    );

    // The lockfile pins the published version and the source was downloaded into Pods/.
    let lock = fs::read_to_string(work.join("Podfile.lock"))
        .unwrap_or_else(|e| panic!("Podfile.lock missing ({e}) — pod install failed:\n{out}"));
    assert!(
        lock.contains(&format!("{pod_name} ({version})")),
        "Podfile.lock missing pinned {pod_name} ({version}):\n{lock}"
    );
    assert!(
        work.join("Pods").join(&pod_name).exists(),
        "Pods/{pod_name} was not downloaded by pod install"
    );
}
