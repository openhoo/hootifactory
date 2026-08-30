#![allow(clippy::unwrap_used, clippy::expect_used, clippy::needless_borrows_for_generic_args)]

//! systems_b: real-CLI registry e2e ports from tests/e2e/.
//!
//! Ported specs (ground truth = the corresponding *.spec.ts, read in full):
//! - gitlfs-cli.spec.ts   — LFS batch API publish + real `git lfs fetch/checkout`
//! - generic-cli.spec.ts  — raw blob PUT/GET via dockerized curl
//! - puppet-cli.spec.ts   — multipart publish + real `puppet module install`
//! - chef-cli.spec.ts     — multipart publish + real `knife supermarket` client
//! - homebrew-cli.spec.ts — bottle/formula JSON-API round-trip
//! - docker-cli.spec.ts   — docker build/push/pull against the OCI registry
//! - helm-cli.spec.ts     — chart package/push/pull over OCI
//! - oci-cli.spec.ts      — ORAS artifact flows (push/pull/attach/discover/copy)
//!
//! Chocolatey / Scoop / WinGet are deliberately NOT ported: tests/e2e has no
//! spec files for them; README.md documents `choco` as Mono+PowerShell-only on
//! Linux and `scoop`/`winget` as Windows-only installers.

use e2e::*;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// local utilities
// ---------------------------------------------------------------------------

/// Short unique run suffix (mirrors TS `Date.now().toString(36)` usage closely
/// enough for uniqueness; lowercase hex keeps CLI-slug grammars happy).
fn run_id() -> String {
    let u = uuid::Uuid::new_v4().simple().to_string();
    u[..8].to_string()
}

/// Milliseconds since the epoch, base36 (parity with TS `${Date.now().toString(36)}`).
fn ts36() -> String {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let mut n = ms;
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    if n == 0 {
        return "0".into();
    }
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    while n > 0 {
        i -= 1;
        buf[i] = DIGITS[(n % 36) as usize];
        n /= 36;
    }
    String::from_utf8_lossy(&buf[i..]).into_owned()
}

/// A fresh directory under the host tmpdir (the harness bind-mounts tmpdir into
/// every container at the identical path). Mirrors TS mkdtempSync.
pub fn fresh_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hoot-{label}-{}", run_id()));
    fs::create_dir_all(&dir).expect("create fresh work dir");
    dir
}

fn write_text(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn write_bytes(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Strip scheme:// and trailing slash: the `host[:port]` a container-side CLI uses.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.trim_end_matches('/').to_string()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Assert a response status with an informative panic (first 500 body bytes).
#[track_caller]
fn expect_status(
    resp: reqwest::blocking::Response,
    want: u16,
    what: &str,
) -> reqwest::blocking::Response {
    let status = resp.status().as_u16();
    if status != want {
        let body = resp.text().unwrap_or_default();
        let snippet: String = body.chars().take(500).collect();
        panic!("{what}: expected HTTP {want}, got {status}: {snippet}");
    }
    resp
}

fn header_get(resp: &reqwest::blocking::Response, name: &str) -> String {
    resp.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

// ---------------------------------------------------------------------------
// manual multipart (avoids depending on the reqwest `multipart` feature)
// ---------------------------------------------------------------------------

struct Part {
    name: String,
    filename: Option<String>,
    ctype: Option<String>,
    body: Vec<u8>,
}

impl Part {
    fn text(name: &str, body: impl Into<Vec<u8>>) -> Part {
        Part { name: name.into(), filename: None, ctype: None, body: body.into() }
    }
    fn file(name: &str, filename: &str, ctype: &str, body: Vec<u8>) -> Part {
        Part { name: name.into(), filename: Some(filename.into()), ctype: Some(ctype.into()), body }
    }
}

/// Build a multipart/form-data body; returns (boundary, bytes).
fn multipart_body(parts: &[Part]) -> (String, Vec<u8>) {
    let boundary = format!("hoot-e2e-{}", run_id());
    let mut out: Vec<u8> = Vec::new();
    for p in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match &p.filename {
            Some(f) => out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{}\"; filename=\"{f}\"\r\n",
                    p.name
                )
                .as_bytes(),
            ),
            None => out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{}\"\r\n", p.name).as_bytes(),
            ),
        }
        if let Some(ct) = &p.ctype {
            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&p.body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (boundary, out)
}

// ---------------------------------------------------------------------------
// pure-Rust codecs (no extra deps allowed in this file): sha256, md5, crc32,
// stored-block gzip, USTAR tar entries. Only used to fabricate test archives.
// ---------------------------------------------------------------------------

mod hashing {
    fn add(w: &mut [u32; 8], v: &[u32; 8]) {
        for i in 0..8 {
            w[i] = w[i].wrapping_add(v[i]);
        }
    }

    /// FIPS 180-4 SHA-256.
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bitlen = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bitlen.to_be_bytes());

        let mut w = [0u32; 64];
        for chunk in msg.chunks_exact(64) {
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[4 * i],
                    chunk[4 * i + 1],
                    chunk[4 * i + 2],
                    chunk[4 * i + 3],
                ]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let mut v = [h[0].rotate_right(0), h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
            for i in 0..64 {
                let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
                let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
                let t1 =
                    v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
                let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
                let t2 = s0.wrapping_add(maj);
                v[7] = v[6];
                v[6] = v[5];
                v[5] = v[4];
                v[4] = v[3].wrapping_add(t1);
                v[3] = v[2];
                v[2] = v[1];
                v[1] = v[0];
                v[0] = t1.wrapping_add(t2);
            }
            add(&mut h, &v);
        }
        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// RFC 1321 MD5 (server exposes file_md5 for puppet releases).
    pub fn md5(data: &[u8]) -> [u8; 16] {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        let mut k = [0u32; 64];
        for (i, slot) in k.iter_mut().enumerate() {
            *slot = ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
        }
        let mut a0: u32 = 0x67452301;
        let mut b0: u32 = 0xefcdab89;
        let mut c0: u32 = 0x98badcfe;
        let mut d0: u32 = 0x10325476;

        let bitlen = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bitlen.to_le_bytes());

        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[4 * i],
                    chunk[4 * i + 1],
                    chunk[4 * i + 2],
                    chunk[4 * i + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | ((!b) & d), i),
                    1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f2.rotate_left(S[i]));
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&a0.to_le_bytes());
        out[4..8].copy_from_slice(&b0.to_le_bytes());
        out[8..12].copy_from_slice(&c0.to_le_bytes());
        out[12..16].copy_from_slice(&d0.to_le_bytes());
        out
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Valid gzip stream using deflate "stored" (uncompressed) blocks. Any gunzip
/// implementation (ruby's Zlib inside `puppet module install`, tar, brew)
/// decodes it byte-for-byte.
fn gzip_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        for chunk in data.chunks(65_535) {
            let last = chunk.len() < 65_535
                || chunk.as_ptr() as usize + chunk.len() == data.as_ptr() as usize + data.len();
            out.push(if last { 0x01 } else { 0x00 });
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// One USTAR file entry: 512-byte header + zero-padded data (port of TS tarEntry).
fn tar_entry(name: &str, body: &[u8]) -> Vec<u8> {
    assert!(name.len() < 100, "tar name too long: {name}");
    let mut header = [0u8; 512];
    header[0..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    for byte in &mut header[148..156] {
        *byte = b' ';
    }
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    header[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());

    let padded_len = body.len().div_ceil(512) * 512;
    let mut out = Vec::with_capacity(512 + padded_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    out.resize(512 + padded_len, 0);
    out
}

/// Deterministic pseudo-random bytes (xorshift64*) for incompressible layers.
fn pseudo_random_bytes(n: usize) -> Vec<u8> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15)
        | 1;
    let mut x = seed;
    let mut out = vec![0u8; n];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

// ---------------------------------------------------------------------------
// shared spec helpers
// ---------------------------------------------------------------------------

fn repo_mount_path(repo: &Value) -> String {
    // harness returns the CreatedRepo row (id + mountPath) directly
    repo["mountPath"]
        .as_str()
        .unwrap_or_else(|| panic!("repo response missing mountPath: {repo}"))
        .to_string()
}
fn token_secret(tok: &Value) -> String {
    tok["secret"]
        .as_str()
        .unwrap_or_else(|| panic!("token response missing secret: {tok}"))
        .to_string()
}

/// Base64 (standard alphabet, padded) without the `base64` crate.
fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn get_json(o: &Owner, path: &str, what: &str) -> Value {
    let url = format!("{}{}", o.base, path);
    let resp = expect_status(o.client.get(&url).send().unwrap(), 200, what);
    let text = resp.text().unwrap();
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{what}: bad JSON {e}: {text}"))
}

// ===========================================================================
// gitlfs-cli.spec.ts
// ===========================================================================

/// `git lfs push` would need the plain-http credential dance, so we publish the
/// object via the raw Batch/transfer HTTP API and consume it with the real
/// `git lfs fetch`/`checkout` against the PUBLIC repo (anonymous reads). All
/// dependent git steps run in ONE bash script (dockerRun resets shell state);
/// user:"root" so git-lfs can write the container git store. Fresh cwd per run.
fn gitlfs_shell(script: &str, env: Vec<(String, String)>) -> String {
    let cwd = fresh_dir("gitlfs");
    let mut env_all: Vec<(String, String)> = vec![("GIT_TERMINAL_PROMPT".into(), "0".into())];
    env_all.extend(env);
    docker_run(
        &built_client_image("gitlfs"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            entrypoint: Some("bash".to_string()),
            user: Some("root"),
            env: env_all,
            ..DockerRunOpts::default()
        },
    )
}

#[test]
fn gitlfs_http_publish_then_real_git_lfs_fetch_checkout_roundtrips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({ "name": "gitlfs-cli", "moduleId": "gitlfs", "visibility": "public" }),
    );
    let mount = repo_mount_path(&repo);

    // Unique content per run so the oid is fresh (objects are immutable on the
    // shared DB). The oid is the sha256 of the RAW bytes; the server verifies
    // uploaded bytes hash to :oid.
    let content = format!("hello gitlfs {}\n", ts36());
    let oid = hex(&hashing::sha256(content.as_bytes()));
    let size = content.len();

    // Publish the object directly over HTTP (owner session authorizes the write).
    let put_url = format!("{}/{mount}/objects/{oid}", o.base);
    expect_status(
        o.client.put(&put_url).body(content.clone()).send().unwrap(),
        200,
        "lfs object PUT",
    );

    // The batch download negotiation hands back a download action for the oid.
    let batch_url = format!("{}/{mount}/objects/batch", o.base);
    let batch = expect_status(
        o.client
            .post(&batch_url)
            .header("content-type", "application/vnd.git-lfs+json")
            .json(&json!({
                "operation": "download",
                "objects": [{ "oid": oid, "size": size }]
            }))
            .send()
            .unwrap(),
        200,
        "lfs batch download negotiation",
    );
    let batch_body: Value = batch.json().unwrap();
    assert_eq!(batch_body["transfer"], json!("basic"), "{batch_body}");
    assert_eq!(batch_body["hash_algo"], json!("sha256"), "{batch_body}");
    let href = batch_body["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap_or_else(|| panic!("missing download href: {batch_body}"))
        .to_string();
    assert!(href.contains(&format!("/objects/{oid}")), "href {href}");

    // The object bytes are retrievable and byte-identical (GET follows the
    // immutable-blob redirect automatically).
    let obj = expect_status(o.client.get(&put_url).send().unwrap(), 200, "lfs object GET");
    assert_eq!(obj.bytes().unwrap(), content.as_bytes(), "object bytes differ");

    // Consume with the real git-lfs client against the PUBLIC repo (no creds):
    // commit the content (clean filter stores it locally + writes a pointer),
    // wipe the local object store, then fetch/checkout forces the bytes back
    // over the wire from OUR server.
    let lfs_url = format!("{}/{}", docker_reachable_url(&api_base()), mount);
    let script = [
        "set -e",
        "git lfs install --skip-repo",
        "git init -q -b main repo",
        "cd repo",
        "git config user.email e2e@hooti.test",
        "git config user.name e2e",
        "git config lfs.url \"$LFS_URL\"",
        "git remote add origin \"$LFS_URL\"",
        "git lfs track '*.bin' >/dev/null",
        "printf '%s' \"$CONTENT\" > file.bin",
        "git add .gitattributes file.bin",
        "git commit -q -m add-lfs-object",
        "git lfs pointer --file=file.bin 2>/dev/null | grep -q \"oid sha256:$OID\"",
        // Drop the local object store so the bytes must be re-fetched from us.
        "rm -rf .git/lfs/objects",
        "echo '== fetching =='",
        "git lfs fetch origin main",
        "git lfs checkout",
        "test -f \".git/lfs/objects/${OID:0:2}/${OID:2:2}/$OID\"",
        "echo '== file.bin =='",
        "cat file.bin",
    ]
    .join("\n");
    let cli_out = gitlfs_shell(
        &script,
        vec![("LFS_URL".into(), lfs_url), ("CONTENT".into(), content.clone()), ("OID".into(), oid)],
    );
    // The re-materialized working file is byte-identical to the original.
    assert!(
        cli_out.contains(content.trim_end()),
        "re-materialized file mismatch, output:\n{cli_out}"
    );
    let _ = &st;
}

// ===========================================================================
// generic-cli.spec.ts
// ===========================================================================

fn curl_cli(args: &[String], cwd: &Path) -> String {
    let mut full: Vec<String> = vec!["curl".into()];
    full.extend_from_slice(args);
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(
        &built_client_image("curl"),
        &refs,
        DockerRunOpts { cwd: Some(cwd.to_string_lossy().into_owned()), ..DockerRunOpts::default() },
    )
}

#[test]
fn generic_curl_put_get_roundtrips_raw_blob() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({ "name": "generic-cli", "moduleId": "generic", "visibility": "public" }),
    );
    let mount = repo_mount_path(&repo);
    let token = token_secret(&create_token(&o, json!({ "name": "generic" })));

    let repo_url = format!("{}/{}", docker_reachable_url(&api_base()), mount);
    let object_path = "releases/1.0/app.bin";
    let payload = format!("hello generic {}\n", ts36());

    let work = fresh_dir("generic");
    write_text(&work.join("app.bin"), &payload);

    // Publish with real curl (Basic __token__:<secret>); body stored verbatim.
    let put_out = curl_cli(
        &[
            "-sS".into(),
            "--fail-with-body".into(),
            "-u".into(),
            format!("__token__:{token}"),
            "-X".into(),
            "PUT".into(),
            "--data-binary".into(),
            "@app.bin".into(),
            "-H".into(),
            "content-type: application/octet-stream".into(),
            format!("{repo_url}/{object_path}"),
        ],
        &work,
    );
    assert!(put_out.contains("\"ok\":true"), "PUT output:\n{put_out}");
    assert!(put_out.contains("\"sha256\""), "PUT output:\n{put_out}");

    // Server-side: the blob is retrievable and byte-identical.
    let server = expect_status(
        o.client.get(&format!("{}/{mount}/{object_path}", o.base)).send().unwrap(),
        200,
        "generic blob GET",
    );
    assert_eq!(server.bytes().unwrap(), payload.as_bytes());

    // Consume anonymously with real curl (public repo) and compare bytes.
    curl_cli(
        &[
            "-sS".into(),
            "--fail-with-body".into(),
            "-o".into(),
            "out.bin".into(),
            format!("{repo_url}/{object_path}"),
        ],
        &work,
    );
    assert_eq!(read_text(&work.join("out.bin")), payload);

    // The directory listing surfaces the stored path.
    let index = expect_status(
        o.client.get(&format!("{}/{mount}/?prefix=releases", o.base)).send().unwrap(),
        200,
        "generic index GET",
    );
    let index_text = index.text().unwrap();
    assert!(index_text.contains(object_path), "index missing {object_path}: {index_text}");
    let _ = &st;
}

// ===========================================================================
// puppet-cli.spec.ts
// ===========================================================================

/// A Puppet module .tar.gz: a wrapping `<slug>-<version>/` dir whose
/// metadata.json `name` is the dashed slug `<owner>-<name>` (port of TS
/// puppetArchive; gzip uses stored deflate blocks).
fn puppet_archive(slug: &str, version: &str) -> Vec<u8> {
    let dir = format!("{slug}-{version}");
    let metadata = json!({ "name": slug, "version": version }).to_string();
    let mut tar = Vec::new();
    tar.extend_from_slice(&tar_entry(&format!("{dir}/metadata.json"), metadata.as_bytes()));
    tar.extend_from_slice(&tar_entry(&format!("{dir}/README.md"), b"hello\n"));
    tar.resize(tar.len() + 1024, 0); // two 512-byte zero end-of-archive blocks
    gzip_store(&tar)
}

fn puppet_cli(args: &[&str], cwd: &Path) -> String {
    docker_run(
        cli_image("puppet"),
        args,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            entrypoint: Some("puppet".to_string()),
            user: Some("root"),
            ..DockerRunOpts::default()
        },
    )
}

#[test]
fn puppet_http_multipart_publish_then_module_install_roundtrips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({ "name": "puppet-cli", "moduleId": "puppet", "visibility": "public" }),
    );
    let mount = repo_mount_path(&repo);
    let token = token_secret(&create_token(&o, json!({ "name": "puppet" })));

    // Forge lowercases owners and `puppet module install` lowercases the slug:
    // owner (alphanumeric) and name ([a-z][a-z0-9_]*) must be lowercase. The
    // version is immutable on a shared DB, so make it unique per run.
    let id = run_id();
    let forge_owner = "hootlabs";
    let name = format!("apache_{id}");
    let slug = format!("{forge_owner}-{name}");
    let version = "1.0.0";
    let release_slug = format!("{slug}-{version}");
    let filename = format!("{release_slug}.tar.gz");

    let archive = puppet_archive(&slug, version);
    let sha256 = hex(&hashing::sha256(&archive));
    let md5 = hex(&hashing::md5(&archive));

    // Publish via raw multipart HTTP: POST /<mount>/v3/releases, field `file`,
    // with the hoot_ token as Bearer credential (write route needs action:write).
    let (boundary, body) =
        multipart_body(&[Part::file("file", &filename, "application/gzip", archive.clone())]);
    let publish = o
        .client
        .post(&format!("{}/{mount}/v3/releases", o.base))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(body)
        .send()
        .unwrap();
    let publish_v: Value = serde_json::from_str(
        &expect_status(publish, 201, "puppet release publish").text().unwrap(),
    )
    .unwrap();
    assert_eq!(publish_v, json!({ "slug": release_slug, "version": version }), "{publish_v}");

    // Server-side: the release detail exposes the file hashes + metadata name.
    let detail =
        get_json(&o, &format!("/{mount}/v3/releases/{release_slug}"), "puppet release detail");
    assert_eq!(detail["slug"], json!(release_slug), "{detail}");
    assert_eq!(detail["version"], json!(version), "{detail}");
    assert_eq!(detail["metadata"]["name"], json!(slug), "{detail}");
    assert_eq!(detail["metadata"]["version"], json!(version), "{detail}");
    assert_eq!(detail["file_md5"], json!(md5), "{detail}");
    assert_eq!(detail["file_sha256"], json!(sha256), "{detail}");

    // The module JSON resolves the current release to the published version.
    let module_json = get_json(&o, &format!("/{mount}/v3/modules/{slug}"), "puppet module json");
    assert_eq!(module_json["slug"], json!(slug), "{module_json}");
    assert_eq!(module_json["name"], json!(name), "{module_json}");
    assert_eq!(module_json["current_release"]["version"], json!(version), "{module_json}");

    // The tarball blob is downloadable and byte-identical to the upload.
    let file = expect_status(
        o.client.get(&format!("{}/{mount}/v3/files/{filename}", o.base)).send().unwrap(),
        200,
        "puppet tarball download",
    );
    assert_eq!(file.bytes().unwrap(), archive, "tarball bytes differ");

    // Consume with the real puppet client against our plain-HTTP forge. Puppet
    // honors http --module_repository; --target-dir lives under the mounted
    // host tmpdir so we can assert on the host; --ignore-dependencies skips
    // dep lookup.
    let repo_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let work = fresh_dir("puppet");
    let target_dir = work.join("modules");
    let out = puppet_cli(
        &[
            "module",
            "install",
            "--module_repository",
            &repo_url,
            "--target-dir",
            &target_dir.to_string_lossy(),
            "--ignore-dependencies",
            &slug,
        ],
        &work,
    );
    assert!(out.contains(&slug), "install output:\n{out}");
    assert!(out.contains(&format!("v{version}")), "install output:\n{out}");
    // The unpacked module dir is named after the module (no owner prefix).
    assert!(
        target_dir.join(&name).exists(),
        "expected unpacked module at {}",
        target_dir.join(&name).display()
    );
    let _ = &st;
}

// ===========================================================================
// chef-cli.spec.ts
// ===========================================================================

fn knife_cli(args: &[&str], cwd: &Path) -> String {
    docker_run(
        &built_client_image("chef"),
        args,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            entrypoint: Some("knife".into()),
            env: vec![("HOME".into(), cwd.to_string_lossy().into_owned())],
            ..DockerRunOpts::default()
        },
    )
}

#[test]
fn chef_http_multipart_publish_then_knife_supermarket_download_roundtrips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo =
        create_repo(&o, json!({ "name": "chef-cli", "moduleId": "chef", "visibility": "public" }));
    let mount = repo_mount_path(&repo);
    let secret = token_secret(&create_token(&o, json!({ "name": "chef" })));

    let id = run_id();
    let cookbook = format!("hootcb_{id}"); // [a-z0-9_-]+
    let version = "1.0.0";
    let tarball = gzip_store(format!("hootifactory chef e2e {id}\n").as_bytes());

    // Publish via raw HTTP multipart (parts named exactly `cookbook` + `tarball`).
    let (boundary, body) = multipart_body(&[
        Part::text(
            "cookbook",
            json!({
                "name": cookbook,
                "version": version,
                "description": "hootifactory chef e2e",
                "maintainer": "e2e",
                "license": "Apache-2.0",
                "category": "Other"
            })
            .to_string(),
        ),
        Part::file("tarball", &format!("{cookbook}-{version}.tar.gz"), "application/gzip", tarball),
    ]);
    let publish = o
        .client
        .post(&format!("{}/{mount}/api/v1/cookbooks", o.base))
        .header("authorization", format!("Basic {}", b64(format!("__token__:{secret}").as_bytes())))
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(body)
        .send()
        .unwrap();
    let publish_v: Value =
        serde_json::from_str(&expect_status(publish, 201, "cookbook publish").text().unwrap())
            .unwrap();
    let uri = publish_v["uri"].as_str().unwrap_or_default().to_string();
    assert!(uri.contains(&format!("/api/v1/cookbooks/{cookbook}")), "unexpected uri: {uri}");

    // Server-side: the cookbook + version + universe + download all resolve.
    let cb = get_json(&o, &format!("/{mount}/api/v1/cookbooks/{cookbook}"), "cookbook detail");
    assert!(
        cb["latest_version"].as_str().unwrap_or_default().contains("1_0_0"),
        "latest_version: {cb}"
    );
    expect_status(
        o.client
            .get(&format!("{}/{mount}/api/v1/cookbooks/{cookbook}/versions/1_0_0/download", o.base))
            .send()
            .unwrap(),
        200,
        "cookbook version download",
    );
    expect_status(
        o.client.get(&format!("{}/{mount}/universe", o.base)).send().unwrap(),
        200,
        "universe endpoint",
    );

    // Consume with the real knife client. supermarket_site is the repo ROOT URL
    // (knife appends /api/v1/... itself). Plain http needs no insecure flag.
    let repo_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let work = fresh_dir("chef");
    let config_rb = work.join("config.rb");
    write_text(&config_rb, &format!("knife[:supermarket_site] = \"{repo_url}\"\n"));

    let list =
        knife_cli(&["supermarket", "search", &cookbook, "-c", &config_rb.to_string_lossy()], &work);
    assert!(list.contains(cookbook.as_str()), "search output:\n{list}");

    let dl_path = work.join("dl.tar.gz");
    knife_cli(
        &[
            "supermarket",
            "download",
            &cookbook,
            version,
            "-c",
            &config_rb.to_string_lossy(),
            "-f",
            &dl_path.to_string_lossy(),
        ],
        &work,
    );
    let meta = fs::metadata(&dl_path)
        .unwrap_or_else(|_| panic!("downloaded tarball missing: {}", dl_path.display()));
    assert!(meta.len() > 0, "downloaded tarball is empty");
    let _ = &st;
}

// ===========================================================================
// homebrew-cli.spec.ts
// ===========================================================================

#[test]
fn homebrew_http_multipart_put_formula_and_bottle_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();

    // The brew client image is provisioned for the homebrew JSON-API e2e surface.
    assert!(
        cli_image("homebrew").contains("homebrew/brew"),
        "homebrew image must be homebrew/brew, got {}",
        cli_image("homebrew")
    );

    let o = setup_owner(&st);
    let repo = create_repo(
        &o,
        json!({ "name": "homebrew-cli", "moduleId": "homebrew", "visibility": "public" }),
    );
    let mount = repo_mount_path(&repo);
    let token = token_secret(&create_token(&o, json!({ "name": "homebrew" })));

    let id = run_id();
    let name = format!("hoot{id}"); // /^[a-z0-9._+@-]+$/
    let version = "1.0.0"; // /^[A-Za-z0-9._+-]+$/
    let tag = "x86_64_linux"; // /^[a-z0-9_]+$/
    let file_name = format!("{name}-{version}.{tag}.bottle.tar.gz");
    let auth = format!("Basic {}", b64(format!("__token__:{token}").as_bytes()));

    // The server stores the blob verbatim and only screens the filename grammar,
    // so any non-empty gzip round-trips through publish + server GET.
    let bottle_bytes = gzip_store(format!("hoot bottle {id}").as_bytes());

    // Publish: required `bottle` File part + optional `formula` JSON TEXT part.
    // Name/version/tag come from the URL path.
    let put_once = || {
        let (boundary, body) = multipart_body(&[
            Part::file("bottle", &file_name, "application/gzip", bottle_bytes.clone()),
            Part::text(
                "formula",
                json!({
                    "desc": "hoot e2e",
                    "homepage": "https://example.test",
                    "license": "MIT"
                })
                .to_string(),
            ),
        ]);
        o.client
            .put(&format!("{}/{mount}/api/formula/{name}/{version}/{tag}", o.base))
            .header("authorization", &auth)
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(body)
            .send()
            .unwrap()
    };
    let put_v: Value =
        serde_json::from_str(&expect_status(put_once(), 201, "formula PUT").text().unwrap())
            .unwrap();
    assert_eq!(put_v["ok"], json!(true), "{put_v}");
    assert_eq!(put_v["name"], json!(name), "{put_v}");
    assert_eq!(put_v["version"], json!(version), "{put_v}");
    assert_eq!(put_v["tag"], json!(tag), "{put_v}");

    // The per-formula JSON object brew's from_api install path reads. The read
    // route requires a literal `.json` suffix on the name.
    let formula = get_json(&o, &format!("/{mount}/api/formula/{name}.json"), "formula json");
    assert_eq!(formula["name"], json!(name), "{formula}");
    assert_eq!(formula["versions"]["stable"], json!(version), "{formula}");
    let file_meta = &formula["bottle"]["stable"]["files"][tag];
    let furl = file_meta["url"].as_str().unwrap_or_default();
    assert!(furl.contains(&format!("/bottles/{file_name}")), "bottle url: {furl}");
    assert!(
        regex::Regex::new(r"^[a-f0-9]{64}$")
            .unwrap()
            .is_match(file_meta["sha256"].as_str().unwrap_or_default()),
        "sha256 shape: {file_meta}"
    );

    // The aggregate index + names listing surface the published formula.
    let index = get_json(&o, &format!("/{mount}/api/formula.json"), "aggregate formula index");
    let found =
        index.as_array().map(|arr| arr.iter().any(|f| f["name"] == json!(name))).unwrap_or(false);
    assert!(found, "aggregate index lacks {name}: {index}");

    let names = expect_status(
        o.client.get(&format!("{}/{mount}/api/formula_names.txt", o.base)).send().unwrap(),
        200,
        "formula names listing",
    );
    let names_text = names.text().unwrap();
    assert!(names_text.split('\n').any(|l| l == name), "names listing lacks {name}:\n{names_text}");

    // Download the bottle blob brew would `curl` from the advertised URL.
    let blob = expect_status(
        o.client.get(&format!("{}/{mount}/bottles/{file_name}", o.base)).send().unwrap(),
        200,
        "bottle blob GET",
    );
    assert!(header_get(&blob, "content-type").contains("application/gzip"), "blob content-type");
    assert_eq!(blob.bytes().unwrap(), bottle_bytes, "bottle bytes differ");

    // The advertised URL embeds the in-container repo mount path a real brew
    // resolves via HOMEBREW_API_DOMAIN/HOMEBREW_BOTTLE_DOMAIN.
    let repo_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    assert!(furl.contains(&format!("{mount}/bottles/{file_name}")), "advertised url: {furl}");
    assert!(repo_url.contains(&mount), "repo url: {repo_url}");

    // A bottle file (name+version+tag) is immutable: re-publishing returns 409.
    let dup = put_once();
    assert_eq!(dup.status().as_u16(), 409, "duplicate publish must 409");
    let dup_v: Value = serde_json::from_str(&dup.text().unwrap()).unwrap();
    assert_eq!(dup_v["error"], json!("bottle already exists"), "{dup_v}");
    let _ = &st;
}

// ===========================================================================
// docker-cli.spec.ts
// ===========================================================================

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// TS docker(): host-docker CLI; the daemon socket is bind-mounted and
/// DOCKER_HOST points at it (docker-outside-of-docker).
fn docker_cli(
    args: &[String],
    docker_config: &Path,
    input: Option<&str>,
    allow_fail: bool,
) -> String {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let socket = docker_socket_path();
    docker_run(
        cli_image("docker"),
        &refs,
        DockerRunOpts {
            entrypoint: Some("docker".to_string()),
            env: vec![
                ("DOCKER_CONFIG".into(), docker_config.to_string_lossy().into_owned()),
                ("DOCKER_HOST".into(), format!("unix://{socket}")),
            ],
            input: input.map(str::to_string),
            user: Some("root"),
            allow_fail,
            ..DockerRunOpts::default()
        },
    )
}

fn docker_ok(args: &[&str], cfg: &Path) -> String {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    docker_cli(&owned, cfg, None, false)
}

fn docker_stdin(args: &[&str], cfg: &Path, input: &str) -> String {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    docker_cli(&owned, cfg, Some(input), false)
}

fn docker_try(args: &[&str], cfg: &Path) -> String {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    docker_cli(&owned, cfg, None, true)
}

/// Write a FROM-scratch build context (offline) and return its directory.
fn scratch_context() -> PathBuf {
    let ctx = fresh_dir("docker");
    write_text(&ctx.join("hello.txt"), "hello from hootifactory\n");
    write_text(&ctx.join("Dockerfile"), "FROM scratch\nCOPY hello.txt /hello.txt\n");
    ctx
}

/// A FROM-scratch context whose N distinct COPY instructions each become a layer.
fn multi_layer_context(layers: usize, nonce: &str) -> PathBuf {
    let ctx = fresh_dir("docker-multi");
    let mut lines = vec!["FROM scratch".to_string()];
    for i in 0..layers {
        write_text(
            &ctx.join(format!("f{i}.txt")),
            &format!("layer-{i}-{nonce}-{}\n", "x".repeat(64)),
        );
        lines.push(format!("COPY f{i}.txt /f{i}.txt"));
    }
    write_text(&ctx.join("Dockerfile"), &format!("{}\n", lines.join("\n")));
    ctx
}

/// A FROM-scratch context with one large, incompressible layer of `bytes`.
fn large_layer_context(bytes: usize) -> PathBuf {
    let ctx = fresh_dir("docker-large");
    write_bytes(&ctx.join("big.bin"), &pseudo_random_bytes(bytes));
    write_text(&ctx.join("Dockerfile"), "FROM scratch\nADD big.bin /big.bin\n");
    ctx
}

/// Parse the `sha256:...` digest out of a `repo@sha256:...` reference.
fn digest_of(repo_digest: &str) -> &str {
    repo_digest.rsplit_once('@').map(|(_, d)| d).unwrap_or(repo_digest)
}

fn manifest_url(o: &Owner, org: &str, repo: &str, app: &str) -> String {
    format!("{}/v2/{org}/{repo}/{app}/manifests", o.base)
}

/// Resolve a pushed tag to its concrete image manifest. Modern `docker build`
/// (BuildKit) pushes an OCI image index, so follow it to the real platform
/// image (skipping the attestation manifest, whose platform is `unknown`).
fn image_manifest(o: &Owner, org: &str, repo: &str, app: &str, reference: &str) -> Value {
    let top = expect_status(
        o.client
            .get(&format!("{}/{reference}", manifest_url(o, org, repo, app)))
            .header("accept", MANIFEST_ACCEPT)
            .send()
            .unwrap(),
        200,
        "top-level manifest GET",
    );
    let doc: Value = serde_json::from_str(&top.text().unwrap()).unwrap();
    let Some(manifests) = doc.get("manifests").and_then(Value::as_array) else {
        return doc;
    };
    let image = manifests
        .iter()
        .find(|m| m["platform"]["os"].as_str().map(|os| os != "unknown").unwrap_or(false));
    let image = image
        .unwrap_or_else(|| panic!("image index must reference a concrete platform image: {doc}"));
    let digest = image["digest"].as_str().unwrap_or_default();
    let res = expect_status(
        o.client
            .get(&format!("{}/{digest}", manifest_url(o, org, repo, app)))
            .header("accept", MANIFEST_ACCEPT)
            .send()
            .unwrap(),
        200,
        "platform manifest GET",
    );
    serde_json::from_str(&res.text().unwrap()).unwrap()
}

#[test]
fn docker_build_push_pull_roundtrips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    create_repo(&o, json!({ "name": "containers", "moduleId": "docker" }));

    let image = format!("{host}/{}/containers/app", o.org_slug);
    let reference = format!("{image}:1.0");

    // login (creds stored, used for the per-op token flow)
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);

    // build a tiny FROM scratch image (no network needed)
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);

    // push
    docker_ok(&["push", &reference], &cfg);

    // the tag is visible via the registry API
    let tags = get_json(&o, &format!("/v2/{}/containers/app/tags/list", o.org_slug), "tags list");
    assert_eq!(tags["tags"].as_array().map(|a| a.contains(&json!("1.0"))), Some(true), "{tags}");

    // manifest HEAD returns a content digest
    let head = expect_status(
        o.client
            .head(&format!("{}/1.0", manifest_url(&o, &o.org_slug, "containers", "app")))
            .send()
            .unwrap(),
        200,
        "manifest HEAD",
    );
    let digest_hdr = header_get(&head, "docker-content-digest");
    assert!(digest_hdr.starts_with("sha256:"), "digest header: {digest_hdr}");

    // remove locally, then pull back from our registry
    docker_ok(&["rmi", "-f", &reference], &cfg);
    docker_ok(&["pull", &reference], &cfg);
    let inspect = docker_ok(&["image", "inspect", &reference], &cfg);
    assert!(
        inspect.contains(&format!("{}/containers/app", o.org_slug)),
        "inspect output:\n{inspect}"
    );

    // cleanup (best-effort)
    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_multiple_tags_on_one_image_push_and_pull_back() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-tags");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let image = format!("{host}/{}/{repo_name}/app", o.org_slug);
    let versioned = format!("{image}:1.0");
    let latest = format!("{image}:latest");

    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &versioned, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["tag", &versioned, &latest], &cfg);
    docker_ok(&["push", &versioned], &cfg);
    docker_ok(&["push", &latest], &cfg);

    let tags = get_json(&o, &format!("/v2/{}/{repo_name}/app/tags/list", o.org_slug), "tags list");
    let tag_list = tags["tags"].as_array().cloned().unwrap_or_default();
    assert!(tag_list.contains(&json!("1.0")), "{tags}");
    assert!(tag_list.contains(&json!("latest")), "{tags}");

    docker_ok(&["rmi", "-f", &versioned, &latest], &cfg);
    docker_ok(&["pull", &versioned], &cfg);
    docker_ok(&["pull", &latest], &cfg);
    for r in [&versioned, &latest] {
        let inspect = docker_ok(&["image", "inspect", r], &cfg);
        assert!(
            inspect.contains(&format!("{}/{repo_name}/app", o.org_slug)),
            "inspect {r}:\n{inspect}"
        );
    }

    let _ = docker_try(&["rmi", "-f", &versioned, &latest], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_pull_by_content_digest() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-digest");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let image = format!("{host}/{}/{repo_name}/app", o.org_slug);
    let reference = format!("{image}:1.0");

    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);

    let repo_digest =
        docker_ok(&["inspect", "--format", "{{index .RepoDigests 0}}", &reference], &cfg)
            .trim()
            .to_string();
    let digest = digest_of(&repo_digest).to_string();
    assert!(digest.starts_with("sha256:"), "repo digest: {repo_digest}");

    // confirm the digest matches what the registry reports for the tag
    let head = expect_status(
        o.client
            .head(&format!("{}/1.0", manifest_url(&o, &o.org_slug, &repo_name, "app")))
            .send()
            .unwrap(),
        200,
        "manifest HEAD",
    );
    assert_eq!(header_get(&head, "docker-content-digest"), digest);

    docker_ok(&["rmi", "-f", &reference], &cfg);
    let by_digest = format!("{image}@{digest}");
    docker_ok(&["pull", &by_digest], &cfg);
    let inspect = docker_ok(&["image", "inspect", &by_digest], &cfg);
    assert!(inspect.contains(&format!("{}/{repo_name}/app", o.org_slug)), "inspect:\n{inspect}");

    let _ = docker_try(&["rmi", "-f", &by_digest], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_deleting_tag_via_registry_api_removes_it_from_repository() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-untag");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let reference = format!("{host}/{}/{repo_name}/app:1.0", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);

    let manifest_path = format!("/v2/{}/{repo_name}/app/manifests", o.org_slug);
    let head = expect_status(
        o.client.head(&format!("{}{manifest_path}/1.0", o.base)).send().unwrap(),
        200,
        "manifest HEAD",
    );
    let digest = header_get(&head, "docker-content-digest");
    assert!(digest.starts_with("sha256:"), "digest: {digest}");

    expect_status(
        o.client.delete(&format!("{}{manifest_path}/1.0", o.base)).send().unwrap(),
        202,
        "manifest DELETE",
    );

    // The deleted tag no longer resolves and drops out of the tag listing.
    let by_tag = o.client.get(&format!("{}{manifest_path}/1.0", o.base)).send().unwrap();
    assert_eq!(by_tag.status().as_u16(), 404, "deleted tag must 404");

    let tags = get_json(&o, &format!("/v2/{}/{repo_name}/app/tags/list", o.org_slug), "tags list");
    assert_ne!(tags["tags"].as_array().map(|a| a.contains(&json!("1.0"))), Some(true), "{tags}");

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_anonymous_pull_allowed_for_public_repo() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-public");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker", "visibility": "public" }));

    let reference = format!("{host}/{}/{repo_name}/app:pub", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);
    docker_ok(&["rmi", "-f", &reference], &cfg);
    docker_ok(&["logout", &host], &cfg);

    // a fresh, empty docker config holds no credentials at all
    let anon_cfg = fresh_dir("docker-anon");
    docker_ok(&["pull", &reference], &anon_cfg);
    let inspect = docker_ok(&["image", "inspect", &reference], &anon_cfg);
    assert!(inspect.contains(&format!("{}/{repo_name}/app", o.org_slug)), "inspect:\n{inspect}");

    let _ = docker_try(&["rmi", "-f", &reference], &anon_cfg);
    let _ = &st;
}

#[test]
fn docker_push_rejected_without_authentication() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-private");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let reference = format!("{host}/{}/{repo_name}/app:priv", o.org_slug);
    // build with a fresh, empty config (no docker login ever performed)
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);

    let push_error = docker_try(&["push", &reference], &cfg);
    assert!(
        regex::Regex::new(r"(?i)unauthorized|denied|401").unwrap().is_match(&push_error),
        "push error output:\n{push_error}"
    );

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = &st;
}

#[test]
fn docker_pulling_nonexistent_tag_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-missing-tag");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let image = format!("{host}/{}/{repo_name}/app", o.org_slug);
    let reference = format!("{image}:1.0");
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);

    // version 2.0 was never pushed: the registry has no manifest for that tag
    let pull_error = docker_try(&["pull", &format!("{image}:2.0")], &cfg);
    assert!(
        regex::Regex::new(r"(?i)not found|manifest unknown|unknown|404")
            .unwrap()
            .is_match(&pull_error),
        "pull error output:\n{pull_error}"
    );

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_pulling_nonexistent_repository_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    // an authenticated session that never created this repository
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);

    let missing_repo = uniq("docker-no-such-repo");
    let reference = format!("{host}/{}/{missing_repo}/app:1.0", o.org_slug);
    let pull_error = docker_try(&["pull", &reference], &cfg);
    assert!(
        regex::Regex::new(r"(?i)not found|unauthorized|denied|unknown|404|401|403")
            .unwrap()
            .is_match(&pull_error),
        "pull error output:\n{pull_error}"
    );

    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_private_pull_without_auth_is_rejected() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    // private is the default (visibility omitted)
    let repo_name = uniq("docker-private-pull");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let reference = format!("{host}/{}/{repo_name}/app:1.0", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);
    docker_ok(&["rmi", "-f", &reference], &cfg);
    docker_ok(&["logout", &host], &cfg);

    // a fresh, empty docker config holds no credentials at all
    let anon_cfg = fresh_dir("docker-anon");
    let pull_error = docker_try(&["pull", &reference], &anon_cfg);
    assert!(
        regex::Regex::new(r"(?i)unauthorized|denied|authentication|401")
            .unwrap()
            .is_match(&pull_error),
        "pull error output:\n{pull_error}"
    );

    let _ = docker_try(&["rmi", "-f", &reference], &anon_cfg);
    let _ = &st;
}

#[test]
fn docker_pull_by_nonexistent_digest_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-bad-digest");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let image = format!("{host}/{}/{repo_name}/app", o.org_slug);
    let reference = format!("{image}:1.0");
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &reference, &scratch_context().to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);

    // a syntactically valid but unknown digest (64 hex zeros) has no manifest
    let zero_digest = format!("sha256:{}", "0".repeat(64));
    let pull_error = docker_try(&["pull", &format!("{image}@{zero_digest}")], &cfg);
    assert!(
        regex::Regex::new(r"(?i)not found|manifest unknown|unknown|404")
            .unwrap()
            .is_match(&pull_error),
        "pull error output:\n{pull_error}"
    );

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_multi_layer_image_pushes_and_pulls_every_distinct_layer_blob_concurrently() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-multi");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let reference = format!("{host}/{}/{repo_name}/app:1.0", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    let ctx = multi_layer_context(4, &run_id());
    docker_ok(&["build", "-t", &reference, &ctx.to_string_lossy()], &cfg);
    docker_ok(&["push", &reference], &cfg);

    // The pushed manifest references the config plus every distinct layer blob,
    // and each blob is independently readable.
    let manifest = image_manifest(&o, &o.org_slug, &repo_name, "app", "1.0");
    let layers = manifest["layers"].as_array().cloned().unwrap_or_default();
    assert!(layers.len() >= 3, "layers: {manifest}");
    let mut digests: Vec<String> =
        layers.iter().map(|l| l["digest"].as_str().unwrap_or_default().to_string()).collect();
    digests.push(manifest["config"]["digest"].as_str().unwrap_or_default().to_string());
    let unique: std::collections::HashSet<&String> = digests.iter().collect();
    assert_eq!(unique.len(), digests.len(), "all digests must be distinct: {digests:?}");
    for digest in &digests {
        let blob = o
            .client
            .get(&format!("{}/v2/{}/{repo_name}/app/blobs/{digest}", o.base, o.org_slug))
            .send()
            .unwrap();
        assert_eq!(blob.status().as_u16(), 200, "blob {digest}");
    }

    // A clean pull must reassemble every layer.
    docker_ok(&["rmi", "-f", &reference], &cfg);
    docker_ok(&["pull", &reference], &cfg);
    let inspect = docker_ok(&["image", "inspect", &reference], &cfg);
    assert!(inspect.contains(&format!("{}/{repo_name}/app", o.org_slug)), "inspect:\n{inspect}");

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_large_layer_blob_streams_through_push_and_pull_intact() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_name = uniq("docker-large");
    create_repo(&o, json!({ "name": repo_name, "moduleId": "docker" }));

    let reference = format!("{host}/{}/{repo_name}/app:1.0", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(
        &["build", "-t", &reference, &large_layer_context(16 * 1024 * 1024).to_string_lossy()],
        &cfg,
    );
    docker_ok(&["push", &reference], &cfg);

    // The large layer blob is served with a content-length and supports ranged
    // reads even at multi-megabyte sizes.
    let manifest = image_manifest(&o, &o.org_slug, &repo_name, "app", "1.0");
    let layer_digest = manifest["layers"][0]["digest"]
        .as_str()
        .unwrap_or_else(|| panic!("missing layer digest: {manifest}"))
        .to_string();
    let blob_url = format!("/v2/{}/{repo_name}/app/blobs/{layer_digest}", o.org_slug);
    let head = expect_status(
        o.client.head(&format!("{}{blob_url}", o.base)).send().unwrap(),
        200,
        "blob HEAD",
    );
    let content_length: u64 = header_get(&head, "content-length").parse().unwrap_or(0);
    assert!(content_length > 1_000_000, "content-length: {content_length}");
    assert_eq!(header_get(&head, "accept-ranges"), "bytes");

    let tail = expect_status(
        o.client
            .get(&format!("{}{blob_url}", o.base))
            .header("range", "bytes=-1024")
            .send()
            .unwrap(),
        206,
        "ranged blob GET",
    );
    assert_eq!(tail.bytes().unwrap().len(), 1024);

    docker_ok(&["rmi", "-f", &reference], &cfg);
    docker_ok(&["pull", &reference], &cfg);
    let inspect = docker_ok(&["image", "inspect", &reference], &cfg);
    assert!(inspect.contains(&format!("{}/{repo_name}/app", o.org_slug)), "inspect:\n{inspect}");

    let _ = docker_try(&["rmi", "-f", &reference], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

#[test]
fn docker_same_image_pushed_to_two_repos_shares_layer_blobs_across_both() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let cfg = fresh_dir("docker-config");
    let repo_a = uniq("docker-share-a");
    let repo_b = uniq("docker-share-b");
    for name in [&repo_a, &repo_b] {
        create_repo(&o, json!({ "name": name, "moduleId": "docker" }));
    }

    let ctx = multi_layer_context(3, &run_id());
    let ref_a = format!("{host}/{}/{repo_a}/app:1.0", o.org_slug);
    let ref_b = format!("{host}/{}/{repo_b}/app:1.0", o.org_slug);
    docker_stdin(&["login", &host, "-u", &o.username, "--password-stdin"], &cfg, &o.password);
    docker_ok(&["build", "-t", &ref_a, &ctx.to_string_lossy()], &cfg);
    docker_ok(&["tag", &ref_a, &ref_b], &cfg);
    docker_ok(&["push", &ref_a], &cfg);
    // Pushing the identical image to a second repo reuses the already-stored
    // layer blobs (docker mounts them cross-repo); the push still succeeds.
    docker_ok(&["push", &ref_b], &cfg);

    let manifest_a = image_manifest(&o, &o.org_slug, &repo_a, "app", "1.0");
    let manifest_b = image_manifest(&o, &o.org_slug, &repo_b, "app", "1.0");
    let layers_a = manifest_a["layers"].as_array().unwrap();
    let layers_b = manifest_b["layers"].as_array().unwrap();
    let digests_a: Vec<&str> =
        layers_a.iter().map(|l| l["digest"].as_str().unwrap_or_default()).collect();
    let digests_b: Vec<&str> =
        layers_b.iter().map(|l| l["digest"].as_str().unwrap_or_default()).collect();
    assert_eq!(digests_b, digests_a, "layer digests must match across repos");
    // The shared layer is readable from BOTH repositories.
    for digest in &digests_b {
        for repo in [&repo_a, &repo_b] {
            let blob = o
                .client
                .get(&format!("{}/v2/{}/{repo}/app/blobs/{digest}", o.base, o.org_slug))
                .send()
                .unwrap();
            assert_eq!(blob.status().as_u16(), 200, "blob {digest} in {repo}");
        }
    }

    // A clean pull from the second repo reassembles the shared layers.
    docker_ok(&["rmi", "-f", &ref_a, &ref_b], &cfg);
    docker_ok(&["pull", &ref_b], &cfg);
    let inspect = docker_ok(&["image", "inspect", &ref_b], &cfg);
    assert!(inspect.contains(&format!("{}/{repo_b}/app", o.org_slug)), "inspect:\n{inspect}");

    let _ = docker_try(&["rmi", "-f", &ref_b], &cfg);
    let _ = docker_try(&["logout", &host], &cfg);
    let _ = &st;
}

// ===========================================================================
// helm-cli.spec.ts
// ===========================================================================

/// TS helm(): real helm CLI with a writable XDG-style HELM_* home.
fn helm_cli(args: &[&str], work: &Path, helm_home: &Path) -> String {
    docker_run(
        cli_image("helm"),
        args,
        DockerRunOpts {
            cwd: Some(work.to_string_lossy().into_owned()),
            env: vec![
                (
                    "HELM_CACHE_HOME".into(),
                    helm_home.join(".cache/helm").to_string_lossy().into_owned(),
                ),
                (
                    "HELM_CONFIG_HOME".into(),
                    helm_home.join(".config/helm").to_string_lossy().into_owned(),
                ),
                (
                    "HELM_DATA_HOME".into(),
                    helm_home.join(".local/share/helm").to_string_lossy().into_owned(),
                ),
                ("HOME".into(), helm_home.to_string_lossy().into_owned()),
            ],
            ..DockerRunOpts::default()
        },
    )
}

fn helm_ok(args: &[&str], work: &Path, home: &Path) -> String {
    helm_cli(args, work, home)
}

fn helm_try(args: &[&str], work: &Path, home: &Path) -> String {
    docker_run(
        cli_image("helm"),
        args,
        DockerRunOpts {
            cwd: Some(work.to_string_lossy().into_owned()),
            env: vec![
                ("HELM_CACHE_HOME".into(), home.join(".cache/helm").to_string_lossy().into_owned()),
                (
                    "HELM_CONFIG_HOME".into(),
                    home.join(".config/helm").to_string_lossy().into_owned(),
                ),
                (
                    "HELM_DATA_HOME".into(),
                    home.join(".local/share/helm").to_string_lossy().into_owned(),
                ),
                ("HOME".into(), home.to_string_lossy().into_owned()),
            ],
            allow_fail: true,
            ..DockerRunOpts::default()
        },
    )
}

/// Unique, lowercase, DNS-safe chart name (helm chart names must be lowercase).
fn uniq_chart(prefix: &str) -> String {
    format!("{prefix}-{}-{}", ts36(), run_id())
}

/// Scaffold a chart, override its version, and package it into <work>; returns the .tgz path.
fn scaffold_and_package(work: &Path, helm_home: &Path, chart: &str, version: &str) -> PathBuf {
    helm_ok(&["create", chart], work, helm_home);
    if version != "0.1.0" {
        let chart_yaml = work.join(chart).join("Chart.yaml");
        let original = read_text(&chart_yaml);
        let rewritten = regex::Regex::new(r"(?m)^version:.*$")
            .unwrap()
            .replace(&original, format!("version: {version}"))
            .into_owned();
        write_text(&chart_yaml, &rewritten);
    }
    helm_ok(
        &["package", &work.join(chart).to_string_lossy(), "-d", &work.to_string_lossy()],
        work,
        helm_home,
    );
    work.join(format!("{chart}-{version}.tgz"))
}

const HELM_PULL_ERR: &str = r"(?i)not found|unauthorized|denied|401|403|404|manifest unknown";

#[test]
fn helm_package_push_pull_oci() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    create_repo(&o, json!({ "name": "charts", "moduleId": "helm" }));

    let work = fresh_dir("helm");
    let home = fresh_dir("helm-home");
    helm_ok(&["create", "mychart"], &work, &home);
    helm_ok(
        &["package", &work.join("mychart").to_string_lossy(), "-d", &work.to_string_lossy()],
        &work,
        &home,
    );

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    helm_ok(
        &[
            "push",
            &work.join("mychart-0.1.0.tgz").to_string_lossy(),
            &format!("oci://{host}/{}/charts", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );

    let pull_dir = fresh_dir("helm-pull");
    helm_ok(
        &[
            "pull",
            &format!("oci://{host}/{}/charts/mychart", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
            "-d",
            &pull_dir.to_string_lossy(),
        ],
        &work,
        &home,
    );
    assert!(
        pull_dir.join("mychart-0.1.0.tgz").exists(),
        "pulled chart missing in {}",
        pull_dir.display()
    );

    // tag is visible via the registry API
    let tags = get_json(&o, &format!("/v2/{}/charts/mychart/tags/list", o.org_slug), "chart tags");
    assert_eq!(tags["tags"].as_array().map(|a| a.contains(&json!("0.1.0"))), Some(true), "{tags}");

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_show_chart_returns_chart_yaml_metadata() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-showchart";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-showchart");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("showchart");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    helm_ok(
        &[
            "push",
            &tgz.to_string_lossy(),
            &format!("oci://{host}/{}/{repo}", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );

    let shown = helm_ok(
        &[
            "show",
            "chart",
            &format!("oci://{host}/{}/{repo}/{chart}", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
        ],
        &work,
        &home,
    );
    assert!(shown.contains(&format!("name: {chart}")), "show output:\n{shown}");
    assert!(shown.contains("version: 0.1.0"), "show output:\n{shown}");

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_show_values_returns_the_chart_values() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-showvalues";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-showvalues");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("showvalues");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    helm_ok(
        &[
            "push",
            &tgz.to_string_lossy(),
            &format!("oci://{host}/{}/{repo}", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );

    // "replicaCount" is a default key produced by `helm create` scaffolding.
    let values = helm_ok(
        &[
            "show",
            "values",
            &format!("oci://{host}/{}/{repo}/{chart}", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
        ],
        &work,
        &home,
    );
    assert!(values.contains("replicaCount"), "values output:\n{values}");

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_multiple_chart_versions_pushed_and_pulled_independently() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-multiver";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-multiver");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("multiver");
    // scaffold once at 0.1.0, then bump Chart.yaml to 0.2.0 and repackage.
    let tgz_v1 = scaffold_and_package(&work, &home, &chart, "0.1.0");
    let chart_yaml = work.join(&chart).join("Chart.yaml");
    let rewritten = regex::Regex::new(r"(?m)^version:.*$")
        .unwrap()
        .replace(&read_text(&chart_yaml), "version: 0.2.0")
        .into_owned();
    write_text(&chart_yaml, &rewritten);
    helm_ok(
        &["package", &work.join(&chart).to_string_lossy(), "-d", &work.to_string_lossy()],
        &work,
        &home,
    );
    let tgz_v2 = work.join(format!("{chart}-0.2.0.tgz"));
    assert!(tgz_v1.exists(), "{} missing", tgz_v1.display());
    assert!(tgz_v2.exists(), "{} missing", tgz_v2.display());

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    for tgz in [&tgz_v1, &tgz_v2] {
        helm_ok(
            &[
                "push",
                &tgz.to_string_lossy(),
                &format!("oci://{host}/{}/{repo}", o.org_slug),
                "--plain-http",
            ],
            &work,
            &home,
        );
    }

    let tags = get_json(&o, &format!("/v2/{}/{repo}/{chart}/tags/list", o.org_slug), "chart tags");
    let tag_list = tags["tags"].as_array().cloned().unwrap_or_default();
    assert!(tag_list.contains(&json!("0.1.0")), "{tags}");
    assert!(tag_list.contains(&json!("0.2.0")), "{tags}");

    for (ver, dir_label) in [("0.1.0", "v1"), ("0.2.0", "v2")] {
        let pull_dir = fresh_dir(&format!("helm-multiver-{dir_label}"));
        helm_ok(
            &[
                "pull",
                &format!("oci://{host}/{}/{repo}/{chart}", o.org_slug),
                "--version",
                ver,
                "--plain-http",
                "-d",
                &pull_dir.to_string_lossy(),
            ],
            &work,
            &home,
        );
        assert!(
            pull_dir.join(format!("{chart}-{ver}.tgz")).exists(),
            "pull {ver}: {} missing",
            pull_dir.join(format!("{chart}-{ver}.tgz")).display()
        );
    }

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_pull_untar_expands_the_chart_directory() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-untar";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-untar");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("untar");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    helm_ok(
        &[
            "push",
            &tgz.to_string_lossy(),
            &format!("oci://{host}/{}/{repo}", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );

    let untar_dir = fresh_dir("helm-untar-out");
    helm_ok(
        &[
            "pull",
            &format!("oci://{host}/{}/{repo}/{chart}", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
            "--untar",
            "-d",
            &untar_dir.to_string_lossy(),
        ],
        &work,
        &home,
    );
    // --untar expands into a chart subdirectory rather than leaving a .tgz.
    assert!(
        untar_dir.join(&chart).join("Chart.yaml").exists(),
        "expected {}/Chart.yaml",
        untar_dir.join(&chart).display()
    );

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_writes_are_rejected_on_a_virtual_repository() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));

    let virtual_name = "charts-virtual";
    create_repo(&o, json!({ "name": virtual_name, "moduleId": "helm", "kind": "virtual" }));

    let work = fresh_dir("helm-virtual");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("virt");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );

    // Writes to a virtual helm repository are rejected at dispatch; the strict
    // call must fail (docker_run panics on non-zero exit).
    let strict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        helm_cli(
            &[
                "push",
                &tgz.to_string_lossy(),
                &format!("oci://{host}/{}/{virtual_name}", o.org_slug),
                "--plain-http",
            ],
            &work,
            &home,
        )
    }));
    assert!(strict.is_err(), "push to virtual repo must fail");

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_pulling_a_nonexistent_chart_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-pull-missing-chart";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-pull-missing-chart");
    let home = fresh_dir("helm-home");
    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );

    let missing_chart = uniq_chart("ghost");
    let pull_dir = fresh_dir("helm-pull-missing-chart-out");
    let message = helm_try(
        &[
            "pull",
            &format!("oci://{host}/{}/{repo}/{missing_chart}", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
            "-d",
            &pull_dir.to_string_lossy(),
        ],
        &work,
        &home,
    );
    assert!(
        regex::Regex::new(HELM_PULL_ERR).unwrap().is_match(&message),
        "pull error output:\n{message}"
    );
    assert!(
        !pull_dir.join(format!("{missing_chart}-0.1.0.tgz")).exists(),
        "no tarball must materialize"
    );

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_pulling_a_nonexistent_version_of_an_existing_chart_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-pull-missing-version";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-pull-missing-version");
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("versioned");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );
    helm_ok(
        &[
            "push",
            &tgz.to_string_lossy(),
            &format!("oci://{host}/{}/{repo}", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );

    let pull_dir = fresh_dir("helm-pull-missing-version-out");
    let message = helm_try(
        &[
            "pull",
            &format!("oci://{host}/{}/{repo}/{chart}", o.org_slug),
            "--version",
            "9.9.9",
            "--plain-http",
            "-d",
            &pull_dir.to_string_lossy(),
        ],
        &work,
        &home,
    );
    assert!(
        regex::Regex::new(HELM_PULL_ERR).unwrap().is_match(&message),
        "pull error output:\n{message}"
    );
    assert!(!pull_dir.join(format!("{chart}-9.9.9.tgz")).exists(), "no tarball must materialize");

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

#[test]
fn helm_pushing_without_a_registry_login_is_rejected() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    // Private repo is the default (visibility omitted).
    let repo = "charts-push-noauth";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-push-noauth");
    // Fresh helmHome with NO stored registry credentials — never run registry login.
    let home = fresh_dir("helm-home");
    let chart = uniq_chart("noauth");
    let tgz = scaffold_and_package(&work, &home, &chart, "0.1.0");

    let message = helm_try(
        &[
            "push",
            &tgz.to_string_lossy(),
            &format!("oci://{host}/{}/{repo}", o.org_slug),
            "--plain-http",
        ],
        &work,
        &home,
    );
    assert!(
        regex::Regex::new(r"(?i)unauthorized|denied|authentication|login|401|403")
            .unwrap()
            .is_match(&message),
        "push error output:\n{message}"
    );

    // The unauthenticated push must not have created a tag.
    let resp = o
        .client
        .get(&format!("{}/v2/{}/{repo}/{chart}/tags/list", o.base, o.org_slug))
        .send()
        .unwrap();
    assert_ne!(resp.status().as_u16(), 200, "tags list must not resolve");
    let _ = &st;
}

#[test]
fn helm_show_chart_on_a_nonexistent_chart_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = "charts-show-missing";
    create_repo(&o, json!({ "name": repo, "moduleId": "helm" }));

    let work = fresh_dir("helm-show-missing");
    let home = fresh_dir("helm-home");
    helm_ok(
        &["registry", "login", &host, "-u", &o.username, "-p", &o.password, "--plain-http"],
        &work,
        &home,
    );

    let missing_chart = uniq_chart("phantom");
    let message = helm_try(
        &[
            "show",
            "chart",
            &format!("oci://{host}/{}/{repo}/{missing_chart}", o.org_slug),
            "--version",
            "0.1.0",
            "--plain-http",
        ],
        &work,
        &home,
    );
    assert!(
        regex::Regex::new(HELM_PULL_ERR).unwrap().is_match(&message),
        "show error output:\n{message}"
    );

    let _ = helm_try(&["registry", "logout", &host], &work, &home);
    let _ = &st;
}

// ===========================================================================
// oci-cli.spec.ts (ORAS)
// ===========================================================================

fn run_oras(args: &[&str], cwd: &Path) -> String {
    docker_run(
        cli_image("oras"),
        args,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            env: vec![(
                "ORAS_CACHE".into(),
                cwd.join(".oras-cache").to_string_lossy().into_owned(),
            )],
            ..DockerRunOpts::default()
        },
    )
}

fn run_oras_try(args: &[&str], cwd: &Path) -> String {
    docker_run(
        cli_image("oras"),
        args,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            env: vec![(
                "ORAS_CACHE".into(),
                cwd.join(".oras-cache").to_string_lossy().into_owned(),
            )],
            allow_fail: true,
            ..DockerRunOpts::default()
        },
    )
}

fn digest_from(output: &str) -> String {
    let re = regex::Regex::new(r"sha256:[a-f0-9]{64}").unwrap();
    re.find(output)
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("no sha256 digest in oras output:\n{output}"))
}

/// A unique, slug-safe suffix mirroring the npm spec's timestamp+uuid approach.
fn oci_suffix() -> String {
    format!("{}-{}", ts36(), run_id())
}

/// Flatten an `oras discover --format json` document into referrer entries,
/// tolerating either the `manifests` or `referrers` array key.
fn discover_referrers(output: &str) -> Vec<Value> {
    let root: Value = serde_json::from_str(output)
        .unwrap_or_else(|e| panic!("discover output not JSON ({e}):\n{output}"));
    let mut out = Vec::new();
    fn walk(node: &Value, out: &mut Vec<Value>) {
        let children = node
            .get("manifests")
            .or_else(|| node.get("referrers"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for child in children {
            walk(&child, out);
            out.push(child);
        }
    }
    walk(&root, &mut out);
    out
}

#[test]
fn oras_push_pull_attach_discover_roundtrips_artifacts() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    create_repo(&o, json!({ "name": "artifacts", "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras" })));

    let work = fresh_dir("oci");
    let pull_dir = work.join("pulled");
    fs::create_dir_all(&pull_dir).unwrap();
    write_text(&work.join("payload.txt"), "hello from oras\n");
    write_text(
        &work.join("sbom.json"),
        &json!({ "name": "artifact", "packages": ["payload"] }).to_string(),
    );

    let target = format!("{host}/{}/artifacts/demo:v1", o.org_slug);
    let payload_type = "application/vnd.hootifactory.test.payload";

    let artifact_type = "application/vnd.hootifactory.test.artifact";
    let sbom_type = "application/vnd.hootifactory.test.sbom";
    let auth_flags: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let payload_arg = format!("payload.txt:{payload_type}");
    let push_args = oras_args(&[
        &["push"],
        &auth_flags,
        &["--artifact-type", artifact_type, "--format", "json", &target, &payload_arg],
    ]);
    let push_out = run_oras(&push_args, &work);
    let subject_digest = digest_from(&push_out);

    let tags =
        get_json(&o, &format!("/v2/{}/artifacts/demo/tags/list", o.org_slug), "artifact tags");
    assert_eq!(tags["tags"].as_array().map(|a| a.contains(&json!("v1"))), Some(true), "{tags}");

    let pull_dir_arg = pull_dir.to_string_lossy();
    let pull_args =
        oras_args(&[&["pull"], &auth_flags, &["--output", pull_dir_arg.as_ref(), &target]]);
    run_oras(&pull_args, &work);
    assert_eq!(
        read_text(&pull_dir.join("payload.txt")),
        "hello from oras\n",
        "pulled payload bytes"
    );

    let sbom_arg = format!("sbom.json:{sbom_type}+json");
    let attach_args = oras_args(&[
        &["attach"],
        &auth_flags,
        &[
            "--distribution-spec",
            "v1.1-referrers-api",
            "--artifact-type",
            sbom_type,
            "--format",
            "json",
            &target,
            &sbom_arg,
        ],
    ]);
    let attach_out = run_oras(&attach_args, &work);
    let referrer_digest = digest_from(&attach_out);

    let discover_args = oras_args(&[
        &["discover"],
        &auth_flags,
        &["--distribution-spec", "v1.1-referrers-api", "--format", "json", "--depth", "1", &target],
    ]);
    let discover_out = run_oras(&discover_args, &work);
    assert!(discover_out.contains(&referrer_digest), "discover:\n{discover_out}");
    assert!(discover_out.contains(sbom_type), "discover:\n{discover_out}");

    let head = expect_status(
        o.client
            .head(&format!("{}/v2/{}/artifacts/demo/manifests/v1", o.base, o.org_slug))
            .send()
            .unwrap(),
        200,
        "subject manifest HEAD",
    );
    assert_eq!(header_get(&head, "docker-content-digest"), subject_digest);

    let referrers = expect_status(
        o.client
            .get(&format!("{}/v2/{}/artifacts/demo/referrers/{subject_digest}", o.base, o.org_slug))
            .send()
            .unwrap(),
        200,
        "referrers API GET",
    );
    let referrers_json: Value = serde_json::from_str(&referrers.text().unwrap()).unwrap();
    let has_referrer = referrers_json["manifests"]
        .as_array()
        .map(|arr| {
            arr.iter().any(|m| {
                m["artifactType"] == json!(sbom_type) && m["digest"] == json!(referrer_digest)
            })
        })
        .unwrap_or(false);
    assert!(has_referrer, "referrers doc: {referrers_json}");

    assert!(pull_dir.join("payload.txt").exists());
    let _ = &st;
}

/// Splice argv parts (command words, auth flags, trailing args) into one vector.
fn oras_args<'a>(parts: &[&[&'a str]]) -> Vec<&'a str> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

#[test]
fn oras_push_multiple_files_with_distinct_media_types_and_pull_back() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-multifile-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-multi" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-multi");
    let pull_dir = work.join("pulled");
    fs::create_dir_all(&pull_dir).unwrap();
    let payload_body = "multi-file payload\n";
    let meta_body = json!({ "kind": "meta", "value": 42 }).to_string();
    write_text(&work.join("payload.txt"), payload_body);
    write_text(&work.join("meta.json"), &meta_body);

    let name = "bundle";
    let target = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &[
                "--artifact-type",
                "application/vnd.hootifactory.test.bundle",
                "--format",
                "json",
                &target,
                "payload.txt:application/vnd.hootifactory.test.payload",
                "meta.json:application/vnd.hootifactory.test.meta+json",
            ],
        ]),
        &work,
    );

    run_oras(
        &oras_args(&[&["pull"], &auth, &["--output", &pull_dir.to_string_lossy(), &target]]),
        &work,
    );
    assert!(pull_dir.join("payload.txt").exists());
    assert!(pull_dir.join("meta.json").exists());
    assert_eq!(read_text(&pull_dir.join("payload.txt")), payload_body);
    assert_eq!(read_text(&pull_dir.join("meta.json")), meta_body);
    let _ = &st;
}

#[test]
fn oras_push_with_annotations_is_preserved_in_the_manifest() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-annot-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-annot" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-annot");
    write_text(&work.join("payload.txt"), "annotated\n");

    let name = "annotated";
    let target = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    let val1 = format!("value-one-{}", oci_suffix());
    let val2 = format!("value-two-{}", oci_suffix());

    let push_out = run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &[
                "--annotation",
                &format!("com.hootifactory.key1={val1}"),
                "--annotation",
                &format!("com.hootifactory.key2={val2}"),
                "--format",
                "json",
                &target,
                "payload.txt:application/vnd.hootifactory.test.payload",
            ],
        ]),
        &work,
    );
    let subject_digest = digest_from(&push_out);

    // `oras manifest fetch` rejects --no-tty, so use creds without it.
    let fetch_auth: Vec<&str> = vec!["--plain-http", "-u", "__token__", "-p", &secret];
    let fetched = run_oras(
        &oras_args(&[&["manifest", "fetch"], &fetch_auth, &["--format", "json", &target]]),
        &work,
    );
    assert!(fetched.contains(val1.as_str()), "fetched manifest:\n{fetched}");
    assert!(fetched.contains(val2.as_str()), "fetched manifest:\n{fetched}");

    let manifest = expect_status(
        o.client
            .get(&format!("{}/v2/{}/{repo}/{name}/manifests/v1", o.base, o.org_slug))
            .send()
            .unwrap(),
        200,
        "annotated manifest GET",
    );
    assert_eq!(header_get(&manifest, "docker-content-digest"), subject_digest);
    let manifest_json: Value = serde_json::from_str(&manifest.text().unwrap()).unwrap();
    assert_eq!(
        manifest_json["annotations"]["com.hootifactory.key1"],
        json!(val1),
        "{manifest_json}"
    );
    assert_eq!(
        manifest_json["annotations"]["com.hootifactory.key2"],
        json!(val2),
        "{manifest_json}"
    );
    let _ = &st;
}

#[test]
fn oras_copy_duplicates_an_artifact_between_two_hosted_repos() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo_a = format!("oci-copy-src-{}", oci_suffix());
    let repo_b = format!("oci-copy-dst-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo_a, "moduleId": "oci" }));
    create_repo(&o, json!({ "name": repo_b, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-copy" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-copy");
    let pull_dir = work.join("pulled");
    fs::create_dir_all(&pull_dir).unwrap();
    let body = "copy me across repos\n";
    write_text(&work.join("payload.txt"), body);

    let name = "img";
    let ref_a = format!("{host}/{}/{repo_a}/{name}:v1", o.org_slug);
    let ref_b = format!("{host}/{}/{repo_b}/{name}:v1", o.org_slug);

    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &[
                "--artifact-type",
                "application/vnd.hootifactory.test.copy",
                "--format",
                "json",
                &ref_a,
                "payload.txt:application/vnd.hootifactory.test.payload",
            ],
        ]),
        &work,
    );

    run_oras(
        &[
            "copy",
            "--from-plain-http",
            "--to-plain-http",
            "--no-tty",
            "--from-username",
            "__token__",
            "--from-password",
            &secret,
            "--to-username",
            "__token__",
            "--to-password",
            &secret,
            &ref_a,
            &ref_b,
        ],
        &work,
    );

    let tags =
        get_json(&o, &format!("/v2/{}/{repo_b}/{name}/tags/list", o.org_slug), "copied tags");
    assert_eq!(tags["tags"].as_array().map(|a| a.contains(&json!("v1"))), Some(true), "{tags}");

    run_oras(
        &oras_args(&[&["pull"], &auth, &["--output", &pull_dir.to_string_lossy(), &ref_b]]),
        &work,
    );
    assert!(pull_dir.join("payload.txt").exists());
    assert_eq!(read_text(&pull_dir.join("payload.txt")), body);
    let _ = &st;
}

#[test]
fn oras_tag_adds_a_new_tag_to_an_existing_manifest() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-tag-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-tag" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-tag");
    write_text(&work.join("payload.txt"), "tag me\n");

    let name = "img";
    let repo_ref = format!("{host}/{}/{repo}/{name}", o.org_slug);
    let v1_ref = format!("{repo_ref}:v1");

    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &v1_ref, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );

    // `oras tag` and `oras repo tags` do not accept --no-tty.
    let plain_auth: Vec<&str> = vec!["--plain-http", "-u", "__token__", "-p", &secret];
    run_oras(&oras_args(&[&["tag"], &plain_auth, &[&v1_ref, "v2"]]), &work);

    let listed = run_oras(&oras_args(&[&["repo", "tags"], &plain_auth, &[&repo_ref]]), &work);
    assert!(listed.contains("v1"), "tags:\n{listed}");
    assert!(listed.contains("v2"), "tags:\n{listed}");

    let tags =
        get_json(&o, &format!("/v2/{}/{repo}/{name}/tags/list", o.org_slug), "registry tags");
    let tag_list = tags["tags"].as_array().cloned().unwrap_or_default();
    assert!(tag_list.contains(&json!("v1")), "{tags}");
    assert!(tag_list.contains(&json!("v2")), "{tags}");
    let _ = &st;
}

#[test]
fn oras_multiple_referrers_attach_and_are_all_discovered() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-referrers-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-referrers" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-referrers");
    write_text(&work.join("payload.txt"), "subject\n");
    write_text(&work.join("sbom.json"), &json!({ "packages": ["payload"] }).to_string());
    write_text(&work.join("sig.bin"), "signature-bytes\n");

    let name = "subject";
    let target = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    let sbom_type = "application/vnd.hootifactory.test.sbom";
    let sig_type = "application/vnd.hootifactory.test.signature";

    let push_out = run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &target, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );
    let subject_digest = digest_from(&push_out);

    let sbom_arg = format!("sbom.json:{sbom_type}+json");
    let attach_args = oras_args(&[
        &["attach"],
        &auth,
        &[
            "--distribution-spec",
            "v1.1-referrers-api",
            "--artifact-type",
            sbom_type,
            "--format",
            "json",
            &target,
            &sbom_arg,
        ],
    ]);
    let sbom_digest = digest_from(&run_oras(&attach_args, &work));

    let signature_arg = format!("sig.bin:{sig_type}");
    let attach_args = oras_args(&[
        &["attach"],
        &auth,
        &[
            "--distribution-spec",
            "v1.1-referrers-api",
            "--artifact-type",
            sig_type,
            "--format",
            "json",
            &target,
            &signature_arg,
        ],
    ]);
    let sig_digest = digest_from(&run_oras(&attach_args, &work));

    let discover_out = run_oras(
        &oras_args(&[
            &["discover"],
            &auth,
            &["--distribution-spec", "v1.1-referrers-api", "--format", "json", &target],
        ]),
        &work,
    );
    let referrers = discover_referrers(&discover_out);
    assert!(referrers.len() >= 2, "referrers:\n{discover_out}");
    let types: Vec<&str> = referrers.iter().filter_map(|r| r["artifactType"].as_str()).collect();
    assert!(types.contains(&sbom_type), "types: {types:?}");
    assert!(types.contains(&sig_type), "types: {types:?}");

    let api_referrers = expect_status(
        o.client
            .get(&format!("{}/v2/{}/{repo}/{name}/referrers/{subject_digest}", o.base, o.org_slug))
            .send()
            .unwrap(),
        200,
        "referrers API GET",
    );
    let api_json: Value = serde_json::from_str(&api_referrers.text().unwrap()).unwrap();
    let manifests = api_json["manifests"].as_array().cloned().unwrap_or_default();
    let has_sbom = manifests
        .iter()
        .any(|m| m["artifactType"] == json!(sbom_type) && m["digest"] == json!(sbom_digest));
    let has_sig = manifests
        .iter()
        .any(|m| m["artifactType"] == json!(sig_type) && m["digest"] == json!(sig_digest));
    assert!(has_sbom && has_sig, "referrers doc: {api_json}");
    let _ = &st;
}

#[test]
fn oras_writes_are_rejected_on_a_virtual_repository() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let virtual_name = format!("oci-virtual-{}", oci_suffix());
    create_repo(&o, json!({ "name": virtual_name, "moduleId": "oci", "kind": "virtual" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-virtual" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-virtual");
    write_text(&work.join("payload.txt"), "served via virtual repo\n");

    let virtual_ref = format!("{host}/{}/{virtual_name}/img:v1", o.org_slug);
    let out = run_oras_try(
        &oras_args(&[
            &["push"],
            &auth,
            &[
                "--format",
                "json",
                &virtual_ref,
                "payload.txt:application/vnd.hootifactory.test.payload",
            ],
        ]),
        &work,
    );
    // A rejected push surfaces a non-empty error output; the strict call below
    // must panic (non-zero exit).
    let strict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let args = oras_args(&[
            &["push"],
            &auth,
            &[
                "--format",
                "json",
                &virtual_ref,
                "payload.txt:application/vnd.hootifactory.test.payload",
            ],
        ]);
        run_oras(&args, &work)
    }));
    assert!(strict.is_err(), "virtual push must be rejected; got output:\n{out}");
    let _ = &st;
}

#[test]
fn oras_pulling_a_nonexistent_tag_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-missing-tag-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-missing-tag" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-missing-tag");
    let pull_dir = work.join("pulled");
    fs::create_dir_all(&pull_dir).unwrap();
    write_text(&work.join("payload.txt"), "present\n");

    let name = "img";
    let v1_ref = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &v1_ref, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );

    let v2_ref = format!("{host}/{}/{repo}/{name}:v2", o.org_slug);
    let message = run_oras_try(
        &oras_args(&[&["pull"], &auth, &["--output", &pull_dir.to_string_lossy(), &v2_ref]]),
        &work,
    );
    assert!(
        regex::Regex::new(r"(?i)not found|unauthorized|denied|401|403|404")
            .unwrap()
            .is_match(&message),
        "pull error output:\n{message}"
    );
    let _ = &st;
}

#[test]
fn oras_discover_on_a_subject_with_no_referrers_returns_empty_set() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-no-referrers-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-no-referrers" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-no-referrers");
    write_text(&work.join("payload.txt"), "lonely subject\n");

    let name = "img";
    let target = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    let push_out = run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &target, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );
    let subject_digest = digest_from(&push_out);

    // `oras discover` does not accept --no-tty; use plain creds.
    let plain_auth: Vec<&str> = vec!["--plain-http", "-u", "__token__", "-p", &secret];
    let discover_out = run_oras(
        &oras_args(&[
            &["discover"],
            &plain_auth,
            &["--distribution-spec", "v1.1-referrers-api", "--format", "json", &target],
        ]),
        &work,
    );
    assert!(
        discover_referrers(&discover_out).is_empty(),
        "expected empty referrer set:\n{discover_out}"
    );

    let api_referrers = expect_status(
        o.client
            .get(&format!("{}/v2/{}/{repo}/{name}/referrers/{subject_digest}", o.base, o.org_slug))
            .send()
            .unwrap(),
        200,
        "referrers API GET",
    );
    let api_json: Value = serde_json::from_str(&api_referrers.text().unwrap()).unwrap();
    assert_eq!(api_json["manifests"].as_array().map(Vec::len), Some(0), "{api_json}");
    let _ = &st;
}

#[test]
fn oras_pull_with_an_invalid_token_is_rejected() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-bad-token-{}", oci_suffix());
    // Private repo is the default (no visibility specified).
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-bad-token" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-bad-token");
    let pull_dir = work.join("pulled");
    fs::create_dir_all(&pull_dir).unwrap();
    write_text(&work.join("payload.txt"), "secret payload\n");

    let name = "img";
    let target = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &target, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );

    let bad_auth: Vec<&str> =
        vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", "wrong-token"];
    let message = run_oras_try(
        &oras_args(&[&["pull"], &bad_auth, &["--output", &pull_dir.to_string_lossy(), &target]]),
        &work,
    );
    assert!(
        regex::Regex::new(r"(?i)unauthorized|denied|401|403").unwrap().is_match(&message),
        "bad-token pull error output:\n{message}"
    );
    let _ = &st;
}

#[test]
fn oras_manifest_fetch_of_a_nonexistent_tag_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let host = host_of(&docker_reachable_url(&api_base()));
    let repo = format!("oci-missing-manifest-{}", oci_suffix());
    create_repo(&o, json!({ "name": repo, "moduleId": "oci" }));
    let secret = token_secret(&create_token(&o, json!({ "name": "oras-missing-manifest" })));
    let auth: Vec<&str> = vec!["--plain-http", "--no-tty", "-u", "__token__", "-p", &secret];

    let work = fresh_dir("oci-missing-manifest");
    write_text(&work.join("payload.txt"), "exists\n");

    let name = "img";
    let v1_ref = format!("{host}/{}/{repo}/{name}:v1", o.org_slug);
    run_oras(
        &oras_args(&[
            &["push"],
            &auth,
            &["--format", "json", &v1_ref, "payload.txt:application/vnd.hootifactory.test.payload"],
        ]),
        &work,
    );

    // `oras manifest fetch` does not accept --no-tty; use plain creds.
    let plain_auth: Vec<&str> = vec!["--plain-http", "-u", "__token__", "-p", &secret];
    let missing_ref = format!("{host}/{}/{repo}/{name}:doesnotexist", o.org_slug);
    let message = run_oras_try(
        &oras_args(&[&["manifest", "fetch"], &plain_auth, &["--format", "json", &missing_ref]]),
        &work,
    );
    assert!(
        regex::Regex::new(r"(?i)not found|unauthorized|denied|401|403|404")
            .unwrap()
            .is_match(&message),
        "manifest fetch error output:\n{message}"
    );
    let _ = &st;
}
