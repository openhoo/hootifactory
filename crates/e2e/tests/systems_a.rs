#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Systems-family real-client e2e specs, ported from `tests/e2e/*.spec.ts`.
//!
//! Ports (one `#[test]` per TS test, steps/asserts kept 1:1):
//! - `apt-cli.spec.ts`     — dpkg-deb build -> PUT -> Packages/Release -> apt-get install
//! - `rpm-cli.spec.ts`     — rpmbuild -> PUT -> repomd/primary.xml.gz -> dnf install
//! - `alpine-cli.spec.ts`  — PUT .apk -> APKINDEX.tar.gz -> apk add
//! - `arch-cli.spec.ts`    — PUT .pkg.tar.zst -> core.db -> pacman -Sy/-Sw
//! - `nix-cli.spec.ts`     — nix copy --to/--from over the HTTP binary-cache protocol
//! - `vagrant-cli.spec.ts` — PUT .box -> box catalog -> vagrant box add/list
//! - `ansible-cli.spec.ts` — collection build -> multipart publish -> ansible-galaxy install
//!
//! NOTE on terraform: the assignment lists `terraform-cli.spec.ts`, but no such file
//! exists in this repository or its git history, and `tests/e2e/docker-clients.ts`
//! defines no terraform CLI image either. There was nothing to port; coverage was
//! not invented (confirmed with the harness agent).

use e2e::*;
use regex::Regex;
use serde_json::{Value, json};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Local helpers (this file only; src/lib.rs is owned by the harness agent)
// ---------------------------------------------------------------------------

/// `mkdtempSync(join(tmpdir(), tag))` equivalent: unique temp dir, created.
fn tmp_work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(uniq(tag));
    std::fs::create_dir_all(&dir).expect("create temp work dir");
    dir
}

/// `Date.now().toString(36)` equivalent for slug-safe unique identifiers.
fn now36() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock went backwards")
        .as_millis();
    let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut digits = Vec::new();
    let mut n = secs;
    loop {
        digits.push(alphabet[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("base36 ascii")
}

fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    if path.starts_with('/') { format!("{base}{path}") } else { format!("{base}/{path}") }
}

/// Hostname portion of an absolute http(s) URL (no port), like `new URL(u).hostname`.
fn url_hostname(u: &str) -> String {
    let rest = u.split("://").nth(1).unwrap_or(u);
    let hostport = rest.split(['/', '?']).next().unwrap_or(rest);
    match hostport.rsplit_once(':') {
        Some((host, _)) => host.to_string(),
        None => hostport.to_string(),
    }
}

fn get(o: &Owner, path: &str) -> reqwest::blocking::Response {
    let url = join_url(&o.base, path);
    o.client.get(&url).send().unwrap_or_else(|e| panic!("GET {url} failed: {e}"))
}

/// Assert `resp` has the expected status; panic with the response body otherwise.
fn expect_status(
    resp: reqwest::blocking::Response,
    want: u16,
    what: &str,
) -> reqwest::blocking::Response {
    let got = resp.status().as_u16();
    if got != want {
        let body = resp.text().unwrap_or_default();
        panic!("{what}: expected HTTP {want}, got HTTP {got}: {body}");
    }
    resp
}

fn resp_text(resp: reqwest::blocking::Response, what: &str) -> String {
    resp.text().unwrap_or_else(|e| panic!("{what}: reading body failed: {e}"))
}

fn resp_json(resp: reqwest::blocking::Response, what: &str) -> Value {
    let raw = resp_text(resp, what);
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{what}: invalid JSON ({e}): {raw}"))
}

fn content_type(resp: &reqwest::blocking::Response) -> String {
    resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

/// `repo.mountPath` — tolerant to a `data` response envelope.
fn repo_mount_path(repo: &Value) -> String {
    for at in [repo.get("data").and_then(|d| d.get("mountPath")), repo.get("mountPath")] {
        if let Some(s) = at.and_then(Value::as_str) {
            return s.to_string();
        }
    }
    panic!("createRepo response carries no mountPath: {repo}");
}

/// One-time token `secret` — tolerant to a `data` envelope.
fn token_secret(token: &Value) -> String {
    for at in [token.get("data").and_then(|d| d.get("secret")), token.get("secret")] {
        if let Some(s) = at.and_then(Value::as_str) {
            return s.to_string();
        }
    }
    panic!("createToken response carries no secret: {token}");
}

fn create_token_of(o: &Owner, name: &str) -> String {
    token_secret(&create_token(o, json!({ "name": name })))
}

fn assert_field_eq(v: &Value, key: &str, want: &str, ctx: &str) {
    let got = v
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{ctx}: missing string field {key} in {v}"));
    assert_eq!(got, want, "{ctx}: field {key}");
}

fn assert_ok_true(v: &Value, ctx: &str) {
    assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true), "{ctx}: expected ok=true in {v}");
}

/// sha256 hex digest of a file on disk (node crypto equivalent via coreutils).
fn sha256_file(path: &Path) -> String {
    let out = std::process::Command::new("sha256sum")
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("sha256sum {} failed: {e}", path.display()));
    if !out.status.success() {
        panic!("sha256sum {} failed: {}", path.display(), String::from_utf8_lossy(&out.stderr));
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("sha256sum produced no hash for {}", path.display()))
        .to_string()
}

fn gunzip_bytes(input: &[u8], what: &str) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(input)
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("{what}: gunzip failed: {e}"));
    out
}

// --- ustar/tar writers (ports of apk-fixture.ts / arch-fixtures.ts) ---------

/// A single 512-byte ustar header + padded body (`tarEntry` in apk-fixture.ts,
/// byte-compatible with `tarHeader` in arch-fixtures.ts).
fn ustar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    let n = nb.len().min(100);
    h[..n].copy_from_slice(&nb[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    let size = format!("{:011o}\0", data.len()); // 12-byte size field incl. NUL
    h[124..136].copy_from_slice(size.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'0'; // regular file
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(chk.as_bytes());

    let mut out = Vec::with_capacity(512 + data.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    out
}

fn tar_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        out.extend_from_slice(&ustar_entry(name, data));
    }
    out.resize(out.len() + 1024, 0); // end-of-archive trailer
    out
}

/// Port of apk-fixture.ts `buildApkFixture`: signature gzip member +
/// control (.PKGINFO) gzip member + data gzip member, concatenated.
fn build_apk_fixture(name: &str, version: &str, arch: &str, description: &str) -> Vec<u8> {
    fn gz(input: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(input).expect("gzip write");
        enc.finish().expect("gzip finish")
    }
    let pkginfo =
        format!("pkgname = {name}\npkgver = {version}\narch = {arch}\npkgdesc = {description}\n");
    let sig = gz(&tar_archive(&[(".SIGN.RSA.dev.rsa.pub", b"sig".as_slice())]));
    let control = gz(&tar_archive(&[(".PKGINFO", pkginfo.as_bytes())]));
    let data = gz(&tar_archive(&[("usr/bin/demo", b"ELF".as_slice())]));
    let mut apk = Vec::with_capacity(sig.len() + control.len() + data.len());
    apk.extend_from_slice(&sig);
    apk.extend_from_slice(&control);
    apk.extend_from_slice(&data);
    apk
}

/// Port of arch-fixtures.ts `buildPkgInfoTar`: tar stream whose only member is
/// `.PKGINFO` with the given body (header + padded body + 1024-byte trailer).
fn build_pkginfo_tar(pkginfo: &str) -> Vec<u8> {
    tar_archive(&[(".PKGINFO", pkginfo.as_bytes())])
}

// --- Dockerized client shells ----------------------------------------------

fn deb_shell(script: &str, cwd: &Path, root: bool) -> String {
    docker_run(
        cli_image("apt"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            entrypoint: Some("sh".to_string()),
            user: Some(if root { "root" } else { "host" }),
            env: vec![("HOME".into(), cwd.to_string_lossy().into_owned())],
            ..Default::default()
        },
    )
}

fn rpm_shell(script: &str, cwd: &Path) -> String {
    docker_run(
        cli_image("rpm"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            entrypoint: Some("bash".to_string()),
            user: Some("root"),
            env: vec![("HOME".into(), cwd.to_string_lossy().into_owned())],
            ..Default::default()
        },
    )
}

fn apk_shell(script: &str, repo_url: &str) -> String {
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    docker_run(
        cli_image("alpine"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(tmp.clone()),
            entrypoint: Some("sh".to_string()),
            user: Some("root"),
            env: vec![("HOME".into(), tmp), ("HOOTI_REPO".into(), repo_url.into())],
            ..Default::default()
        },
    )
}

fn pacman_shell(script: &str, repo_url: &str) -> String {
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    docker_run(
        cli_image("arch"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(tmp.clone()),
            entrypoint: Some("sh".to_string()),
            user: Some("root"),
            env: vec![("HOME".into(), tmp), ("HOOTI_REPO".into(), repo_url.into())],
            ..Default::default()
        },
    )
}

fn nix_shell(script: &str, env: Vec<(&str, String)>) -> String {
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    docker_run(
        cli_image("nix"),
        &["-c", script],
        DockerRunOpts {
            cwd: Some(tmp),
            entrypoint: Some("sh".to_string()),
            user: Some("root"),
            env: env.into_iter().map(|(k, v)| (k.into(), v)).collect(),
            ..Default::default()
        },
    )
}

fn vagrant_cli(args: &[String], img: &str, cwd: &Path, env: Vec<(String, String)>) -> String {
    let mut argv: Vec<&str> = vec!["vagrant"];
    argv.extend(args.iter().map(String::as_str));
    docker_run(
        img,
        &argv,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            user: Some("host"),
            env,
            ..Default::default()
        },
    )
}

fn galaxy_cli(args: &[&str], img: &str, cwd: &Path, env: Vec<(String, String)>) -> String {
    let mut argv: Vec<&str> = vec!["ansible-galaxy"];
    argv.extend(args.iter().copied());
    docker_run(
        img,
        &argv,
        DockerRunOpts {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            user: Some("host"),
            env,
            ..Default::default()
        },
    )
}

// ---------------------------------------------------------------------------
// apt-cli.spec.ts — dpkg-deb build -> upload -> apt-get install round-trips
// ---------------------------------------------------------------------------

#[test]
fn apt_dpkg_deb_build_upload_apt_get_install_round_trips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st); // shared per-process stack must outlive sibling tests

    let repo =
        create_repo(&o, json!({"name": "apt-cli", "moduleId": "apt", "visibility": "public"}));
    let mount = repo_mount_path(&repo);

    let id = now36();
    let pkg = format!("hootpkg{id}");
    let work = tmp_work("hoot-apt-build");

    // Build a minimal .deb with gzip-compressed control.tar (v1 requirement).
    let build_script = [
        "set -e".to_string(),
        format!("D={}/pkg", work.display()),
        format!("mkdir -p \"$D/DEBIAN\" \"$D/usr/share/doc/{pkg}\""),
        format!(
            "printf 'Package: {pkg}\\nVersion: 1.0.0\\nArchitecture: amd64\\nMaintainer: e2e <e2e@hooti.test>\\nDescription: hootifactory apt e2e\\n' > \"$D/DEBIAN/control\""
        ),
        format!("echo hoot > \"$D/usr/share/doc/{pkg}/README\""),
        format!(
            "dpkg-deb --root-owner-group -Zgzip --build \"$D\" \"{}/out.deb\"",
            work.display()
        ),
    ]
    .join("\n");
    deb_shell(&build_script, &work, false);

    let deb_bytes = std::fs::read(work.join("out.deb")).expect("read built out.deb");
    let pool_path = format!("pool/main/h/{pkg}/{pkg}_1.0.0_amd64.deb");
    let put_url = join_url(&o.base, &format!("/{mount}/{pool_path}?suite=stable&component=main"));
    let put = o.client.put(&put_url);
    expect_status(
        put.header("content-type", "application/vnd.debian.binary-package")
            .body(deb_bytes)
            .send()
            .unwrap_or_else(|e| panic!("PUT {put_url} failed: {e}")),
        201,
        "PUT .deb",
    );

    let packages = expect_status(
        get(&o, &format!("/{mount}/dists/stable/main/binary-amd64/Packages")),
        200,
        "GET Packages",
    );
    let packages_text = resp_text(packages, "GET Packages");
    assert!(
        packages_text.contains(&format!("Package: {pkg}")),
        "Packages index lacks package stanza:\n{packages_text}"
    );
    assert!(
        packages_text.contains(&format!("Filename: {pool_path}")),
        "Packages index lacks Filename pool path:\n{packages_text}"
    );
    let release =
        expect_status(get(&o, &format!("/{mount}/dists/stable/Release")), 200, "GET Release");
    let release_text = resp_text(release, "GET Release");
    assert!(
        release_text.contains("main/binary-amd64/Packages"),
        "Release file lacks main/binary-amd64/Packages:\n{release_text}"
    );

    // Consume with the real apt client inside debian:12 (root, plain HTTP, no GPG).
    let url = format!("{}/{mount}", docker_reachable_url(&o.base));
    let consumer = tmp_work("hoot-apt-install");
    let install_script = [
        "set -e".to_string(),
        "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true".to_string(),
        format!("echo 'deb [trusted=yes] {url} stable main' > /etc/apt/sources.list.d/hooti.list"),
        "apt-get -o Acquire::AllowInsecureRepositories=true update".to_string(),
        format!("apt-get install -y --allow-unauthenticated {pkg}"),
        format!("dpkg -s {pkg}"),
    ]
    .join("\n");
    let output = deb_shell(&install_script, &consumer, true);
    assert!(output.contains("Version: 1.0.0"), "dpkg -s lacks Version: 1.0.0:\n{output}");
    assert!(
        output.contains(&format!("Package: {pkg}")),
        "dpkg -s lacks installed package stanza:\n{output}"
    );
}

// ---------------------------------------------------------------------------
// rpm-cli.spec.ts — rpmbuild -> upload -> dnf install round-trips through repodata
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn rpm_rpmbuild_upload_dnf_install_round_trips_through_repodata() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo =
        create_repo(&o, json!({"name": "rpm-cli", "moduleId": "rpm", "visibility": "public"}));
    let mount = repo_mount_path(&repo);

    let id = now36();
    let pkg = format!("hootpkg{id}");
    let file = format!("{pkg}-1.0.0-1.noarch.rpm");
    let work = tmp_work("hoot-rpm-build");

    // Build a real, installable noarch .rpm with rpmbuild. Dependency-free
    // (BuildArch: noarch, no Requires) so served primary-only metadata suffices.
    let build_script = [
        "set -e".to_string(),
        "dnf install -y rpm-build >/dev/null".to_string(),
        format!("cat > {}/{pkg}.spec <<EOF", work.display()),
        format!("Name: {pkg}"),
        "Version: 1.0.0".to_string(),
        "Release: 1".to_string(),
        "Summary: hootifactory rpm e2e".to_string(),
        "License: MIT".to_string(),
        "BuildArch: noarch".to_string(),
        String::new(),
        "%description".to_string(),
        "hootifactory rpm e2e package".to_string(),
        String::new(),
        "%install".to_string(),
        format!("mkdir -p %{{buildroot}}%{{_datadir}}/{pkg}"),
        format!("echo hoot > %{{buildroot}}%{{_datadir}}/{pkg}/README"),
        String::new(),
        "%files".to_string(),
        format!("%{{_datadir}}/{pkg}/README"),
        "EOF".to_string(),
        format!(
            "rpmbuild -bb --define \"_topdir {}/rpmbuild\" {}/{}.spec",
            work.display(),
            work.display(),
            pkg
        ),
        format!("cp {}/rpmbuild/RPMS/noarch/{} {}/{}", work.display(), file, work.display(), file),
    ]
    .join("\n");
    rpm_shell(&build_script, &work);

    let rpm_path = work.join(&file);
    let rpm_bytes = std::fs::read(&rpm_path)
        .unwrap_or_else(|e| panic!("read built {}: {e}", rpm_path.display()));

    // Publish via raw HTTP PUT (owner session authorizes the write). The server
    // derives name/ver/rel/arch from the .rpm header tags; epoch defaults to 0.
    let put_url = join_url(&o.base, &format!("/{mount}/packages/{file}"));
    let put = expect_status(
        o.client
            .put(&put_url)
            .header("content-type", "application/x-rpm")
            .body(rpm_bytes.clone())
            .send()
            .unwrap_or_else(|e| panic!("PUT {put_url} failed: {e}")),
        201,
        "PUT .rpm",
    );
    let put_doc = resp_json(put, "PUT .rpm response");
    assert_ok_true(&put_doc, "PUT .rpm");
    assert_field_eq(&put_doc, "name", &pkg, "PUT .rpm");
    assert_field_eq(&put_doc, "version", "0:1.0.0-1.noarch", "PUT .rpm");
    assert_field_eq(&put_doc, "file", &file, "PUT .rpm");

    // repomd.xml points at primary.xml.gz; gunzipped primary advertises the
    // package and its download href under packages/.
    let repomd =
        expect_status(get(&o, &format!("/{mount}/repodata/repomd.xml")), 200, "GET repomd.xml");
    let repomd_text = resp_text(repomd, "GET repomd.xml");
    assert!(
        repomd_text.contains("repodata/primary.xml.gz"),
        "repomd.xml lacks primary reference:\n{repomd_text}"
    );
    let primary = expect_status(
        get(&o, &format!("/{mount}/repodata/primary.xml.gz")),
        200,
        "GET primary.xml.gz",
    );
    let primary_bytes =
        primary.bytes().unwrap_or_else(|e| panic!("read primary.xml.gz: {e}")).to_vec();
    let primary_xml_bytes = gunzip_bytes(&primary_bytes, "primary.xml.gz");
    let primary_xml = String::from_utf8_lossy(&primary_xml_bytes);
    assert!(
        primary_xml.contains(&format!("<name>{pkg}</name>")),
        "primary.xml lacks <name> stanza:\n{primary_xml}"
    );
    assert!(
        primary_xml.contains(&format!("<location href=\"packages/{file}\"/>")),
        "primary.xml lacks location href:\n{primary_xml}"
    );

    // The stored .rpm is downloadable byte-for-byte.
    let download =
        expect_status(get(&o, &format!("/{mount}/packages/{file}")), 200, "GET stored .rpm");
    let download_bytes =
        download.bytes().unwrap_or_else(|e| panic!("read stored .rpm: {e}")).to_vec();
    assert_eq!(download_bytes, rpm_bytes, "downloaded .rpm differs from uploaded bytes");

    // Consume with the real dnf client: unsigned plain-HTTP repo, gpg checks off,
    // --disablerepo='*' keeps dnf off the real Rocky mirrors.
    let url = format!("{}/{mount}", docker_reachable_url(&o.base));
    let consumer = tmp_work("hoot-rpm-install");
    let install_script = [
        "set -e".to_string(),
        "cat > /etc/yum.repos.d/hooti.repo <<EOF".to_string(),
        "[hooti]".to_string(),
        "name=hooti".to_string(),
        format!("baseurl={url}"),
        "enabled=1".to_string(),
        "gpgcheck=0".to_string(),
        "repo_gpgcheck=0".to_string(),
        "sslverify=0".to_string(),
        "metadata_expire=0".to_string(),
        "EOF".to_string(),
        "dnf -y --disablerepo='*' --enablerepo=hooti clean all".to_string(),
        "dnf -y --disablerepo='*' --enablerepo=hooti makecache".to_string(),
        "dnf -y --disablerepo='*' --enablerepo=hooti install ${pkg}".replace("${pkg}", &pkg),
        format!("rpm -q {pkg}"),
    ]
    .join("\n");
    let output = rpm_shell(&install_script, &consumer);
    assert!(output.contains(&format!("{pkg}-1.0.0-1")), "rpm -q lacks installed nvrs:\n{output}");
}

// ---------------------------------------------------------------------------
// alpine-cli.spec.ts — PUT .apk -> apk add round-trips through APKINDEX
// ---------------------------------------------------------------------------

#[test]
fn alpine_put_apk_apk_add_round_trips_through_apkindex() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo = create_repo(
        &o,
        json!({"name": "alpine-cli", "moduleId": "alpine", "visibility": "public"}),
    );
    let mount = repo_mount_path(&repo);

    let id = now36();
    let name = format!("hootapk{id}");
    let version = "1.0.0-r0";
    let arch = "x86_64";
    let apk = build_apk_fixture(&name, version, arch, "hootifactory apk e2e");

    // Publish via raw HTTP (owner session authorizes the write).
    let put_url = join_url(&o.base, &format!("/{mount}/{arch}"));
    let put = expect_status(
        o.client
            .put(&put_url)
            .header("content-type", "application/vnd.alpine.apk")
            .body(apk)
            .send()
            .unwrap_or_else(|e| panic!("PUT {put_url} failed: {e}")),
        201,
        "PUT .apk",
    );
    let put_doc = resp_json(put, "PUT .apk response");
    assert_ok_true(&put_doc, "PUT .apk");
    assert_field_eq(&put_doc, "name", &name, "PUT .apk");
    assert_field_eq(&put_doc, "version", version, "PUT .apk");
    assert_field_eq(&put_doc, "arch", arch, "PUT .apk");

    // The regenerated APKINDEX.tar.gz advertises the package.
    let index = expect_status(
        get(&o, &format!("/{mount}/{arch}/APKINDEX.tar.gz")),
        200,
        "GET APKINDEX.tar.gz",
    );
    let index_bytes = index.bytes().unwrap_or_else(|e| panic!("read APKINDEX: {e}")).to_vec();
    let index_plain = gunzip_bytes(&index_bytes, "APKINDEX.tar.gz");
    let index_text = String::from_utf8_lossy(&index_plain);
    assert!(index_text.contains(&format!("P:{name}")), "APKINDEX lacks P: line:\n{index_text}");
    assert!(index_text.contains(&format!("V:{version}")), "APKINDEX lacks V: line:\n{index_text}");
    assert!(index_text.contains(&format!("A:{arch}")), "APKINDEX lacks A: line:\n{index_text}");

    // Consume with the real apk client. The repositories line is the bare base
    // URL; apk appends /<arch>/APKINDEX.tar.gz. Unsigned index -> allow-untrusted.
    let url = format!("{}/{mount}", docker_reachable_url(&o.base));
    let script = [
        "set -e".to_string(),
        "echo \"$HOOTI_REPO\" > /etc/apk/repositories".to_string(),
        "apk update --allow-untrusted".to_string(),
        format!("apk add --allow-untrusted --no-cache {name}"),
        format!("apk info -e {name}"),
    ]
    .join("\n");
    let output = apk_shell(&script, &url);
    assert!(output.contains(&name), "apk add/info output lacks package:\n{output}");
}

// ---------------------------------------------------------------------------
// arch-cli.spec.ts — PUT .pkg.tar.zst -> pacman -Sy/-Sw round-trips through sync DB
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn arch_put_pkg_pacman_sy_sw_round_trips_through_sync_db() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo =
        create_repo(&o, json!({"name": "arch-cli", "moduleId": "arch", "visibility": "public"}));
    let mount = repo_mount_path(&repo);

    let id = now36();
    let pkgname = format!("hootpkg{id}");
    let pkgver = "1.0.0-1"; // <version>-<pkgrel>; pkgrel segment is mandatory.
    let arch = "x86_64";
    // The :repo path segment is also the pacman.conf section name and the
    // <repo>.db filename, so section/Server/db must all use "core".
    let db_repo = "core";
    let filename = format!("{pkgname}-{pkgver}-{arch}.pkg.tar.zst");
    let pkginfo = format!(
        "pkgname = {pkgname}\npkgver = {pkgver}\narch = {arch}\npkgdesc = {}\n",
        "hootifactory arch e2e"
    );

    // Build the real zstd-compressed package archive. The tar stream is written
    // host-side (ustar port of arch-fixtures.ts); zstd runs in the arch container
    // because the crate manifest deliberately ships no zstd dependency.
    let work = tmp_work("hoot-arch-build");
    let tar_path = work.join("payload.tar");
    std::fs::write(&tar_path, build_pkginfo_tar(&pkginfo)).expect("write payload.tar");
    let zst_path = work.join(&filename);
    docker_run(
        cli_image("arch"),
        &[
            "sh",
            "-c",
            &format!("set -e; zstd -q -f -o '{}' '{}'", zst_path.display(), tar_path.display()),
        ],
        DockerRunOpts {
            cwd: Some(work.to_string_lossy().into_owned()),
            mounts: vec![(
                work.to_string_lossy().into_owned(),
                work.to_string_lossy().into_owned(),
            )],
            user: Some("root"),
            env: vec![("HOME".into(), work.to_string_lossy().into_owned())],
            ..Default::default()
        },
    );
    let pkg_bytes =
        std::fs::read(&zst_path).unwrap_or_else(|e| panic!("read {}: {e}", zst_path.display()));

    // Publish via raw HTTP PUT (owner session authorizes the write). The route is
    // /:repo/os/:arch/:file where :repo is the Arch repo (db) name ("core").
    // The adapter ignores content-type.
    let put_url = join_url(&o.base, &format!("/{mount}/{db_repo}/os/{arch}/{filename}"));
    let put = expect_status(
        o.client
            .put(&put_url)
            .header("content-type", "application/octet-stream")
            .body(pkg_bytes)
            .send()
            .unwrap_or_else(|e| panic!("PUT {put_url} failed: {e}")),
        201,
        "PUT .pkg.tar.zst",
    );
    let put_doc = resp_json(put, "PUT .pkg.tar.zst response");
    assert_ok_true(&put_doc, "PUT .pkg.tar.zst");
    assert_field_eq(&put_doc, "pkgname", &pkgname, "PUT .pkg.tar.zst");
    assert_field_eq(&put_doc, "pkgver", pkgver, "PUT .pkg.tar.zst");
    assert_field_eq(&put_doc, "filename", &filename, "PUT .pkg.tar.zst");

    // The blob is retrievable by its canonical filename.
    expect_status(
        get(&o, &format!("/{mount}/{db_repo}/os/{arch}/{filename}")),
        200,
        "GET stored .pkg blob",
    );

    // The regenerated sync DB advertises the package (gzip'd tar of
    // <pkgname>-<pkgver>/desc with %FILENAME%/%SHA256SUM% stanzas).
    let db = expect_status(
        get(&o, &format!("/{mount}/{db_repo}/os/{arch}/{db_repo}.db")),
        200,
        "GET core.db",
    );
    assert!(
        content_type(&db).contains("application/gzip"),
        "core.db content-type should be gzip, got: {}",
        content_type(&db)
    );
    let db_bytes = db.bytes().unwrap_or_else(|e| panic!("read core.db: {e}")).to_vec();
    let db_plain = gunzip_bytes(&db_bytes, "core.db");
    let db_text = String::from_utf8_lossy(&db_plain);
    assert!(
        db_text.contains(&format!("{pkgname}-{pkgver}/desc")),
        "sync DB lacks desc entry:\n{db_text}"
    );
    assert!(
        db_text.contains(&format!("%FILENAME%\n{filename}")),
        "sync DB lacks %FILENAME% stanza:\n{db_text}"
    );
    assert!(
        db_text.contains(&format!("%NAME%\n{pkgname}")),
        "sync DB lacks %NAME% stanza:\n{db_text}"
    );
    assert!(
        db_text.contains(&format!("%VERSION%\n{pkgver}")),
        "sync DB lacks %VERSION% stanza:\n{db_text}"
    );
    assert!(db_text.contains("%SHA256SUM%"), "sync DB lacks %SHA256SUM%:\n{db_text}");

    // Consume with the real pacman client: minimal unsigned [core] pacman.conf
    // over plain HTTP, then -Sy and -Sw (pacman verifies SHA256 against the db).
    let url = format!("{}/{mount}", docker_reachable_url(&o.base));
    let cache = "/var/cache/pacman/pkg";
    let script = [
        "set -e".to_string(),
        "rm -f /etc/pacman.d/mirrorlist".to_string(),
        "printf '[options]\\nArchitecture = x86_64\\nSigLevel = Never\\n' > /etc/pacman.conf".to_string(),
        format!(
            "printf '[{db_repo}]\\nSigLevel = Never\\nServer = %s/$repo/os/$arch\\n' \"$HOOTI_REPO\" >> /etc/pacman.conf"
        ),
        "pacman -Sy --noconfirm".to_string(),
        format!("pacman -Sw --noconfirm --cachedir {cache} {pkgname}"),
        format!("ls -la {cache}"),
        format!("test -f {cache}/{filename}"),
        format!("echo DOWNLOADED:{filename}"),
    ]
    .join("\n");
    let output = pacman_shell(&script, &url);
    assert!(
        output.contains(&format!("DOWNLOADED:{filename}")),
        "pacman -Sw did not land the package in the cache:\n{output}"
    );
}

// ---------------------------------------------------------------------------
// nix-cli.spec.ts — nix copy --to publishes a store path, nix copy --from consumes it
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn nix_copy_to_publishes_store_path_and_nix_copy_from_consumes_it() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo =
        create_repo(&o, json!({"name": "nix-cli", "moduleId": "nix", "visibility": "public"}));
    let mount = repo_mount_path(&repo);
    let token = create_token_of(&o, "nix");

    let id = now36();
    let cache_url = format!("{}/{mount}", docker_reachable_url(&o.base));
    let cache_host = url_hostname(&cache_url);

    // nix-command (for `nix copy`) is experimental; flakes is unneeded since we
    // add a plain file rather than evaluate a flake. sandbox=false keeps store
    // operations working in an unprivileged container.
    let nix_config = "experimental-features = nix-command\nsandbox = false";

    // PUBLISH: store path from a plain file (no build sandbox), netrc for HTTP
    // Basic (login arbitrary, password = hoot_ token), then `nix copy --to`.
    // `compression=none` keeps the served NAR URL a bare nar/<filehash>.nar.
    let publish_script = [
        "set -eu".to_string(),
        format!("echo \"hoot-nix-{id}\" > /tmp/payload.txt"),
        "OUT=$(nix-store --add /tmp/payload.txt)".to_string(),
        "echo \"STORE_PATH=$OUT\"".to_string(),
        format!(
            "printf 'machine %s\\nlogin __token__\\npassword %s\\n' \"{cache_host}\" \"$NIX_TOKEN\" > /tmp/netrc"
        ),
        format!("nix copy --to '{cache_url}?compression=none' --netrc-file /tmp/netrc \"$OUT\""),
        "echo \"PUBLISHED $OUT\"".to_string(),
    ]
    .join("\n");
    let publish = nix_shell(
        &publish_script,
        vec![
            ("HOME", "/tmp/nix-pub".to_string()),
            ("NIX_CONFIG", nix_config.to_string()),
            ("NIX_TOKEN", token.clone()),
        ],
    );
    assert!(
        publish.contains("PUBLISHED /nix/store/"),
        "nix copy --to did not report success:\n{publish}"
    );

    // The store path the CLI created: /nix/store/<32-char storehash>-payload.txt.
    let re_store_path =
        Regex::new(r"STORE_PATH=(/nix/store/\S+)").expect("compile STORE_PATH regex");
    let store_path = re_store_path
        .captures(&publish)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("no STORE_PATH in publish output:\n{publish}"));
    let store_hash = &store_path["/nix/store/".len().."/nix/store/".len() + 32];
    let re_hash = Regex::new(r"^[0-9a-z]{32}$").expect("compile hash regex");
    assert!(re_hash.is_match(store_hash), "store hash malformed: {store_hash}");

    // SERVER-SIDE assertions (no CLI): cache descriptor, assembled narinfo, and
    // the content-addressed NAR it references are all served.
    let info =
        expect_status(get(&o, &format!("/{mount}/nix-cache-info")), 200, "GET nix-cache-info");
    assert!(
        content_type(&info).contains("text/x-nix-cache-info"),
        "nix-cache-info content-type wrong: {}",
        content_type(&info)
    );
    assert_eq!(
        resp_text(info, "GET nix-cache-info"),
        "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n",
        "nix-cache-info body mismatch"
    );

    let narinfo =
        expect_status(get(&o, &format!("/{mount}/{store_hash}.narinfo")), 200, "GET narinfo");
    assert!(
        content_type(&narinfo).contains("text/x-nix-narinfo"),
        "narinfo content-type wrong: {}",
        content_type(&narinfo)
    );
    let narinfo_text = resp_text(narinfo, "GET narinfo");
    assert!(
        narinfo_text.contains(&format!("StorePath: {store_path}")),
        "narinfo lacks StorePath line:\n{narinfo_text}"
    );
    let re_nar_url_line = Regex::new(r"(?m)^URL: (nar/\S+)$").expect("compile URL regex");
    let nar_url = re_nar_url_line
        .captures(&narinfo_text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("narinfo lacks URL: nar/<hash>.nar line:\n{narinfo_text}"));
    assert!(
        Regex::new(r"(?m)^URL: nar/\S+\.nar$").unwrap().is_match(&narinfo_text),
        "narinfo URL line lacks .nar extension:\n{narinfo_text}"
    );
    assert!(
        Regex::new(r"(?m)^NarHash: sha256:").unwrap().is_match(&narinfo_text),
        "narinfo lacks NarHash sha256 line:\n{narinfo_text}"
    );
    assert!(
        Regex::new(r"(?m)^NarSize: \d+").unwrap().is_match(&narinfo_text),
        "narinfo lacks NarSize line:\n{narinfo_text}"
    );

    // Follow the served URL line to fetch the NAR blob.
    let nar = expect_status(get(&o, &format!("/{mount}/{nar_url}")), 200, "GET nar");
    assert!(
        content_type(&nar).contains("application/x-nix-nar"),
        "nar content-type wrong: {}",
        content_type(&nar)
    );

    // CONSUME with the real CLI in a FRESH container (clean HOME = empty store):
    // `nix copy --from` fetches narinfo + NAR, verifies NarHash, materialises it.
    // `--no-check-sigs` skips signature trust; the public repo needs no auth.
    let consume_script = [
        "set -eu".to_string(),
        "! test -e \"$STORE_PATH\"".to_string(),
        format!("nix copy --from '{cache_url}' --no-check-sigs \"$STORE_PATH\""),
        "test -e \"$STORE_PATH\"".to_string(),
        "echo \"CONSUMED $(cat \"$STORE_PATH\")\"".to_string(),
    ]
    .join("\n");
    let consume = nix_shell(
        &consume_script,
        vec![
            ("HOME", "/tmp/nix-con".to_string()),
            ("NIX_CONFIG", "experimental-features = nix-command".to_string()),
            ("STORE_PATH", store_path),
        ],
    );
    assert!(
        consume.contains(&format!("CONSUMED hoot-nix-{id}")),
        "consumed payload mismatch:\n{consume}"
    );
}

// ---------------------------------------------------------------------------
// vagrant-cli.spec.ts — PUT .box -> vagrant box add round-trips through catalog
// ---------------------------------------------------------------------------

#[test]
fn vagrant_put_box_vagrant_box_add_round_trips_through_box_catalog() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo = create_repo(
        &o,
        json!({"name": "vagrant-cli", "moduleId": "vagrant", "visibility": "public"}),
    );
    let mount = repo_mount_path(&repo);

    let id = now36();
    let user = "hooti";
    let box_name = format!("bionic{id}");
    let version = "1.0.0";
    let provider = "virtualbox";
    let img = built_client_image("vagrant");

    // Build a real minimal .box (tar.gz with metadata.json) so `vagrant box add`
    // accepts the download. The image has tar/gzip; build it in the mounted dir.
    let work = tmp_work("hoot-vagrant");
    docker_run(
        &img,
        &[
            "-c",
            &[
                "set -e".to_string(),
                "printf '{\"provider\":\"virtualbox\"}' > metadata.json".to_string(),
                "printf 'Vagrant.configure(\"2\") do |config|\\nend\\n' > Vagrantfile".to_string(),
                "tar czf box.box metadata.json Vagrantfile".to_string(),
            ]
            .join("\n"),
        ],
        DockerRunOpts {
            cwd: Some(work.to_string_lossy().into_owned()),
            mounts: vec![(
                work.to_string_lossy().into_owned(),
                work.to_string_lossy().into_owned(),
            )],
            entrypoint: Some("sh".to_string()),
            user: Some("host"),
            env: vec![("HOME".into(), work.to_string_lossy().into_owned())],
            ..Default::default()
        },
    );
    let box_path = work.join("box.box");
    let box_bytes =
        std::fs::read(&box_path).unwrap_or_else(|e| panic!("read {}: {e}", box_path.display()));
    let sha256 = sha256_file(&box_path);

    // Publish via raw HTTP PUT (owner session authorizes the write).
    let put_url = join_url(&o.base, &format!("/{mount}/{user}/{box_name}/{version}/{provider}"));
    let put = expect_status(
        o.client
            .put(&put_url)
            .header("content-type", "application/octet-stream")
            .body(box_bytes)
            .send()
            .unwrap_or_else(|e| panic!("PUT {put_url} failed: {e}")),
        201,
        "PUT .box",
    );
    let put_doc = resp_json(put, "PUT .box response");
    assert_ok_true(&put_doc, "PUT .box");
    assert_field_eq(&put_doc, "name", &format!("{user}/{box_name}"), "PUT .box");
    assert_field_eq(&put_doc, "version", version, "PUT .box");
    assert_field_eq(&put_doc, "provider", provider, "PUT .box");

    // Server-side: the box catalog advertises the provider + our sha256 checksum.
    let meta =
        expect_status(get(&o, &format!("/{mount}/{user}/{box_name}")), 200, "GET box catalog");
    let doc = resp_json(meta, "GET box catalog");
    assert_field_eq(&doc, "name", &format!("{user}/{box_name}"), "box catalog");
    let versions = doc
        .get("versions")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("box catalog lacks versions array: {doc}"));
    let v0 = versions.first().unwrap_or_else(|| panic!("box catalog versions empty: {doc}"));
    assert_field_eq(v0, "version", version, "box catalog version");
    let providers = v0
        .get("providers")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("catalog version lacks providers array: {doc}"));
    let p0 = providers.first().unwrap_or_else(|| panic!("catalog version lacks providers: {doc}"));
    assert_field_eq(p0, "name", provider, "box catalog provider");
    assert_field_eq(p0, "checksum_type", "sha256", "box catalog checksum_type");
    assert_field_eq(p0, "checksum", &sha256, "box catalog checksum");

    // Consume with the real vagrant client by adding the catalog metadata URL
    // directly (exercises downloader + sha256 verify; no VAGRANT_SERVER_URL).
    let meta_url = format!("{}/{mount}/{user}/{box_name}", docker_reachable_url(&o.base));
    let consumer = tmp_work("hoot-vagrant-c");
    let env = vec![
        ("HOME".to_string(), consumer.to_string_lossy().into_owned()),
        ("VAGRANT_HOME".to_string(), consumer.join(".vagrant.d").to_string_lossy().into_owned()),
    ];
    let out = vagrant_cli(
        &["box".to_string(), "add".to_string(), "--force".to_string(), meta_url],
        &img,
        &consumer,
        env.clone(),
    );
    assert!(out.contains(&format!("{user}/{box_name}")), "box add output lacks box:\n{out}");
    let list = vagrant_cli(&["box".to_string(), "list".to_string()], &img, &consumer, env);
    assert!(list.contains(&format!("{user}/{box_name}")), "box list lacks added box:\n{list}");
    assert!(list.contains(provider), "box list lacks provider:\n{list}");
}

// ---------------------------------------------------------------------------
// ansible-cli.spec.ts — collection build -> publish -> ansible-galaxy install
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn ansible_collection_build_publish_ansible_galaxy_install_round_trips() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    std::mem::forget(st);

    let repo = create_repo(
        &o,
        json!({"name": "ansible-cli", "moduleId": "ansible", "visibility": "public"}),
    );
    let mount = repo_mount_path(&repo);
    let token = create_token_of(&o, "ansible");

    let id = now36();
    let namespace = "acme";
    let name = format!("tools{id}"); // [a-z][a-z0-9_]*
    let version = "1.0.0";
    let fqcn = format!("{namespace}.{name}");
    let filename = format!("{namespace}-{name}-{version}.tar.gz");

    // Build a real collection tarball so MANIFEST.json#collection_info is authentic.
    let work = tmp_work("hoot-ansible");
    let coll_dir = work.join(namespace).join(&name);
    std::fs::create_dir_all(&coll_dir).expect("create collection dir");
    std::fs::write(
        coll_dir.join("galaxy.yml"),
        [
            format!("namespace: {namespace}"),
            format!("name: {name}"),
            format!("version: {version}"),
            "readme: README.md".to_string(),
            "authors:".to_string(),
            "  - e2e".to_string(),
            "description: hootifactory ansible e2e".to_string(),
            "license:".to_string(),
            "  - GPL-3.0-or-later".to_string(),
            String::new(),
        ]
        .join("\n"),
    )
    .expect("write galaxy.yml");
    std::fs::write(coll_dir.join("README.md"), format!("# {fqcn}\n")).expect("write README.md");
    galaxy_cli(
        &["collection", "build", "--output-path", &work.to_string_lossy()],
        cli_image("ansible"),
        &coll_dir,
        vec![("HOME".to_string(), work.to_string_lossy().into_owned())],
    );

    let tarball_path = work.join(&filename);
    let tarball = std::fs::read(&tarball_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", tarball_path.display()));
    let sha256 = sha256_file(&tarball_path);

    // Publish via raw multipart HTTP (the real CLI base64-encodes the part, which
    // the server cannot decode; Playwright's multipart sends raw bytes). Hand-
    // rolled form-data keeps this independent of reqwest feature flags.
    const B: &str = "hootie2eboundary7fa3b01c";
    let mut body = Vec::with_capacity(tarball.len() + 512);
    body.extend_from_slice(
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/gzip\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(&tarball);
    body.extend_from_slice(
        format!("\r\n--{B}\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n{sha256}\r\n--{B}--\r\n")
            .as_bytes(),
    );
    let pub_url = join_url(&o.base, &format!("/{mount}/api/v3/artifacts/collections/"));
    expect_status(
        o.client
            .post(&pub_url)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", format!("multipart/form-data; boundary={B}"))
            .body(body)
            .send()
            .unwrap_or_else(|e| panic!("POST {pub_url} failed: {e}")),
        202,
        "publish collection artifact",
    );

    // Version detail exposes the artifact + matching digest.
    let detail = expect_status(
        get(&o, &format!("/{mount}/api/v3/collections/{namespace}/{name}/versions/{version}/")),
        200,
        "GET collection version detail",
    );
    let detail_doc = resp_json(detail, "collection version detail");
    let artifact = detail_doc
        .get("artifact")
        .unwrap_or_else(|| panic!("version detail lacks artifact: {detail_doc}"));
    assert_field_eq(artifact, "filename", &filename, "version detail artifact");
    assert_field_eq(artifact, "sha256", &sha256, "version detail artifact digest");

    // Consume with the real ansible-galaxy client.
    let server_url = format!("{}/{mount}/", docker_reachable_url(&o.base));
    let consumer = tmp_work("hoot-ansible-c");
    std::fs::write(
        consumer.join("ansible.cfg"),
        [
            "[galaxy]",
            "server_list = hooti",
            "",
            "[galaxy_server.hooti]",
            &format!("url={server_url}"),
            "",
        ]
        .join("\n"),
    )
    .expect("write ansible.cfg");
    let out = galaxy_cli(
        &[
            "collection",
            "install",
            &format!("{fqcn}:{version}"),
            "-p",
            &consumer.join("collections").to_string_lossy(),
        ],
        cli_image("ansible"),
        &consumer,
        vec![
            ("HOME".to_string(), consumer.to_string_lossy().into_owned()),
            (
                "ANSIBLE_CONFIG".to_string(),
                consumer.join("ansible.cfg").to_string_lossy().into_owned(),
            ),
        ],
    );
    assert!(
        out.contains(&format!("{fqcn}:{version} was installed successfully")),
        "ansible-galaxy install did not report success:\n{out}"
    );
    let manifest = consumer
        .join("collections")
        .join("ansible_collections")
        .join(namespace)
        .join(&name)
        .join("MANIFEST.json");
    assert!(
        manifest.exists(),
        "installed collection MANIFEST.json missing at {}",
        manifest.display()
    );
}
