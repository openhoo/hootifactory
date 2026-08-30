#![allow(clippy::unwrap_used, clippy::expect_used)]

//! JVM/.NET/scripting-language CLI registry e2e specs, ported from the Playwright
//! suite in `tests/e2e/`:
//!
//! | Rust test                                                        | TS source flow |
//! |------------------------------------------------------------------|----------------|
//! | `maven_deploy_file_then_dependency_get_roundtrip`                | maven-cli.spec.ts "mvn deploy:deploy-file -> dependency:get round-trips" |
//! | `ivy_put_descriptor_and_jar_then_sbt_update_resolves`            | ivy-cli.spec.ts "PUT ivy.xml + jar -> sbt update resolves through ivyStylePatterns" |
//! | `nuget_pack_push_restore_from_v3_source`                         | nuget-cli.spec.ts "dotnet pack -> nuget push -> restore from v3 source" |
//! | `nuget_restore_resolves_transitive_dependencies`                 | nuget-cli.spec.ts "dotnet restore resolves transitive package dependencies..." |
//! | `nuget_prerelease_excluded_by_default_included_with_flag`        | nuget-cli.spec.ts "prerelease excluded by default, included with --prerelease" |
//! | `nuget_version_range_selects_lowest_in_range`                    | nuget-cli.spec.ts "version range selects the lowest in-range version..." |
//! | `nuget_delete_unlists_then_post_relist_restores`                 | nuget-cli.spec.ts "dotnet nuget delete unlists a version and POST relist restores it" |
//! | `nuget_virtual_repo_aggregates_members_and_rejects_push`         | nuget-cli.spec.ts "virtual repo aggregates packages from two hosted members and rejects push" |
//! | `nuget_duplicate_push_rejected_as_conflict`                      | nuget-cli.spec.ts "pushing the same package version twice is rejected as a conflict" |
//! | `nuget_restoring_nonexistent_package_fails`                      | nuget-cli.spec.ts "restoring a nonexistent package fails" |
//! | `nuget_adding_nonexistent_version_fails`                         | nuget-cli.spec.ts "adding a nonexistent version of an existing package fails" |
//! | `nuget_unlisted_version_excluded_from_default_resolution`        | nuget-cli.spec.ts "an unlisted version is excluded from default version resolution" |
//! | `rubygems_push_then_bundle_install_roundtrips_compact_index`     | rubygems-cli.spec.ts "gem push -> bundle install round-trips through the compact index" |
//! | `rubygems_push_rejects_invalid_api_key`                          | rubygems-cli.spec.ts "gem push rejects an invalid api key" |
//! | `composer_upload_install_roundtrips_v2_metadata_and_dist`        | composer-cli.spec.ts "upload -> composer install round-trips via the v2 metadata + dist" |
//!
//! The TS suite has no gem-yank flow; rubygems coverage here mirrors exactly the
//! two flows that exist (push round-trip, invalid-key rejection).

use e2e::*;
use regex::Regex;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Local helpers (spec-private ports of helpers.ts / docker-clients.ts bits
// not part of the frozen harness contract).
// ---------------------------------------------------------------------------

/// 8 hex chars, slug-safe — replaces TS `Date.now().toString(36)` suffixes.
fn sfx() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// mkdtempSync equivalent under the host tmpdir (auto bind-mounted by docker_run).
fn tmp_work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hoot-{tag}-{}", sfx()));
    fs::create_dir_all(&dir).expect("create temp work dir");
    dir
}

fn ps(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn put_file(path: &Path, contents: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, contents).unwrap_or_else(|e| panic!("write {}: {e}", ps(path)));
}

fn envs(list: Vec<(&str, String)>) -> Vec<(String, String)> {
    list.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn dopts(
    cwd: &Path,
    env: Vec<(&str, String)>,
    entrypoint: Option<&'static str>,
    timeout_secs: u64,
    allow_fail: bool,
) -> DockerRunOpts {
    DockerRunOpts {
        cwd: Some(ps(cwd)),
        mounts: vec![],
        env: envs(env),
        entrypoint: entrypoint.map(str::to_string),
        input: None,
        user: Some("host"),
        timeout_secs,
        allow_fail,
    }
}

/// createRepoReturning: POST repo, panic on non-201, return the persisted `.data` row.
fn create_repo_returning(o: &Owner, body: Value) -> Value {
    let resp = create_repo(o, body);
    let data = resp.get("data").cloned().unwrap_or_else(|| resp.clone());
    assert!(
        data.get("id").is_some() && data.get("mountPath").is_some(),
        "createRepo response missing id/mountPath: {data}"
    );
    data
}

fn str_field<'a>(v: &'a Value, key: &str, ctx: &str) -> &'a str {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{ctx}: missing string field {key} in {v}"))
}

/// One-time token secret from createToken response (`data.secret`, fallback `secret`).
fn token_secret(o: &Owner, name: &str) -> String {
    let resp = create_token(o, json!({ "name": name }));
    let secret = resp
        .pointer("/data/secret")
        .or_else(|| resp.get("secret"))
        .and_then(Value::as_str)
        .map(str::to_string);
    secret.unwrap_or_else(|| panic!("createToken response missing secret: {resp}"))
}

/// addMember helper.ts port: hosted member into a virtual repository.
fn add_member(o: &Owner, virtual_repo_id: &str, member_repo_id: &str, position: i64) {
    let res = o
        .client
        .post(format!("{}/api/v1/repositories/{virtual_repo_id}/members", o.base))
        .json(&json!({ "memberRepoId": member_repo_id, "position": position }))
        .send()
        .expect("addMember send");
    let status = res.status().as_u16();
    assert_eq!(status, 201, "addMember failed ({status}): {}", res.text().unwrap_or_default());
}

fn get_resp(o: &Owner, path: &str) -> reqwest::blocking::Response {
    o.client
        .get(format!("{}{}", o.base, path))
        .send()
        .unwrap_or_else(|e| panic!("GET {path} failed: {e}"))
}

fn get_json(o: &Owner, path: &str) -> Value {
    get_resp(o, path).json().unwrap_or_else(|e| panic!("GET {path} returned non-JSON body: {e}"))
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_TABLE[(n >> 18 & 63) as usize] as char);
        out.push(BASE64_TABLE[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { BASE64_TABLE[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { BASE64_TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

static CRC_TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xedb88320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    table
});

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in bytes {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

/// Minimal STORE-method zip writer. With `zero_crc` (composer parity) CRC fields
/// are zero exactly like makeStoreZip; otherwise proper CRC32 (createStoredZip).
fn stored_zip(entries: &[(&str, Vec<u8>)], zero_crc: bool) -> Vec<u8> {
    let mut locals: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name = name.as_bytes();
        let crc = if zero_crc { 0 } else { crc32(data) };
        let offset = locals.len();

        locals.extend(0x04034b50u32.to_le_bytes());
        locals.extend(20u16.to_le_bytes());
        locals.extend(0u16.to_le_bytes());
        locals.extend(0u16.to_le_bytes());
        locals.extend(0u16.to_le_bytes());
        locals.extend(0u16.to_le_bytes());
        locals.extend(crc.to_le_bytes());
        locals.extend((data.len() as u32).to_le_bytes());
        locals.extend((data.len() as u32).to_le_bytes());
        locals.extend((name.len() as u16).to_le_bytes());
        locals.extend(0u16.to_le_bytes());
        locals.extend(name);
        locals.extend(data);

        central.extend(0x02014b50u32.to_le_bytes());
        central.extend(20u16.to_le_bytes());
        central.extend(20u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(crc.to_le_bytes());
        central.extend((data.len() as u32).to_le_bytes());
        central.extend((data.len() as u32).to_le_bytes());
        central.extend((name.len() as u16).to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u16.to_le_bytes());
        central.extend(0u32.to_le_bytes());
        central.extend((offset as u32).to_le_bytes());
        central.extend(name);
    }
    let cd_offset = locals.len();
    let cd_size = central.len();
    locals.extend(central);
    locals.extend(0x06054b50u32.to_le_bytes());
    locals.extend(0u16.to_le_bytes());
    locals.extend(0u16.to_le_bytes());
    locals.extend((entries.len() as u16).to_le_bytes());
    locals.extend((entries.len() as u16).to_le_bytes());
    locals.extend((cd_size as u32).to_le_bytes());
    locals.extend((cd_offset as u32).to_le_bytes());
    locals.extend(0u16.to_le_bytes());
    locals
}

// ---------------------------------------------------------------------------
// maven-cli.spec.ts
// ---------------------------------------------------------------------------

/// Maven 3.8.1+ blocks plain-http repositories via a bundled global-settings
/// mirror; passing this as both `-s` and `-gs` supplies credentials and drops
/// the blocker.
fn settings_xml(token: &str) -> String {
    format!(
        "<settings><servers><server><id>hooti</id><username>__token__</username>\
         <password>{token}</password></server></servers></settings>"
    )
}

/// A valid empty zip (jar) — deploy-file uploads it verbatim and checksums it.
const EMPTY_JAR: [u8; 22] =
    [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn mvn(args: &[String], cwd: &Path, env: Vec<(&str, String)>) -> String {
    let mut full: Vec<String> = vec!["mvn".into(), "-B".into(), "-q".into()];
    full.extend(args.iter().cloned());
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(cli_image("maven"), &refs, dopts(cwd, env, None, 300, false))
}

#[test]
fn maven_deploy_file_then_dependency_get_roundtrip() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "maven-cli", "moduleId": "maven", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "maven repo");
    let token = token_secret(&o, "maven");

    let repo_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let artifact = format!("app{}", sfx());

    let work = tmp_work("maven");
    let settings_path = work.join("settings.xml");
    put_file(&settings_path, settings_xml(&token));
    put_file(&work.join("app.jar"), EMPTY_JAR);

    let deploy_args = vec![
        "deploy:deploy-file".to_string(),
        format!("-Dfile={}", ps(&work.join("app.jar"))),
        "-DgroupId=com.hooti".to_string(),
        format!("-DartifactId={artifact}"),
        "-Dversion=1.0.0".to_string(),
        "-Dpackaging=jar".to_string(),
        "-DrepositoryId=hooti".to_string(),
        format!("-Durl={repo_url}"),
        "-s".to_string(),
        ps(&settings_path),
        "-gs".to_string(),
        ps(&settings_path),
    ];
    mvn(&deploy_args, &work, vec![("HOME", ps(&work))]);

    let jar = get_resp(&o, &format!("/{mount}/com/hooti/{artifact}/1.0.0/{artifact}-1.0.0.jar"));
    assert_eq!(jar.status().as_u16(), 200, "deployed jar must be retrievable");

    let meta = get_resp(&o, &format!("/{mount}/com/hooti/{artifact}/maven-metadata.xml"));
    assert_eq!(meta.status().as_u16(), 200, "maven-metadata.xml must exist");
    let meta_text = meta.text().expect("metadata body");
    assert!(meta_text.contains("1.0.0"), "metadata missing version: {meta_text}");

    // Consumer side: dependency:get into an isolated local repo directory.
    let consumer = tmp_work("maven-consume");
    let consume_args = vec![
        "dependency:get".to_string(),
        format!("-Dartifact=com.hooti:{artifact}:1.0.0"),
        format!("-DremoteRepositories=hooti::default::{repo_url}"),
        format!("-Dmaven.repo.local={}", ps(&consumer.join("m2"))),
        "-s".to_string(),
        ps(&settings_path),
        "-gs".to_string(),
        ps(&settings_path),
    ];
    mvn(&consume_args, &consumer, vec![("HOME", ps(&consumer))]);

    let fetched = consumer
        .join("m2")
        .join("com/hooti")
        .join(&artifact)
        .join("1.0.0")
        .join(format!("{artifact}-1.0.0.jar"));
    assert!(
        fetched.exists(),
        "dependency:get did not land the jar at {}: dir={:?}",
        ps(&fetched),
        fs::read_dir(consumer.join("m2"))
            .ok()
            .map(|rd| rd.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
    );
}

// ---------------------------------------------------------------------------
// ivy-cli.spec.ts
// ---------------------------------------------------------------------------

/// sbt client shell on the pre-warmed ivy image (scala-library baked into
/// /opt/ivy-cache so resolution is fast + offline for scala).
fn sbt_shell(script: &str, cwd: &Path) -> String {
    let image = built_client_image("ivy");
    docker_run(
        &image,
        &["-c", script],
        dopts(
            cwd,
            vec![
                ("HOME", ps(cwd)),
                (
                    "SBT_OPTS",
                    "-Dsbt.ivy.home=/opt/ivy-cache -Dsbt.boot.directory=/opt/sbt-boot -Dsbt.color=false"
                        .to_string(),
                ),
            ],
            Some("bash"),
            360,
            false,
        ),
    )
}

#[test]
fn ivy_put_descriptor_and_jar_then_sbt_update_resolves() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "ivy-cli", "moduleId": "ivy", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "ivy repo");
    let token = token_secret(&o, "ivy");

    let org = "org.hooti";
    let module = format!("demo{}", sfx());
    let revision = "1.0.0";
    let base = format!("/{mount}");
    let absolute_base = format!("{}{}", o.base, base);
    let auth = format!("Basic {}", base64(format!("__token__:{token}").as_bytes()));

    // The Ivy descriptor: default extends master+runtime so a `%` dependency
    // resolving the `default` config pulls the jar published under `master`.
    let ivy_xml = [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<ivy-module version=\"2.0\">",
        &format!("  <info organisation=\"{org}\" module=\"{module}\" revision=\"{revision}\" status=\"release\"/>"),
        "  <configurations>",
        "    <conf name=\"master\" visibility=\"public\"/>",
        "    <conf name=\"compile\" visibility=\"public\"/>",
        "    <conf name=\"runtime\" visibility=\"public\" extends=\"compile\"/>",
        "    <conf name=\"default\" visibility=\"public\" extends=\"master,runtime\"/>",
        "  </configurations>",
        "  <publications>",
        &format!("    <artifact name=\"{module}\" type=\"jar\" ext=\"jar\" conf=\"master\"/>"),
        "  </publications>",
        "</ivy-module>",
        "",
    ]
    .join("\n");

    // Publish the descriptor FIRST (it projects the package/version), then the jar.
    let put_ivy = o
        .client
        .put(format!("{absolute_base}/{org}/{module}/{revision}/ivys/ivy.xml"))
        .header("content-type", "application/xml")
        .header("authorization", &auth)
        .body(ivy_xml.into_bytes())
        .send()
        .expect("PUT ivy.xml send");
    assert_eq!(
        put_ivy.status().as_u16(),
        201,
        "PUT ivy.xml must be 201: {}",
        put_ivy.text().unwrap_or_default()
    );

    // ivyStylePatterns artifact pattern is `.../[type]s/[artifact](-[classifier]).[ext]`
    // — the revision lives only in the DIRECTORY, never the filename, so sbt fetches
    // `jars/<module>.jar` (no revision). Publish at that exact path.
    const EMPTY_JAR_IVY: [u8; 22] =
        [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let put_jar = o
        .client
        .put(format!("{absolute_base}/{org}/{module}/{revision}/jars/{module}.jar"))
        .header("content-type", "application/java-archive")
        .header("authorization", &auth)
        .body(EMPTY_JAR_IVY.to_vec())
        .send()
        .expect("PUT jar send");
    assert_eq!(
        put_jar.status().as_u16(),
        201,
        "PUT jar must be 201: {}",
        put_jar.text().unwrap_or_default()
    );

    // Server-side: descriptor + jar are retrievable and checksum sidecars compute.
    let got_ivy = get_resp(&o, &format!("{base}/{org}/{module}/{revision}/ivys/ivy.xml"));
    assert_eq!(got_ivy.status().as_u16(), 200, "descriptor must be retrievable");
    let got_jar = get_resp(&o, &format!("{base}/{org}/{module}/{revision}/jars/{module}.jar"));
    assert_eq!(got_jar.status().as_u16(), 200, "jar must be retrievable");
    let sha1 = get_resp(&o, &format!("{base}/{org}/{module}/{revision}/jars/{module}.jar.sha1"));
    assert_eq!(sha1.status().as_u16(), 200, "sha1 sidecar must be computed");
    let sha1_text = sha1.text().expect("sha1 body");
    let sha1_re = Regex::new(r"^[0-9a-f]{40}$").expect("sha1 regex");
    assert!(
        sha1_re.is_match(sha1_text.trim()),
        "sha1 sidecar not a sha1 hex digest: {sha1_text:?}"
    );

    // Consume with the real sbt client on the classic Ivy engine. Our repo is added
    // as an external ivyStylePatterns resolver; the default resolvers stay so sbt
    // can still fetch scala-library (our `demo` only resolves from our repo).
    let resolver_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let consumer = tmp_work("ivy");
    put_file(&consumer.join("project/build.properties"), "sbt.version=1.9.9\n");
    put_file(
        &consumer.join("build.sbt"),
        [
            "ThisBuild / useCoursier := false",
            "ThisBuild / scalaVersion := \"2.13.13\"",
            &format!("resolvers += Resolver.url(\"hooti\", url(\"{resolver_url}\"))(Resolver.ivyStylePatterns)"),
            &format!("libraryDependencies += \"{org}\" % \"{module}\" % \"{revision}\""),
            "",
        ]
        .join("\n"),
    );

    // sbt resolves scala-library from the baked /opt/ivy-cache (offline) and our jar
    // from our repo. Assert in-container that our jar landed in that cache and that
    // resolution succeeded.
    let cached_jar = format!("/opt/ivy-cache/cache/{org}/{module}/jars/{module}-{revision}.jar");
    let out = sbt_shell(
        &format!("sbt --batch update && test -f \"{cached_jar}\" && echo IVY_RESOLVED_OK"),
        &consumer,
    );
    assert!(!out.contains("unresolved dependency"), "sbt reported unresolved dependency:\n{out}");
    assert!(out.contains("IVY_RESOLVED_OK"), "sbt update did not resolve:\n{out}");
}

// ---------------------------------------------------------------------------
// nuget-cli.spec.ts
// ---------------------------------------------------------------------------

fn run_dotnet(args: &[String], cwd: &Path) -> String {
    let mut full: Vec<String> = vec!["dotnet".into()];
    full.extend(args.iter().cloned());
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(
        cli_image("dotnet"),
        &refs,
        dopts(
            cwd,
            vec![
                ("DOTNET_CLI_HOME", ps(&cwd.join(".dotnet-home"))),
                ("DOTNET_CLI_TELEMETRY_OPTOUT", "1".to_string()),
                ("DOTNET_NOLOGO", "1".to_string()),
                ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1".to_string()),
                ("HOME", ps(cwd)),
                ("NUGET_PACKAGES", ps(&cwd.join(".nuget-packages"))),
            ],
            None,
            300,
            false,
        ),
    )
}

fn run_dotnet_may_fail(args: &[String], cwd: &Path) -> String {
    let mut full: Vec<String> = vec!["dotnet".into()];
    full.extend(args.iter().cloned());
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(
        cli_image("dotnet"),
        &refs,
        dopts(
            cwd,
            vec![
                ("DOTNET_CLI_HOME", ps(&cwd.join(".dotnet-home"))),
                ("DOTNET_CLI_TELEMETRY_OPTOUT", "1".to_string()),
                ("DOTNET_NOLOGO", "1".to_string()),
                ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1".to_string()),
                ("HOME", ps(cwd)),
                ("NUGET_PACKAGES", ps(&cwd.join(".nuget-packages"))),
            ],
            None,
            300,
            true,
        ),
    )
}

/// Source URL for a NuGet v3 service index on one of our hosted/virtual repos.
fn nuget_source(mount_path: &str) -> String {
    format!("{}/{mount_path}/v3/index.json", docker_reachable_url(&api_base()))
}

/// Write a NuGet.Config that uses ONLY our hosted source (clear removes the
/// implicit nuget.org default so restores never reach the public internet).
fn write_nuget_config(dir: &Path, source: &str) {
    put_file(
        &dir.join("NuGet.Config"),
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="hootifactory" value="{source}" allowInsecureConnections="true" />
  </packageSources>
</configuration>
"#
        ),
    );
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn nuspec_xml(package_id: &str, version: &str, dependencies: &[(&str, &str)]) -> String {
    let dependency_xml = if dependencies.is_empty() {
        String::new()
    } else {
        let deps: Vec<String> = dependencies
            .iter()
            .map(|(id, ver)| {
                format!(
                    "        <dependency id=\"{}\" version=\"{}\" />",
                    xml_escape(id),
                    xml_escape(ver)
                )
            })
            .collect();
        format!(
            "    <dependencies>\n      <group targetFramework=\".NETStandard2.0\">\n{}\n      </group>\n    </dependencies>",
            deps.join("\n")
        )
    };
    let mut lines = vec![
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_string(),
        "<package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">".to_string(),
        "  <metadata>".to_string(),
        format!("    <id>{}</id>", xml_escape(package_id)),
        format!("    <version>{}</version>", xml_escape(version)),
        "    <authors>Hootifactory</authors>".to_string(),
        format!("    <description>{}</description>", xml_escape(package_id)),
    ];
    if !dependency_xml.is_empty() {
        lines.push(dependency_xml);
    }
    lines.push("  </metadata>".to_string());
    lines.push("</package>".to_string());
    lines.join("\n")
}
fn write_fixture_nupkg(
    work: &Path,
    package_id: &str,
    version: &str,
    dependencies: &[(&str, &str)],
) -> PathBuf {
    let packages_dir = work.join("packages");
    fs::create_dir_all(&packages_dir).expect("create packages dir");
    let nupkg = packages_dir.join(format!("{package_id}.{version}.nupkg"));
    put_file(
        &nupkg,
        stored_zip(
            &[
                (
                    "[Content_Types].xml",
                    [
                        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
                        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">",
                        "  <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\" />",
                        "  <Default Extension=\"nuspec\" ContentType=\"application/octet\" />",
                        "  <Default Extension=\"_\" ContentType=\"application/octet\" />",
                        "</Types>",
                        "",
                    ]
                    .join("\n")
                    .into_bytes(),
                ),
                (
                    "_rels/.rels",
                    [
                        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
                        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
                        &format!("  <Relationship Type=\"http://schemas.microsoft.com/packaging/2010/07/manifest\" Target=\"/{}/{}.nuspec\" Id=\"R0\" />", xml_escape(package_id), xml_escape(package_id)),
                        "</Relationships>",
                        "",
                    ]
                    .join("\n")
                    .into_bytes(),
                ),
                (
                    &format!("{package_id}.nuspec"),
                    nuspec_xml(package_id, version, dependencies).into_bytes(),
                ),
                ("lib/netstandard2.0/_._", Vec::new()),
            ],
            false,
        ),
    );
    nupkg
}

/// Write a minimal package fixture and push it to the given source via the real CLI.
fn pack_and_push(
    work: &Path,
    source: &str,
    secret: &str,
    package_id: &str,
    version: &str,
    dependencies: &[(&str, &str)],
) -> PathBuf {
    let nupkg = write_fixture_nupkg(work, package_id, version, dependencies);
    assert!(nupkg.exists(), "fixture nupkg missing: {}", ps(&nupkg));
    run_dotnet(
        &[
            "nuget".to_string(),
            "push".to_string(),
            ps(&nupkg),
            "--api-key".to_string(),
            secret.to_string(),
            "--source".to_string(),
            source.to_string(),
        ],
        work,
    );
    nupkg
}

/// Create a fresh Consumer classlib wired to `source`; returns (project_dir, csproj).
fn new_consumer(_work: &Path, source: &str, name: &str) -> (PathBuf, PathBuf) {
    let dir = tmp_work("nuget-consumer");
    run_dotnet(
        &[
            "new".to_string(),
            "classlib".to_string(),
            "-n".to_string(),
            name.to_string(),
            "--no-restore".to_string(),
        ],
        &dir,
    );
    let project_dir = dir.join(name);
    write_nuget_config(&project_dir, source);
    (project_dir.clone(), project_dir.join(format!("{name}.csproj")))
}

fn dotnet_assets(project_dir: &Path) -> String {
    let assets = project_dir.join("obj/project.assets.json");
    fs::read_to_string(&assets).unwrap_or_else(|e| panic!("read {}: {e}", ps(&assets)))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end scenario keeps client commands and wire assertions in execution order"
)]
fn nuget_pack_push_restore_from_v3_source() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "nuget-dotnet", "moduleId": "nuget", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "nuget repo");
    let secret = token_secret(&o, "nuget");

    let suffix = sfx();
    let package_id = format!("Hoot.Dotnet{suffix}");
    let version = "1.2.3";
    let work = tmp_work("nuget");
    let source = nuget_source(mount);
    write_nuget_config(&work, &source);

    run_dotnet(
        &[
            "new".to_string(),
            "classlib".to_string(),
            "-n".to_string(),
            package_id.clone(),
            "--no-restore".to_string(),
        ],
        &work,
    );
    let project = work.join(&package_id).join(format!("{package_id}.csproj"));
    run_dotnet(
        &["restore".to_string(), ps(&project), "--ignore-failed-sources".to_string()],
        &work,
    );
    run_dotnet(
        &[
            "pack".to_string(),
            ps(&project),
            "--configuration".to_string(),
            "Release".to_string(),
            "--output".to_string(),
            ps(&work.join("packages")),
            "--no-restore".to_string(),
            format!("-p:PackageId={package_id}"),
            format!("-p:Version={version}"),
        ],
        &work,
    );
    let nupkg = work.join("packages").join(format!("{package_id}.{version}.nupkg"));
    assert!(nupkg.exists(), "pack produced no nupkg at {}", ps(&nupkg));

    // Wrong API key must fail to publish anything.
    run_dotnet_may_fail(
        &[
            "nuget".to_string(),
            "push".to_string(),
            ps(&nupkg),
            "--api-key".to_string(),
            format!("{secret}x"),
            "--source".to_string(),
            source.clone(),
        ],
        &work,
    );

    let lower = package_id.to_lowercase();
    let pre = get_resp(&o, &format!("/{mount}/v3-flatcontainer/{lower}/index.json"));
    assert_eq!(pre.status().as_u16(), 404, "bad-key push must not have published the package");

    run_dotnet(
        &[
            "nuget".to_string(),
            "push".to_string(),
            ps(&nupkg),
            "--api-key".to_string(),
            secret.clone(),
            "--source".to_string(),
            source.clone(),
        ],
        &work,
    );

    let versions = get_json(&o, &format!("/{mount}/v3-flatcontainer/{lower}/index.json"));
    assert_eq!(
        versions["versions"],
        json!([version]),
        "flat container versions mismatch: {versions}"
    );
    let dl = get_resp(
        &o,
        &format!("/{mount}/v3-flatcontainer/{lower}/{version}/{lower}.{version}.nupkg"),
    );
    assert_eq!(dl.status().as_u16(), 200, "published nupkg must download");

    run_dotnet(
        &[
            "new".to_string(),
            "classlib".to_string(),
            "-n".to_string(),
            "Consumer".to_string(),
            "--no-restore".to_string(),
        ],
        &work,
    );
    let consumer_csproj = work.join("Consumer").join("Consumer.csproj");
    run_dotnet(
        &[
            "add".to_string(),
            ps(&consumer_csproj),
            "package".to_string(),
            package_id.clone(),
            "--version".to_string(),
            version.to_string(),
        ],
        &work,
    );
    let assets = dotnet_assets(&work.join("Consumer"));
    assert!(
        assets.contains(&format!("{package_id}/{version}")),
        "consumer assets missing {package_id}/{version}"
    );
}

#[test]
fn nuget_restore_resolves_transitive_dependencies() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "nuget-deps", "moduleId": "nuget", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "nuget-deps repo");
    let secret = token_secret(&o, "nuget");

    let suffix = sfx();
    let dep_id = format!("Hoot.Dependency{suffix}");
    let main_id = format!("Hoot.WithDependency{suffix}");
    let version = "1.0.0";
    let work = tmp_work("nuget-deps");
    let source = nuget_source(mount);

    write_nuget_config(&work, &source);
    pack_and_push(&work, &source, &secret, &dep_id, version, &[]);
    pack_and_push(&work, &source, &secret, &main_id, version, &[(&dep_id, version)]);

    let registration =
        get_json(&o, &format!("/{mount}/v3/registrations/{}/index.json", main_id.to_lowercase()));
    let dep = &registration["items"][0]["items"][0]["catalogEntry"]["dependencyGroups"][0]["dependencies"]
        [0];
    assert_eq!(
        dep["id"].as_str(),
        Some(dep_id.as_str()),
        "registration dependency id mismatch: {dep}"
    );
    assert_eq!(
        dep["range"].as_str(),
        Some(version),
        "registration dependency range mismatch: {dep}"
    );

    run_dotnet(
        &[
            "new".to_string(),
            "classlib".to_string(),
            "-n".to_string(),
            "DependencyConsumer".to_string(),
            "--no-restore".to_string(),
        ],
        &work,
    );
    let consumer = work.join("DependencyConsumer").join("DependencyConsumer.csproj");
    run_dotnet(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            main_id.clone(),
            "--version".to_string(),
            version.to_string(),
        ],
        &work,
    );
    let assets = dotnet_assets(&work.join("DependencyConsumer"));
    assert!(assets.contains(&format!("{main_id}/{version}")), "assets missing main package");
    assert!(
        assets.contains(&format!("{dep_id}/{version}")),
        "assets missing transitive dependency"
    );
}

#[test]
fn nuget_prerelease_excluded_by_default_included_with_flag() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-prerelease-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let mount = str_field(&repo, "mountPath", "nuget-prerelease repo");
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(mount);

    let package_id = format!("Hoot.Prerelease{}", sfx());
    let work = tmp_work("nuget-prerelease");
    write_nuget_config(&work, &source);

    pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);
    pack_and_push(&work, &source, &secret, &package_id, "1.1.0-rc.1", &[]);

    // No version + no --prerelease resolves to the highest STABLE release (1.0.0).
    let (stable_dir, stable) = new_consumer(&work, &source, "StableConsumer");
    run_dotnet(
        &["add".to_string(), ps(&stable), "package".to_string(), package_id.clone()],
        &stable_dir,
    );
    let stable_assets = dotnet_assets(&stable_dir);
    assert!(
        stable_assets.contains(&format!("{package_id}/1.0.0")),
        "floating pick must resolve the stable release"
    );
    assert!(
        !stable_assets.contains(&format!("{package_id}/1.1.0-rc.1")),
        "stable pick must exclude the prerelease"
    );

    // --prerelease opts in to the floating prerelease.
    let (pre_dir, pre) = new_consumer(&work, &source, "PrereleaseConsumer");
    run_dotnet(
        &[
            "add".to_string(),
            ps(&pre),
            "package".to_string(),
            package_id.clone(),
            "--prerelease".to_string(),
        ],
        &pre_dir,
    );
    let pre_assets = dotnet_assets(&pre_dir);
    assert!(
        pre_assets.contains(&format!("{package_id}/1.1.0-rc.1")),
        "--prerelease pick must resolve the rc"
    );
}

#[test]
fn nuget_version_range_selects_lowest_in_range() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-range-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let mount = str_field(&repo, "mountPath", "nuget-range repo");
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(mount);

    let package_id = format!("Hoot.Range{}", sfx());
    let work = tmp_work("nuget-range");
    write_nuget_config(&work, &source);

    pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);
    pack_and_push(&work, &source, &secret, &package_id, "1.1.0", &[]);
    pack_and_push(&work, &source, &secret, &package_id, "2.0.0", &[]);

    // NuGet resolves a version range to the LOWEST version that satisfies it:
    // [1.1.0,2.0.0) over {1.0.0, 1.1.0, 2.0.0} picks 1.1.0.
    let (consumer_dir, consumer) = new_consumer(&work, &source, "RangeConsumer");
    run_dotnet(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            package_id.clone(),
            "--version".to_string(),
            "[1.1.0,2.0.0)".to_string(),
        ],
        &consumer_dir,
    );
    let assets = dotnet_assets(&consumer_dir);
    assert!(assets.contains(&format!("{package_id}/1.1.0")), "range floor wrong");
    assert!(
        !assets.contains(&format!("{package_id}/1.0.0")),
        "range must exclude below-floor version"
    );
    assert!(
        !assets.contains(&format!("{package_id}/2.0.0")),
        "open upper bound must exclude 2.0.0"
    );
}

#[test]
fn nuget_delete_unlists_then_post_relist_restores() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-unlist-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let mount = str_field(&repo, "mountPath", "nuget-unlist repo");
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(mount);

    let package_id = format!("Hoot.Unlist{}", sfx());
    let lower = package_id.to_lowercase();
    let work = tmp_work("nuget-unlist");
    write_nuget_config(&work, &source);

    pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);

    let before_index = get_json(&o, &format!("/{mount}/v3-flatcontainer/{lower}/index.json"));
    assert_eq!(
        before_index["versions"],
        json!(["1.0.0"]),
        "unexpected versions before unlist: {before_index}"
    );
    let before_leaf = get_json(&o, &format!("/{mount}/v3/registrations/{lower}/1.0.0.json"));
    assert_eq!(
        before_leaf["catalogEntry"]["version"].as_str(),
        Some("1.0.0"),
        "leaf version wrong: {before_leaf}"
    );
    assert_eq!(
        before_leaf["catalogEntry"]["listed"].as_bool(),
        Some(true),
        "fresh leaf must be listed"
    );

    // Real CLI soft-delete (unlist). The flat container still lists unlisted versions
    // (per the NuGet protocol they remain downloadable); the registration leaf flips
    // catalogEntry.listed to false, which is the observable unlist signal.
    run_dotnet(
        &[
            "nuget".to_string(),
            "delete".to_string(),
            package_id.clone(),
            "1.0.0".to_string(),
            "--api-key".to_string(),
            secret.clone(),
            "--source".to_string(),
            source.clone(),
            "--non-interactive".to_string(),
        ],
        &work,
    );
    let unlisted_leaf = get_json(&o, &format!("/{mount}/v3/registrations/{lower}/1.0.0.json"));
    assert_eq!(
        unlisted_leaf["catalogEntry"]["listed"].as_bool(),
        Some(false),
        "delete must unlist the leaf: {unlisted_leaf}"
    );

    // Relist via the POST endpoint restores the listed flag.
    let relist = o
        .client
        .post(format!("{}/{mount}/v3/package/{package_id}/1.0.0", o.base))
        .send()
        .expect("relist POST send");
    let relist_url = format!("/{mount}/v3/package/{package_id}/1.0.0");
    assert_eq!(
        relist.status().as_u16(),
        200,
        "relist POST {relist_url} must be 200: {}",
        relist.text().unwrap_or_default()
    );
    let relisted_leaf = get_json(&o, &format!("/{mount}/v3/registrations/{lower}/1.0.0.json"));
    assert_eq!(
        relisted_leaf["catalogEntry"]["listed"].as_bool(),
        Some(true),
        "relist must restore the listed flag: {relisted_leaf}"
    );
    let after_index = get_json(&o, &format!("/{mount}/v3-flatcontainer/{lower}/index.json"));
    assert_eq!(
        after_index["versions"],
        json!(["1.0.0"]),
        "flat container versions must stay stable across unlist/relist"
    );
}

#[test]
fn nuget_virtual_repo_aggregates_members_and_rejects_push() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let suffix = sfx();
    let repo_a = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-member-a-{suffix}"),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let repo_b = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-member-b-{suffix}"),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let virtual_repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-virtual-{suffix}"),
            "moduleId": "nuget",
            "kind": "virtual",
            "visibility": "public"
        }),
    );
    let virtual_id = str_field(&virtual_repo, "id", "virtual repo").to_string();
    let secret = token_secret(&o, "nuget");

    let source_a = nuget_source(str_field(&repo_a, "mountPath", "member a"));
    let source_b = nuget_source(str_field(&repo_b, "mountPath", "member b"));
    let virtual_source = nuget_source(str_field(&virtual_repo, "mountPath", "virtual"));

    let pkg_a = format!("Pkg.A{suffix}");
    let pkg_b = format!("Pkg.B{suffix}");
    let work = tmp_work("nuget-virtual");

    // Push each package to its own hosted member, then wire them into the virtual repo.
    write_nuget_config(&work, &source_a);
    pack_and_push(&work, &source_a, &secret, &pkg_a, "1.0.0", &[]);
    write_nuget_config(&work, &source_b);
    pack_and_push(&work, &source_b, &secret, &pkg_b, "1.0.0", &[]);
    add_member(&o, &virtual_id, str_field(&repo_a, "id", "member a"), 0);
    add_member(&o, &virtual_id, str_field(&repo_b, "id", "member b"), 1);

    // A consumer pointed only at the virtual source resolves both members' packages.
    let (consumer_dir, consumer) = new_consumer(&work, &virtual_source, "VirtualConsumer");
    run_dotnet(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            pkg_a.clone(),
            "--version".to_string(),
            "1.0.0".to_string(),
        ],
        &consumer_dir,
    );
    run_dotnet(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            pkg_b.clone(),
            "--version".to_string(),
            "1.0.0".to_string(),
        ],
        &consumer_dir,
    );
    let assets = dotnet_assets(&consumer_dir);
    assert!(assets.contains(&format!("{pkg_a}/1.0.0")), "virtual missing pkg A");
    assert!(assets.contains(&format!("{pkg_b}/1.0.0")), "virtual missing pkg B");

    // Virtual repos are read-only: pushing through the real CLI must fail and
    // leave member A untouched.
    write_nuget_config(&work, &virtual_source);
    let pushable = work.join("packages").join(format!("{pkg_a}.1.0.0.nupkg"));
    assert!(pushable.exists(), "pushable nupkg missing: {}", ps(&pushable));
    let _ = run_dotnet_may_fail(
        &[
            "nuget".to_string(),
            "push".to_string(),
            ps(&pushable),
            "--api-key".to_string(),
            secret.clone(),
            "--source".to_string(),
            virtual_source.clone(),
        ],
        &work,
    );
    let member_a_versions = get_json(
        &o,
        &format!(
            "/{}/v3-flatcontainer/{}/index.json",
            str_field(&repo_a, "mountPath", "member a"),
            pkg_a.to_lowercase()
        ),
    );
    assert_eq!(
        member_a_versions["versions"],
        json!(["1.0.0"]),
        "failed virtual push must not mutate member A: {member_a_versions}"
    );
}

#[test]
fn nuget_duplicate_push_rejected_as_conflict() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-dup-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let mount = str_field(&repo, "mountPath", "nuget-dup repo");
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(mount);

    let package_id = format!("Hoot.Dup{}", sfx());
    let work = tmp_work("nuget-dup");
    write_nuget_config(&work, &source);

    // First push of 1.0.0 succeeds and returns the produced .nupkg path.
    let nupkg = pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);

    // Published versions are immutable: re-pushing the identical .nupkg must fail
    // (the server returns 409 Conflict, so the real dotnet CLI exits non-zero).
    run_dotnet_may_fail(
        &[
            "nuget".to_string(),
            "push".to_string(),
            ps(&nupkg),
            "--api-key".to_string(),
            secret.clone(),
            "--source".to_string(),
            source.clone(),
        ],
        &work,
    );

    // The original version is still intact and resolvable after the rejected re-push.
    let versions = get_json(
        &o,
        &format!("/{mount}/v3-flatcontainer/{}/index.json", package_id.to_lowercase()),
    );
    assert_eq!(
        versions["versions"],
        json!(["1.0.0"]),
        "duplicate push must not corrupt the index: {versions}"
    );
}

#[test]
fn nuget_restoring_nonexistent_package_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    // Empty hosted source: nothing was ever pushed here, so any add+restore must fail.
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-missing-pkg-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let source = nuget_source(str_field(&repo, "mountPath", "missing-pkg repo"));

    let missing_id = format!("Nope.{}", sfx());
    let work = tmp_work("nuget-missing-pkg");
    write_nuget_config(&work, &source);

    // The consumer is wired to ONLY the empty hosted source (clear drops nuget.org),
    // so resolving a package that was never published must fail at restore time.
    let (consumer_dir, consumer) = new_consumer(&work, &source, "MissingPkgConsumer");
    let _ = run_dotnet_may_fail(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            missing_id.clone(),
            "--version".to_string(),
            "1.0.0".to_string(),
        ],
        &work,
    );
    assert!(
        !consumer_dir.join("obj/project.assets.json").exists(),
        "failed add must not produce project.assets.json"
    );
}

#[test]
fn nuget_adding_nonexistent_version_fails() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-missing-version-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(str_field(&repo, "mountPath", "missing-version repo"));

    let package_id = format!("Hoot.MissingVersion{}", sfx());
    let work = tmp_work("nuget-missing-version");
    write_nuget_config(&work, &source);

    // Only 1.0.0 exists in the registry.
    pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);

    // The package id resolves, but the pinned version 9.9.9 does not exist, so the
    // real CLI cannot satisfy the exact version constraint and restore must fail.
    let (consumer_dir, consumer) = new_consumer(&work, &source, "MissingVersionConsumer");
    let _ = run_dotnet_may_fail(
        &[
            "add".to_string(),
            ps(&consumer),
            "package".to_string(),
            package_id.clone(),
            "--version".to_string(),
            "9.9.9".to_string(),
        ],
        &work,
    );
    assert!(
        !consumer_dir.join("obj/project.assets.json").exists(),
        "failed pin must not produce project.assets.json"
    );
}

#[test]
fn nuget_unlisted_version_excluded_from_default_resolution() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({
            "name": format!("nuget-unlist-resolve-{}", sfx()),
            "moduleId": "nuget",
            "visibility": "public"
        }),
    );
    let secret = token_secret(&o, "nuget");
    let source = nuget_source(str_field(&repo, "mountPath", "unlist-resolve repo"));

    let package_id = format!("Hoot.UnlistResolve{}", sfx());
    let work = tmp_work("nuget-unlist-resolve");
    write_nuget_config(&work, &source);

    // Publish two stable versions; the higher one would normally win the floating pick.
    pack_and_push(&work, &source, &secret, &package_id, "1.0.0", &[]);
    pack_and_push(&work, &source, &secret, &package_id, "1.1.0", &[]);

    // Soft-delete (unlist) the higher version via the real CLI.
    run_dotnet(
        &[
            "nuget".to_string(),
            "delete".to_string(),
            package_id.clone(),
            "1.1.0".to_string(),
            "--api-key".to_string(),
            secret.clone(),
            "--source".to_string(),
            source.clone(),
            "--non-interactive".to_string(),
        ],
        &work,
    );

    // With no version specified, NuGet skips the unlisted 1.1.0 and falls back to 1.0.0.
    let (consumer_dir, consumer) = new_consumer(&work, &source, "UnlistResolveConsumer");
    run_dotnet(
        &["add".to_string(), ps(&consumer), "package".to_string(), package_id.clone()],
        &consumer_dir,
    );
    let assets = dotnet_assets(&consumer_dir);
    assert!(
        assets.contains(&format!("{package_id}/1.0.0")),
        "floating pick must fall back to the listed 1.0.0"
    );
    assert!(
        !assets.contains(&format!("{package_id}/1.1.0")),
        "unlisted 1.1.0 must be excluded from default resolution"
    );
}

// ---------------------------------------------------------------------------
// rubygems-cli.spec.ts
// ---------------------------------------------------------------------------

fn gem(args: &[String], cwd: &Path, env: Vec<(&str, String)>) -> String {
    let mut full: Vec<String> = vec!["gem".into()];
    full.extend(args.iter().cloned());
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(cli_image("ruby"), &refs, dopts(cwd, env, None, 300, false))
}

fn bundle(args: &[String], cwd: &Path, env: Vec<(&str, String)>) -> String {
    let mut full: Vec<String> = vec!["bundle".into()];
    full.extend(args.iter().cloned());
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    docker_run(cli_image("ruby"), &refs, dopts(cwd, env, None, 300, false))
}

fn write_gem_project(dir: &Path, name: &str) {
    let module: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
    put_file(&dir.join("lib").join(format!("{name}.rb")), format!("module {module}\nend\n"));
    put_file(
        &dir.join(format!("{name}.gemspec")),
        [
            "Gem::Specification.new do |s|",
            &format!("  s.name = \"{name}\""),
            "  s.version = \"1.0.0\"",
            "  s.summary = \"hootifactory e2e gem\"",
            "  s.authors = [\"e2e\"]",
            &format!("  s.files = [\"lib/{name}.rb\"]"),
            "end",
            "",
        ]
        .join("\n"),
    );
}

fn write_gem_credentials(home: &Path, api_key: &str) {
    let creds = home.join(".gem").join("credentials");
    put_file(&creds, format!("---\n:rubygems_api_key: {api_key}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o600))
            .expect("chmod 600 gem credentials");
    }
}

#[test]
fn rubygems_push_then_bundle_install_roundtrips_compact_index() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "gems-cli", "moduleId": "rubygems", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "rubygems repo");
    let token = token_secret(&o, "rubygems");

    let source = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let name = format!("hootgem{}", sfx());
    let gem_file = format!("{name}-1.0.0.gem");

    let push_home = tmp_work("gem-push");
    write_gem_project(&push_home, &name);
    write_gem_credentials(&push_home, &token);
    let push_env = vec![("HOME", ps(&push_home)), ("GEM_HOME", ps(&push_home.join(".gemhome")))];

    gem(&["build".to_string(), format!("{name}.gemspec")], &push_home, push_env.clone());
    gem(
        &["push".to_string(), gem_file, "--host".to_string(), source.clone()],
        &push_home,
        push_env.clone(),
    );

    // The compact-index `/info/<gem>` document must carry the version and its checksum.
    let info = get_resp(&o, &format!("/{mount}/info/{name}"));
    assert_eq!(info.status().as_u16(), 200, "compact info doc must exist");
    let info_text = info.text().expect("info body");
    assert!(info_text.contains("1.0.0 |checksum:"), "info doc missing checksum line: {info_text}");
    let versions = get_resp(&o, &format!("/{mount}/versions")).text().expect("versions body");
    assert!(versions.contains(&format!("{name} 1.0.0 ")), "full index missing the gem: {versions}");

    // Bundler is the client that consumes the compact index (`/versions`, `/info`);
    // it resolves from `/info/<gem>` and verifies the download against its checksum.
    let consumer_home = tmp_work("bundle");
    put_file(
        &consumer_home.join("Gemfile"),
        format!("source \"{source}/\"\ngem \"{name}\", \"1.0.0\"\n"),
    );
    bundle(
        &["install".to_string()],
        &consumer_home,
        vec![
            ("HOME", ps(&consumer_home)),
            ("BUNDLE_PATH", ps(&consumer_home.join("vendor"))),
            ("GEM_HOME", ps(&consumer_home.join(".gemhome"))),
        ],
    );
    let lock = fs::read_to_string(consumer_home.join("Gemfile.lock"))
        .expect("Gemfile.lock after bundle install");
    assert!(lock.contains(&format!("{name} (1.0.0)")), "lockfile missing the resolved gem: {lock}");
}

#[test]
fn rubygems_push_rejects_invalid_api_key() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "gems-cli-auth", "moduleId": "rubygems", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "rubygems-auth repo");

    let source = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let name = format!("hootgemauth{}", sfx());
    let home = tmp_work("gem-auth");
    write_gem_project(&home, &name);
    write_gem_credentials(&home, "hoot_invalidtoken");
    let env = vec![("HOME", ps(&home)), ("GEM_HOME", ps(&home.join(".gemhome")))];

    gem(&["build".to_string(), format!("{name}.gemspec")], &home, env.clone());
    let _ = docker_run(
        cli_image("ruby"),
        &["gem", "push", &format!("{name}-1.0.0.gem"), "--host", &source],
        dopts(&home, env, None, 300, true),
    );
    let info = get_resp(&o, &format!("/{mount}/info/{name}"));
    assert_eq!(info.status().as_u16(), 404, "invalid-key push must not publish the gem");
}

// ---------------------------------------------------------------------------
// composer-cli.spec.ts
// ---------------------------------------------------------------------------

fn composer(args: &[String], cwd: &Path, env: Vec<(&str, String)>) -> String {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    docker_run(cli_image("composer"), &refs, dopts(cwd, env, Some("composer"), 300, false))
}

#[test]
fn composer_upload_install_roundtrips_v2_metadata_and_dist() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let repo = create_repo_returning(
        &o,
        json!({ "name": "composer-cli", "moduleId": "composer", "visibility": "public" }),
    );
    let mount = str_field(&repo, "mountPath", "composer repo");

    let suffix = sfx();
    let name = format!("hoot/widget{suffix}");
    let composer_json = json!({ "name": name }).to_string();
    let zip = stored_zip(
        &[
            ("composer.json", composer_json.into_bytes()),
            ("src/Widget.php", b"<?php\nclass Widget {}\n".to_vec()),
        ],
        true,
    );

    // Custom publish: PUT the dist zip + ?version (Composer has no native publish).
    let put = o
        .client
        .put(format!("{}/{mount}/packages/{name}?version=1.0.0", o.base))
        .header("content-type", "application/zip")
        .body(zip)
        .send()
        .expect("PUT dist zip send");
    let put_url = format!("/{mount}/packages/{name}?version=1.0.0");
    assert_eq!(
        put.status().as_u16(),
        201,
        "custom PUT publish {put_url} must be 201: {}",
        put.text().unwrap_or_default()
    );

    let meta = get_resp(&o, &format!("/{mount}/p2/{name}.json"));
    assert_eq!(meta.status().as_u16(), 200, "p2 metadata must exist");
    let meta_doc: Value = meta.json().expect("p2 metadata JSON");
    let entry = &meta_doc["packages"][&name][0];
    assert_eq!(entry["version"].as_str(), Some("1.0.0"), "p2 entry version wrong: {entry}");
    let dist_url = entry["dist"]["url"]
        .as_str()
        .unwrap_or_else(|| panic!("p2 entry missing dist.url: {entry}"));
    assert!(
        dist_url.contains(&format!("/dist/{name}/1.0.0.zip")),
        "dist url unexpected: {dist_url}"
    );

    let repo_url = format!("{}/{mount}", docker_reachable_url(&api_base()));
    let consumer = tmp_work("composer");
    put_file(
        &consumer.join("composer.json"),
        json!({
            "repositories": [
                { "type": "composer", "url": repo_url },
                { "packagist.org": false }
            ],
            "require": { name.clone(): "1.0.0" },
            "config": { "secure-http": false },
            "minimum-stability": "stable"
        })
        .to_string(),
    );
    composer(
        &[
            "install".to_string(),
            "--no-interaction".to_string(),
            "--no-progress".to_string(),
            "--prefer-dist".to_string(),
        ],
        &consumer,
        vec![("HOME", ps(&consumer)), ("COMPOSER_HOME", ps(&consumer.join(".composer")))],
    );
    let installed =
        consumer.join("vendor").join("hoot").join(format!("widget{suffix}")).join("composer.json");
    assert!(installed.exists(), "composer install did not vendor the widget package");
}
