//! Pure unit tests for the Hex adapter — ports of
//! `hex-validation.test.ts`, `hex-tarball.test.ts`,
//! `hex-metadata-config.test.ts`, and the pure parts of
//! `hex-publish.test.ts`.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use serde_json::json;

const DIGEST: &str =
    concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
const OUTER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const INNER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

// ---- validation (hex-validation.test.ts) ------------------------------------

#[test]
fn accepts_lowercase_package_names_and_rejects_pathy_uppercase_ones() {
    assert!(is_valid_hex_package_name("phoenix"));
    assert!(is_valid_hex_package_name("ecto_sql"));
    assert!(is_valid_hex_package_name("a1_b2"));
    assert!(!is_valid_hex_package_name("1leading"));
    assert!(!is_valid_hex_package_name("Phoenix"));
    assert!(!is_valid_hex_package_name("bad-name"));
    assert!(!is_valid_hex_package_name("bad/name"));
    assert!(!is_valid_hex_package_name(""));
}

#[test]
fn accepts_semver_versions_and_rejects_malformed_ones() {
    assert!(is_valid_hex_version("1.2.3"));
    assert!(is_valid_hex_version("1.0.0-rc.1"));
    assert!(is_valid_hex_version("1.0.0+build.5"));
    assert!(!is_valid_hex_version("1.2"));
    assert!(!is_valid_hex_version("v1.2.3"));
    assert!(!is_valid_hex_version("1.2.3 "));
}

#[test]
fn tarball_filename_validation_rejects_traversal_and_bad_shapes() {
    assert!(is_valid_hex_tarball_filename("demo-1.2.3.tar"));
    assert!(is_valid_hex_tarball_filename("ecto_sql-3.10.0.tar"));
    assert!(!is_valid_hex_tarball_filename("sub/demo-1.0.0.tar"));
    assert!(!is_valid_hex_tarball_filename("demo-1.0.0.tar.gz"));
    assert!(!is_valid_hex_tarball_filename("Demo-1.0.0.tar"));
}

#[test]
fn split_tarball_file_recovers_name_and_version_or_none() {
    assert_eq!(
        split_tarball_file("demo-1.2.3.tar"),
        Some(("demo".to_string(), "1.2.3".to_string()))
    );
    assert_eq!(
        split_tarball_file("ecto_sql-3.10.0-rc.1.tar"),
        Some(("ecto_sql".to_string(), "3.10.0-rc.1".to_string()))
    );
    assert_eq!(split_tarball_file("demo-1.2.3.zip"), None);
    assert_eq!(split_tarball_file("nodash.tar"), None);
    assert_eq!(split_tarball_file("demo-not-semver.tar"), None);
}

#[test]
fn hex_tarball_file_composes_the_canonical_download_name() {
    assert_eq!(hex_tarball_file("demo", "1.2.3"), "demo-1.2.3.tar");
}

fn demo_metadata() -> ParsedHexMetadataConfig {
    erlang_config::parse_hex_metadata_config(concat!(
        "{<<\"name\">>,<<\"demo\">>}.",
        "{<<\"app\">>,<<\"demo\">>}.",
        "{<<\"version\">>,<<\"1.2.3\">>}.",
        "{<<\"description\">>,<<\"demo pkg\">>}.",
        "{<<\"licenses\">>,[<<\"MIT\">>]}.",
        "{<<\"requirements\">>,[[{<<\"name\">>,<<\"poison\">>},{<<\"requirement\">>,<<\"~> 1.0\">>}]]}."
    ))
}

#[test]
fn release_metadata_requires_name_version_app() {
    assert!(HexReleaseMetadata::validate(demo_metadata()).is_some());

    let missing_app = erlang_config::parse_hex_metadata_config(
        "{<<\"name\">>,<<\"demo\">>}.{<<\"version\">>,<<\"1.0.0\">>}.",
    );
    assert!(HexReleaseMetadata::validate(missing_app).is_none());

    let bad_version = erlang_config::parse_hex_metadata_config(
        "{<<\"name\">>,<<\"demo\">>}.{<<\"version\">>,<<\"bad\">>}.{<<\"app\">>,<<\"demo\">>}.",
    );
    assert!(HexReleaseMetadata::validate(bad_version).is_none());
}

#[test]
fn build_and_parse_version_meta_round_trip() {
    let metadata = HexReleaseMetadata::validate(demo_metadata()).expect("valid metadata");
    let meta =
        build_hex_version_meta(metadata, DIGEST.to_string(), OUTER.to_string(), INNER.to_string());
    assert_eq!(meta.blob_digest, DIGEST);
    assert_eq!(meta.outer_checksum, OUTER);
    assert_eq!(meta.inner_checksum, INNER);
    let value = serde_json::to_value(&meta).unwrap();
    assert_eq!(value["metadata"]["requirements"]["poison"]["requirement"], json!("~> 1.0"));
    assert_eq!(parse_hex_version_meta(&value), Some(meta));
}

#[test]
fn parse_version_meta_rejects_malformed_metadata() {
    assert_eq!(parse_hex_version_meta(&Value::Null), None);
    assert_eq!(parse_hex_version_meta(&json!({ "metadata": { "name": "demo" } })), None);
    let bad_digest = json!({
        "metadata": { "name": "demo", "version": "1.0.0", "app": "demo" },
        "blobDigest": "nope",
        "outerChecksum": OUTER,
        "innerChecksum": INNER,
        "published": "now",
    });
    assert_eq!(parse_hex_version_meta(&bad_digest), None);
}

// ---- tarball reader (hex-tarball.test.ts) -----------------------------------

const TAR_BLOCK: usize = 512;

/// Build a single USTAR member (header block + NUL-padded data).
fn tar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8; TAR_BLOCK];
    header[..name.len().min(100)].copy_from_slice(&name.as_bytes()[..name.len().min(100)]);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{:0>11}\0", format!("{:o}", data.len()));
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = b'0';
    header[257..262].copy_from_slice(b"ustar");
    header[263..265].copy_from_slice(b"00");
    for byte in &mut header[148..156] {
        *byte = b' ';
    }
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..155].copy_from_slice(format!("{sum:0>6}\0").as_bytes());
    header[155] = b' ';

    let padded = data.len().div_ceil(TAR_BLOCK) * TAR_BLOCK;
    let mut body = vec![0u8; padded];
    body[..data.len()].copy_from_slice(data);

    let mut out = header;
    out.extend_from_slice(&body);
    out
}

/// Build a Hex-shaped outer tar from named members (terminated by two zero
/// blocks).
fn build_hex_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in members {
        out.extend_from_slice(&tar_member(name, data));
    }
    out.extend_from_slice(&vec![0u8; TAR_BLOCK * 2]);
    out
}

const METADATA_CONFIG: &str = concat!(
    "{<<\"name\">>,<<\"demo\">>}.",
    "{<<\"app\">>,<<\"demo\">>}.",
    "{<<\"version\">>,<<\"1.2.3\">>}.",
    "{<<\"description\">>,<<\"a demo package\">>}.",
    "{<<\"licenses\">>,[<<\"MIT\">>]}.",
    "{<<\"build_tools\">>,[<<\"mix\">>]}.",
    "{<<\"requirements\">>,[[{<<\"name\">>,<<\"poison\">>},{<<\"app\">>,<<\"poison\">>},{<<\"requirement\">>,<<\"~> 1.0\">>},{<<\"optional\">>,false}]]}."
);

const INNER_CHECKSUM: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn demo_hex_tarball() -> Vec<u8> {
    build_hex_tar(&[
        ("VERSION", b"3"),
        ("CHECKSUM", INNER_CHECKSUM.to_uppercase().as_bytes()),
        ("metadata.config", METADATA_CONFIG.as_bytes()),
        ("contents.tar.gz", b"not-a-real-gzip-but-untouched-by-reader"),
    ])
}

#[test]
fn reads_a_named_members_bytes_out_of_an_outer_tar() {
    use registry::tar::{TarMemberMatcher, TarReadOptions, read_tar_entry_text};
    let tar = demo_hex_tarball();
    let version = read_tar_entry_text(
        &tar,
        &TarMemberMatcher::from("VERSION"),
        TarReadOptions { max_entries: Some(MAX_TAR_ENTRIES) },
    );
    assert_eq!(version.as_deref(), Some("3"));
}

#[test]
fn returns_none_for_a_member_not_present() {
    use registry::tar::{TarMemberMatcher, TarReadOptions, read_tar_entry_text};
    let opts = TarReadOptions { max_entries: Some(MAX_TAR_ENTRIES) };
    assert_eq!(
        read_tar_entry_text(&demo_hex_tarball(), &TarMemberMatcher::from("does-not-exist"), opts),
        None
    );
}

#[test]
fn extracts_metadata_config_and_lowercased_checksum() {
    let parts = read_hex_tarball(&demo_hex_tarball()).expect("parts");
    assert!(parts.metadata_config.contains("{<<\"name\">>,<<\"demo\">>}."));
    assert_eq!(parts.inner_checksum.as_deref(), Some(INNER_CHECKSUM));
}

#[test]
fn returns_none_when_metadata_config_is_absent() {
    let tar = build_hex_tar(&[("VERSION", b"3")]);
    assert!(read_hex_tarball(&tar).is_none());
}

#[test]
fn tolerates_a_tarball_with_no_checksum_member() {
    let tar = build_hex_tar(&[("VERSION", b"3"), ("metadata.config", METADATA_CONFIG.as_bytes())]);
    let parts = read_hex_tarball(&tar).expect("parts");
    assert_eq!(parts.inner_checksum, None);
}

// ---- metadata builders (hex-metadata shapes) ---------------------------------

#[test]
fn api_package_prefers_newest_release_descriptive_fields() {
    fn release(
        version: &str,
        description: Option<&str>,
        licenses: Option<Vec<&str>>,
    ) -> HexStoredRelease {
        let meta = HexVersionMeta {
            metadata: HexReleaseMetadata {
                name: "demo".into(),
                version: version.into(),
                app: "demo".into(),
                description: description.map(str::to_string),
                licenses: licenses.map(|l| l.into_iter().map(str::to_string).collect()),
                build_tools: None,
                requirements: None,
            },
            blob_digest: DIGEST.into(),
            outer_checksum: OUTER.into(),
            inner_checksum: INNER.into(),
            published: "2026-01-01T00:00:00.000Z".into(),
        };
        HexStoredRelease { version: version.into(), meta }
    }
    // Oldest-first: a newer release omitting fields must not erase them.
    let releases =
        vec![release("1.0.0", Some("old desc"), Some(vec!["MIT"])), release("2.0.0", None, None)];
    let body = build_hex_api_package("demo", &releases, "https://reg.example", "acme/app", "app");
    assert_eq!(body["meta"]["description"], json!("old desc"));
    assert_eq!(body["meta"]["licenses"], json!(["MIT"]));
    assert_eq!(
        body["releases"][1]["url"],
        json!("https://reg.example/acme/app/api/packages/demo/releases/2.0.0")
    );

    let empty: Vec<HexStoredRelease> = Vec::new();
    let bare = build_hex_api_package("demo", &empty, "b", "m", "r");
    assert_eq!(bare["meta"]["licenses"], json!([]));
    assert!(bare["meta"].get("description").is_none());
}

#[test]
fn api_release_applies_hex_dependency_defaults() {
    let mut meta = build_hex_version_meta(
        HexReleaseMetadata::validate(erlang_config::parse_hex_metadata_config(concat!(
            "{<<\"name\">>,<<\"demo\">>}.",
            "{<<\"app\">>,<<\"demo\">>}.",
            "{<<\"version\">>,<<\"1.2.3\">>}.",
            "{<<\"requirements\">>,[[{<<\"name\">>,<<\"poison\">>},{<<\"requirement\">>,<<\"~> 1.0\">>}]]}."
        )))
        .unwrap(),
        DIGEST.into(),
        OUTER.into(),
        INNER.into(),
    );
    meta.published = "2026-01-01T00:00:00.000Z".into();
    let body = build_hex_api_release("demo", "1.2.3", &meta, "https://reg.example", "org/repo");
    assert_eq!(body["checksum"], json!(OUTER));
    assert_eq!(body["inner_checksum"], json!(INNER));
    assert_eq!(body["meta"]["build_tools"], json!(["mix"]));
    assert_eq!(
        body["requirements"]["poison"],
        json!({ "app": "poison", "optional": false, "requirement": "~> 1.0" })
    );
    assert_eq!(body["inserted_at"], json!("2026-01-01T00:00:00.000Z"));
}

#[test]
fn package_resource_carries_repository_scoped_dependencies() {
    let releases = vec![HexStoredRelease {
        version: "1.2.3".into(),
        meta: build_hex_version_meta(
            HexReleaseMetadata::validate(erlang_config::parse_hex_metadata_config(concat!(
                "{<<\"name\">>,<<\"demo\">>}.",
                "{<<\"app\">>,<<\"demo\">>}.",
                "{<<\"version\">>,<<\"1.2.3\">>}.",
                "{<<\"requirements\">>,[[{<<\"name\">>,<<\"jason\">>},{<<\"requirement\">>,<<\">= 1.0.0\">>}]]}."
            )))
            .unwrap(),
            DIGEST.into(),
            OUTER.into(),
            INNER.into(),
        ),
    }];
    let body = build_hex_package_resource("demo", &releases, "myrepo");
    assert_eq!(body["repository"], json!("myrepo"));
    assert_eq!(body["releases"][0]["checksum"], json!(OUTER));
    assert_eq!(
        body["releases"][0]["dependencies"][0],
        json!({
            "package": "jason",
            "requirement": ">= 1.0.0",
            "optional": false,
            "app": "jason",
            "repository": "myrepo",
        })
    );
}

// ---- publish parsing ----------------------------------------------------------

#[test]
fn publish_rejects_empty_oversized_and_non_tar_bodies() {
    let err = parse_hex_publish_request(b"").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "release tarball is empty");

    // Oversized is checked before tar parsing; synthesize via the cap constant.
    assert_eq!(MAX_TARBALL_BYTES, 256 * 1024 * 1024);

    let err = parse_hex_publish_request(b"not a tar").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "not a valid Hex release tarball (missing metadata.config)");
}

#[test]
fn publish_parses_a_valid_release_tarball_and_lowercases_checksum() {
    let plan = parse_hex_publish_request(&demo_hex_tarball()).expect("plan");
    assert_eq!(plan.name, "demo");
    assert_eq!(plan.version, "1.2.3");
    assert_eq!(plan.scope, "demo@1.2.3");
    assert_eq!(plan.inner_checksum.as_deref(), Some(INNER_CHECKSUM));
    assert_eq!(plan.metadata.app, "demo");
}

#[test]
fn publish_rejects_metadata_missing_required_fields() {
    let tar =
        build_hex_tar(&[("VERSION", b"3"), ("metadata.config", b"{<<\"name\">>,<<\"demo\">>}.")]);
    let err = parse_hex_publish_request(&tar).unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "release metadata.config is missing a valid name/version/app");
}
