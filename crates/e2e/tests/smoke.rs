#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Smoke test for the e2e harness contract: boots the real stack, registers
//! an owner, creates a repository and asserts the 201-shaped row carries
//! `id` + `mountPath`. Gated on `HOOTI_E2E=1` (needs built binaries, Postgres
//! and MinIO), like every spec file.

use e2e::*;

#[test]
fn smoke_stack_owner_create_repo() {
    if skip_e2e() {
        return;
    }
    let st = stack();
    let o = setup_owner(&st);
    let name = uniq("smokerepo");
    let repo = create_repo(
        &o,
        serde_json::json!({ "name": name, "moduleId": "npm", "visibility": "public" }),
    );
    let id = repo["id"].as_str().unwrap_or_else(|| panic!("repo missing string id: {repo}"));
    let mount = repo["mountPath"]
        .as_str()
        .unwrap_or_else(|| panic!("repo missing string mountPath: {repo}"));
    assert!(!id.is_empty(), "repo id must be non-empty");
    assert!(mount.contains(&name), "mountPath {mount:?} should contain repo name {name:?}");
}
