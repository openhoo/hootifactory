# CI workflow

[`ci.yml`](./ci.yml) is the required Rust gate.

| Job | Contract | Local command |
| --- | --- | --- |
| `commit-lint` | Conventional Commits and PR title | `cargo run -p xtask -- check-commits` |
| `fmt` | rustfmt-clean workspace | `cargo fmt --all --check` |
| `clippy` | no Clippy warnings across every target | `cargo clippy --workspace --all-targets -- -D warnings` |
| `test` | workspace unit and DB-gated integration tests | `cargo test --workspace` |
| `architecture` | crate dependency boundaries | `cargo run -p xtask -- boundaries` |
| `gate` | all required jobs passed | GitHub-only aggregate |

The test job supplies a Postgres service and `DATABASE_URL`, enabling integration suites that
remain hermetic skips in an ordinary service-free local run. Real-client end-to-end tests use the
separate opt-in harness documented in [`tests/e2e/README.md`](../../tests/e2e/README.md).

Commit-message checks accept a single message for hook/editor integration:

```bash
cargo run -p xtask -- check-commits --message "feat(web): add dark mode"
```

Branch protection should require the `PR gate` status. `commit-lint` is intentionally skipped for
push and merge-queue events; the aggregate gate accepts only that documented skip.
