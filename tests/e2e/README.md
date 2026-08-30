# End-to-end tests

Rust integration tests in `crates/e2e/tests/` boot the migration runner, API, scan worker, and mail
worker against an isolated Postgres database. Registry client flows run real ecosystem CLIs inside
container images. Custom client images are built from this directory's `fixtures/` Dockerfiles.

Start Postgres and MinIO, build all binaries, then opt in:

```bash
docker compose up -d postgres minio minio-setup
cargo build --workspace
HOOTI_E2E=1 cargo test -p e2e
```

Defaults are `postgres://postgres:test@127.0.0.1:5432/hooti_e2e`, MinIO on `127.0.0.1:9000`, API
on `127.0.0.1:3399`, and scan-worker health on `127.0.0.1:3398`. Override the database with
`E2E_DATABASE_URL` and client images with `E2E_<FORMAT>_IMAGE`.

## Real-client coverage

| Rust suite | Formats / clients |
| --- | --- |
| `langs_a.rs` | npm, PyPI/pip/twine, Go, Cargo |
| `langs_extra.rs` | CRAN, Dart/pub, Swift, Conan, Conda, opam, LuaRocks, CocoaPods |
| `jvm_dotnet.rs` | Maven, Ivy/sbt, NuGet, RubyGems/Bundler, Composer |
| `systems_a.rs` | APT, RPM, Alpine, Arch, Nix, Vagrant, Ansible |
| `systems_b.rs` | Docker/OCI, Helm, Generic/curl, Git LFS, Puppet, Chef, Homebrew |

Where an ecosystem has no Linux publish client, requires HTTPS, or uses a hosted signing protocol,
the suite publishes with the adapter's HTTP endpoint and consumes with the real client. Terraform,
Hackage, Hex, Chocolatey, Scoop, WinGet, and P2 remain protocol/unit-tested because their official
clients cannot exercise this plain-HTTP Linux harness. Homebrew's server-side formula and bottle
API is covered, but modern `brew` requires a signed JSON index not exposed by this adapter.
