# Hootifactory — Rust Workspace Architecture (Contract)

This document records the binding architecture of the completed TypeScript → Rust rewrite.
Every contributor (human or agent) MUST follow it. Where this doc pins an API signature, that
signature is the cross-crate seam; do not change it unilaterally.

The TypeScript implementation was removed at cutover. **Behavior parity beats code elegance**:
wire shapes, status codes, error codes, SQL semantics, and security properties remain compatibility
contracts. Rust tests and the public protocol documentation are now the executable source of truth.

---

## 1. Stack decisions (fixed)

| Concern            | Choice                                                        |
|--------------------|---------------------------------------------------------------|
| Language/edition   | Rust 2024, stable ≥ 1.95                                       |
| Async runtime      | `tokio` (full) everywhere                                      |
| HTTP server        | `axum` 0.8 + `tower` + `tower-http`                            |
| Database           | `sqlx` (postgres, runtime-tokio, tls-rustls), raw SQL migrations |
| Object storage     | `aws-sdk-s3` (path-style, MinIO/R2 compatible), presigned GET/PUT |
| Password hashing   | `argon2` crate — PHC strings MUST stay `$argon2id$…` compatible |
| JWT                | `jsonwebtoken` (RS256 registry tokens, alg-pinned)             |
| OIDC               | `openidconnect` crate (discovery cache, PKCE S256, JWKS)       |
| HMAC/state cookies | `hmac` + `sha2` + `base64`                                     |
| SMTP               | `lettre` (pooled transport)                                    |
| Observability      | `tracing` + `tracing-subscriber` (JSON) + `opentelemetry` OTLP (opt-in) |
| Templates (web UI) | `askama`                                                       |
| Embedded assets    | `rust-embed`                                                   |
| HTTP client        | `reqwest` (rustls) behind SSRF-guarded connector (see `core::net`) |
| Errors             | `thiserror` per crate; `anyhow` only in binaries               |
| Serde              | `serde`/`serde_json`; strict structs mirror zod `strictObject` semantics |

Not used: sea-orm/diesel (sqlx only), redis (Postgres-only queue), node/bun anything.

## 2. Workspace layout

```
Cargo.toml            # [workspace], members = ["crates/*"], shared [workspace.dependencies]
crates/
  types/              # shared vocabulary: PermissionKey, RepoKind, Visibility, Action,
                      # TokenType, Principal, ResourceRef, Decision, DenialCode, consts+guards
  config/             # Env struct (~100 vars), validation-on-load, production guards, OnceLock
  core/               # digest (sha256:<hex>), errors (RegistryError/HttpError/Errors factory),
                      # net (SSRF-safe fetch, private-network detection), runtime utils (LRU,
                      # in-flight dedupe, bounded concurrency), string/validation helpers
  db/                 # sqlx PgPool factory, migrations/ SQL chain, row types per table
  storage/            # BlobStore trait + S3 impl (+ presign, staging keys)
  observability/      # tracing init, OTLP opt-in, http instrumentation middleware, log sanitize
  auth/               # users/orgs/groups/memberships/tokens/grants/sessions/audit/throttle/
                      # email-tokens/registry-jwt/oidc/breached-password/password
  queue/              # Postgres-backed durable job queue (pg-boss replacement, SKIP LOCKED)
  email/              # EmailJob model, templates, renderer, SMTP delivery
  scan-core/          # severity taxonomy, NormalizedFinding, policy resolution (pure)
  scanner/            # ScannerPlugin trait, registry, orchestration, CLI/docker runtime
  scanners/           # engines: heuristic-malware, heuristic-deps, osv, grype, trivy, clamav
                      # + static SCANNER_MANIFEST loader
  registry/           # RegistryPlugin trait, route matcher, permission/auth DSL, helpers
  registry-runtime/   # REGISTRY_PLUGIN_MANIFEST (37 formats + aliases), loader/allowlist
  registries/         # src/formats/<format>/ one module per format adapter
  registry-platform/  # request context, data service, hosted/virtual/proxy dispatch, content
                      # (blobs/manifests/upload sessions), packages/versions/tags/assets,
                      # retention, quota governance, repository resolution
  contracts/          # serde wire types for /api/v1 + /api/auth (request/response/envelopes)
  api/                # axum server: lib + bin `api` (all route groups, middleware, bootstrap)
  scan-worker/        # bin: outbox claim loop, scanning pipeline, policy gates, sweeps
  mail-worker/        # bin: email.send consumer
  web/                # bin: SSR management UI merged INTO `api` binary (module), askama pages
  xtask/              # dev tooling: check-boundaries (dep-graph based), check-commits,
                      # coverage gate, seed
```

Dependency direction (enforced by xtask, mirrors TS boundary rules):

```
types ← config ← core ← {db,storage,observability,email,queue,scan-core}
auth ← {db,core,types,config,observability}
scanner ← {scan-core,core,config}; scanners ← scanner
registry ← {core,types,auth}                    (SDK stays infrastructure-free: NO db/storage/tokio-fs)
registries ← registry; registry-runtime ← {registry,registries}
contracts ← {types,scan-core}
registry-platform ← {db,storage,auth,registry,queue,scan-core,contracts}
api ← {everything above}; scan-worker/mail-worker ← their domains
```

Hard rules:
- `core`: pure utilities only — no DB, no S3, no env access beyond parameters passed in.
- `registry` + `scanner` (SDKs): no infrastructure imports; concrete IO happens in callers/platform.
- Registry-facing apps never import `registries::*` concretely; formats resolve through the
  `registry-runtime` manifest. The scan worker resolves engines through the `scanners` manifest.
- No crate reaches into another crate's private modules; public API via `lib.rs` re-exports.

## 3. Wire compatibility invariants (non-negotiable)

1. Management API `/api/v1/*` and `/api/auth/*` keep EXACT request/response JSON shapes,
   including envelopes `{ "data": … }`, pagination `{ pagination: { limit, offset, total? } }`,
   error shape `{ "error": { "code", "message", … } }`, and zod-equivalent strictness
   (unknown fields rejected where TS used `strictObject`).
2. Registry protocol paths unchanged: `/v2/<org>/<repo>/…`, `/<format>/<org>/<repo>/…`,
   app routes (`/token` for docker). Digests stay `sha256:<64hex>`.
3. Health: `GET /healthz`, `GET /readyz` (DB probe), workers `GET /worker/healthz`.
4. Timestamps serialize ISO-8601 UTC (`chrono::DateTime<Utc>`, `serde` RFC3339).
5. bigint columns → `i64`.
6. Error codes/status mapping table lives ONLY in `core::errors` (port of `packages/core/src/errors.ts`),
   module-specific envelope kinds (`registry` | `singleError` | `errorsDetail`) live in `registry` SDK.

## 4. Cross-crate seam signatures (pinned)

### 4.1 types
```rust
pub enum RepoKind { Hosted, Proxy, Virtual }          // + serde lowercase
pub enum Visibility { Private, Public }
pub enum DenialCode { Unauthenticated, CrossOrg, NotMember, InsufficientScope, Forbidden }
pub enum Principal {
    Anonymous,
    User { user_id: Uuid, username: String },
    Token(Arc<TokenPrincipal>),                       // tokenId, name, orgId, owner, grants, isRobot
    RegistryToken { subject: String, access: Vec<RegistryAccess> },
}
pub struct Decision { pub allowed: bool, pub code: Option<DenialCode>, pub reason: Option<String> }
pub const PERMISSION_KEYS: &[&str] = /* 38 keys, order copied from packages/types/src/index.ts */;
```

### 4.2 core
```rust
pub struct RegistryError { pub status: StatusCode, pub code: RegistryErrorCode,
                           pub message: String, pub detail: Option<serde_json::Value> }
pub fn compute_digest(bytes: &[u8]) -> Digest;        // sha256:<hex>
pub fn blob_key(digest: &Digest) -> String;           // blobs/sha2/<aa>/<bb>/<hex>
pub async fn safe_fetch(client: &SafeClient, url: &str, opts: SafeFetchOptions) -> Result<SafeResponse>;
pub fn is_private_host(host: &str) -> bool;           // IPv4/IPv6 ranges, NAT64/6to4/RFC6052
pub struct BoundedLruCache<K,V>;  // moka-free, Mutex<HashMap> + order list is fine
pub struct InFlightDeduper;
```

### 4.3 storage
```rust
#[async_trait::async_trait]
pub trait BlobStore: Send + Sync {
    async fn exists(&self, digest: &str) -> Result<bool>;
    async fn stat(&self, key: &str) -> Result<Option<BlobStat>>;
    async fn get_bytes(&self, key: &str) -> Result<Bytes>;
    fn get_stream(&self, key: &str) -> BoxStream<'static, Result<Bytes>>;
    async fn put_bytes(&self, key: &str, data: Bytes, known_digest: Option<&str>) -> Result<PutResult>;
    async fn put_stream(&self, key: &str, stream: ByteStream, expected_digest: Option<&str>) -> Result<PutResult>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn presign_get(&self, key: &str, expires_in: Duration) -> Result<String>; // relative/public aware
    async fn copy(&self, from: &str, to: &str) -> Result<()>;                        // promoteToBlob fast path
}
// keys: blobKey(digest), stagingKey(uploadId, suffix)
// missing object => StorageError::NotFound (maps NoSuchKey ONLY, never NoSuchBucket/auth)
```

### 4.4 db
```rust
#[derive(Clone)]
pub struct Db(PgPool);                                 // options mirror DATABASE_POOL_* env
impl Db { pub async fn connect(cfg: &DatabaseConfig) -> Result<Self>; pub fn pool(&self) -> &PgPool; }
```
Migrations: `crates/db/migrations/0000_init.sql` reproduces the ENTIRE final TS schema
(all 23 tables, 13 enums, indexes incl. partial/COALESCE-unique/GIN-trgm, CHECKs, and the
blob_refs refcount trigger + GC support) as ONE baseline migration executed by
`sqlx::migrate!`. Fresh chain owned by `_sqlx_migrations`; drizzle journal not carried over.
Row structs live next to their domain crate usage (db exports them for shared tables).

### 4.5 auth (selected)
```rust
pub async fn hash_password(pw: &str) -> Result<String>;            // argon2id PHC
pub async fn verify_password(pw: &str, hash: &str) -> Result<bool>;
pub const TOKEN_PREFIX: &str = "hoot_";
pub async fn resolve_token(db:&Db, secret:&str) -> Result<Option<Principal>>;
pub async fn authorize(db:&Db, p:&Principal, action: Action, r:&ResourceRef) -> Decision; // memoized per-request via Authorizer
pub struct Authorizer{..} impl { pub async fn decide(&self, action, resource) -> Decision }
pub async fn issue_registry_token(..) -> Result<String>;           // RS256, iss=REGISTRY_PUBLIC_URL
// timing equalizers preserved: dummy hash verify for unknown users, dummy reset work tx.
```

### 4.6 queue (pg-boss replacement)
```rust
pub struct Queue(Db);
impl Queue {
    pub async fn enqueue(&self, name: &str, payload: &serde_json::Value, delay: Option<Duration>) -> Result<Uuid>;
    pub async fn run_worker<F,Fut>(&self, name:&str, concurrency:usize, h:F) -> Result<()>; // F: Fn(Job)->Fut
    pub async fn stop(&self);
}
// Table queue_jobs: id uuid pk, name text, payload jsonb, state(created|active|completed|failed),
// attempts int, max_attempts int dflt 5, run_at timestamptz, created/updated/started/finished,
// output jsonb NULL. Fetch: FOR UPDATE SKIP LOCKED, retry with exponential backoff.
// Only durable queue today: "email.send".
```

### 4.7 registry SDK
```rust
pub struct ModuleDescriptor { pub id: &'static str, pub display_name: &'static str,
    pub mount_segment: &'static str, pub aliases: &'static [&'static str],
    pub capabilities: Capabilities, pub accepts_registry_bearer_token: bool,
    pub api_key_headers: &'static [&'static str],
    pub error_response_kind: ErrorResponseKind, pub compressible_content_types: &'static [&'static str] }

pub struct RouteEntry { pub method: Method, pub pattern: &'static str, pub handler_id: &'static str,
    pub flags: RouteFlags }   // proxy_refresh_trigger, metadata_mergeable, service_index,
                              // searchable, immutable_content_addressed, package_param
pub struct RouteMatch { pub entry: &'static RouteEntry, pub params: Vec<(String,String)> }

#[async_trait::async_trait]
pub trait RegistryPlugin: Send + Sync {
    fn descriptor(&self) -> &ModuleDescriptor;
    fn routes(&self) -> Vec<RouteEntry>;
    fn required_permission(&self, method: Method, m: &RouteMatch, ctx: &RequestCtx) -> Permission;
    async fn handle(&self, m: RouteMatch, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse;
    // default no-op hooks: generate_metadata, merge_metadata, search, virtual_search,
    // proxy_ingest, usage_snippets, app_routes, scan_provider(dependency_graph, referenced_digests)
    fn auth_challenge(&self, perm:&Permission, ctx:&RequestCtx) -> Option<AuthChallenge> { None }
}
// Route patterns: ":param" = one segment, ":param+" = greedy rest; first declared match wins;
// %2F inside single-segment captures rejects the match (parity with route-matcher.ts).
pub type RegistryRequest  = http::Request<axum::body::Body>;   // path already repo-relative
pub type RegistryResponse = http::Response<axum::body::Body>;
```

### 4.8 scanner SDK
```rust
pub enum InputKind { Stream, Content, Dependencies }
pub struct ScannerCapabilities { pub input_kind: InputKind, pub finding_types: &'static [FindingType], pub network: bool }
pub trait ScannerPlugin: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn capabilities(&self) -> ScannerCapabilities;
    fn baseline(&self) -> bool { false }
    fn version(&self) -> &'static str;
    fn config_from_env(&self, env:&config::Env) -> Result<Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>>;
    fn available(&self, cfg:&dyn Any, opts:&RuntimeOptions) -> bool;
    async fn scan_stream(&self, cfg:&dyn Any, stream: ByteStream, ctx:&RunCtx) -> Result<Vec<NormalizedFinding>>;
    async fn scan_content(&self, cfg:&dyn Any, target:&ContentTarget, ctx:&RunCtx) -> Result<Vec<NormalizedFinding>>;
    async fn scan_dependencies(&self, cfg:&dyn Any, target:&DependencyTarget, ctx:&RunCtx) -> Result<Vec<NormalizedFinding>>;
    // Exactly the entry point matching input_kind is implemented; others return Unsupported.
}
pub struct RuntimeOptions { pub cli_runtime: ScannerCliRuntime, pub timeout: Duration, pub max_output_bytes: u64, /* docker knobs */ }
// CLI runtime: hardened docker argv (--cap-drop ALL, read-only rootfs, no network, tmpfs /tmp,
// uid:gid map, cidfile cleanup) or host bins; digest-pinned image guard in production.
```

## 5. Domain porting notes (per area)

- **DB**: the 23-table schema is owned by `crates/db/migrations/0000_init.sql`. The former
  double-encoded `package_versions.metadata` convention is normalized to single jsonb in the fresh
  Rust baseline migration (no legacy data carried).
- **Auth**: grant scope matching (`'*'`, `'x/*'`, `'x*'`, exact), permission implies-graph,
  system.admin CHECK constraints, deactivation snapshot/restore, throttle CASE-upsert — port SQL verbatim.
- **OIDC**: PKCE S256, HMAC-signed state cookie (`base64url(json).hexHMAC-SHA256`), fail-closed
  userinfo merge, managed-group sync (`managedBy='oidc'`), group→org mapping from
  `AUTH_OIDC_GROUP_MAPPINGS`.
- **Proxy repos**: never transparent passthrough; refresh via `proxyIngest`, InFlightDedupe +
  TTL LRU keyed `repoId:pkg`, upstream credentials → Basic auth through safe_fetch.
- **Virtual repos**: member fan-out, first <400 wins, body rewrite member-mount → virtual-mount
  unless digest-pinned response, etag recompute.
- **Content**: CAS blobs + `blob_refs` trigger-owned refcounts, advisory locks
  (`pg_advisory_xact_lock(hashtextextended(digest))`, sorted digest order), resumable upload sessions
  with reaper, OCI manifest store with EXACT-bytes `raw` column.
- **Scan worker**: outbox claim loop (SKIP LOCKED, attempt counters, heartbeats, backoff ≤60s,
  deadlines, stuck reclaim, 4 sweeps: upload reaper/blob GC/reclaim/retention), fail-closed gating,
  policy evaluation (audit→quarantined / enforce→blocked), claim-fenced persistence SQL.
- **Web UI**: Axum+Askama SSR replacing the React SPA. Session-cookie auth reused; all pages call
  the Rust service layer directly (no internal HTTP). Preserve URL space: `/login`, `/register`,
  `/ui/...` dashboard areas (orgs, repositories, packages, tokens, users, groups, policies, quotas,
  audit), light/system/dark theme toggle. Assets embedded via rust-embed. The SPA fallback
  (`serveWebFallback`) disappears — SSR serves real pages; reserved-path logic moves into router layers.
- **Config**: `load_env()` validates everything up-front and fails with aggregated message
  `Invalid environment configuration` + per-field issues; production guards (dev-secret detection,
  https enforcement, paired JWT keys, OIDC conditionals) ported rule-for-rule.
  Access via injected `&Env` (constructed once in main, threaded through state) — no global mutable.
  Tests may construct `Env` fixtures directly.
- **Observability**: tracing-subscriber JSON layer mirroring console format fields
  (`t,level,msg,service_name/role,request_id,correlation_id,trace_id,span_id,error_*`), W3C
  trace-context propagation, OTLP exporters behind `OTEL_SDK_DISABLED`/endpoints, metrics
  (http.server.*, registry.server.requests) via opentelemetry API.

## 6. Conventions

- Module-per-concern; `mod.rs` avoided — use `foo.rs` + `foo/` subdir style.
- No `unwrap()`/`expect()` on untrusted input; parse failures become typed errors.
- All DB access via `sqlx::query!`-style macros or `query_as::<_, Row>` with explicit SQL —
  complex SQL stays raw SQL strings (parity with TS raw CTEs).
- Every crate: unit tests colocated (`#[cfg(test)]`) porting the meaningful TS tests.
  Integration tests (PG/S3) in `crates/<crate>/tests/` gated by `DATABASE_URL` presence.
- Formatting: `cargo fmt` (workspace rustfmt.toml: imports_granularity=Crate, group_imports=StdExternalCrate).
- Lints: CI runs `cargo clippy --workspace --all-targets -- -D warnings`.
- Commits: Conventional Commits (existing check-commits gate stays).

## 7. Out of scope / explicit non-goals

- No data-migration tooling from existing TS deployments (fresh installs only).
- No multi-node horizontal scaling features beyond what TS had (single replica semantics kept).
