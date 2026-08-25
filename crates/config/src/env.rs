//! The validated runtime environment: a Rust port of
//! `packages/config/src/schema.ts` (zod schema + superRefine + transform).
//!
//! One [`Env`] is constructed once at startup (`Env::from_env()` or
//! `Env::load_from(iter)` in tests) and threaded through application state.
//! There is NO global singleton.

use std::collections::{BTreeMap, HashMap};

use types::{LogLevel, ScannerCliRuntime};

use crate::error::{ConfigError, FieldIssue};
use crate::validators as v;

/// `NODE_ENV`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEnv {
    Development,
    Test,
    Production,
}

impl NodeEnv {
    /// Wire string (`development` | `test` | `production`).
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeEnv::Development => "development",
            NodeEnv::Test => "test",
            NodeEnv::Production => "production",
        }
    }
}

impl std::fmt::Display for NodeEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for NodeEnv {
    type Err = crate::error::ConfigError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Never used directly by load_from (which aggregates); kept for
        // completeness of the vocabulary.
        match s {
            "development" => Ok(NodeEnv::Development),
            "test" => Ok(NodeEnv::Test),
            "production" => Ok(NodeEnv::Production),
            _ => Err(ConfigError::new(vec![FieldIssue {
                path: "NODE_ENV".to_owned(),
                message: format!("must be one of development, test, production (got {s:?})"),
            }])),
        }
    }
}

/// One `group -> [{org, group}]` mapping entry (`OidcGroupMapping`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcGroupMapping {
    pub org: String,
    pub group: String,
}

/// `AUTH_OIDC_GROUP_MAPPINGS`: group name → target org/group pairs.
pub type OidcGroupMappings = BTreeMap<String, Vec<OidcGroupMapping>>;

/// Postgres connection/pool tuning (`DATABASE_*`). Mirrors `DATABASE_POOL_*`
/// env spellings; consumed by `db::Db::connect(&DatabaseConfig)`.
#[derive(Clone, Debug)]
pub struct DatabaseConfig {
    pub url: String,
    pub pool_max: u32,
    pub idle_timeout_seconds: u64,
    pub max_lifetime_seconds: u64,
    pub connection_timeout_seconds: u64,
    pub statement_timeout_ms: i64,
    pub idle_in_transaction_session_timeout_ms: i64,
}

/// OpenTelemetry knobs (`OTEL_*`).
#[derive(Clone, Debug)]
pub struct OtelConfig {
    pub sdk_disabled: bool,
    pub service_name: Option<String>,
    pub service_version: String,
    pub resource_attributes: String,
    pub otlp_endpoint: Option<String>,
    pub otlp_traces_endpoint: Option<String>,
    pub otlp_metrics_endpoint: Option<String>,
    pub otlp_logs_endpoint: Option<String>,
    pub headers: String,
    pub metric_export_interval_ms: u64,
}

/// API server binding + proxy trust (`API_*`, `APP_PUBLIC_URL`).
#[derive(Clone, Debug)]
pub struct ApiConfig {
    pub port: u16,
    pub host: String,
    pub app_public_url: String,
    /// Origins allowed for CORS; normalized to scheme://host[:port].
    pub trusted_origins: Vec<String>,
    /// Proxy peers trusted to set X-Forwarded-For (IPs/CIDRs). Empty means
    /// forwarding headers are never trusted.
    pub trusted_proxies: Vec<String>,
}

/// Registry serving limits + registry-token signing keys (`REGISTRY_*`).
#[derive(Clone, Debug)]
pub struct RegistryConfig {
    pub max_upload_bytes: u64,
    pub max_staged_upload_bytes: u64,
    pub max_inflight_upload_bytes: u64,
    pub max_virtual_members: u64,
    pub virtual_member_concurrency: u64,
    pub public_url: String,
    pub allow_private_upstreams: bool,
    pub jwt_private_key: Option<String>,
    pub jwt_public_key: Option<String>,
    pub jwt_ttl_seconds: u64,
}

/// S3-compatible object storage (`S3_*`).
#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint: String,
    pub public_endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub force_path_style: bool,
}

/// Authentication settings (`SESSION_SECRET`, `AUTH_*` minus OIDC).
#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub session_secret: String,
    /// Unset resolves to `node_env != production`.
    pub allow_registration: bool,
    pub breached_password_check: bool,
    /// Unset resolves to `node_env != production`.
    pub allow_org_creation: bool,
    pub system_admin_user_ids: Vec<String>,
    pub login_max_attempts: u64,
    pub login_window_seconds: u64,
    pub throttle_max_buckets: u64,
    pub throttle_sweep_interval_seconds: u64,
    pub registration_max_attempts: u64,
    pub registration_window_seconds: u64,
    pub password_reset_ttl_seconds: u64,
    pub password_reset_max_attempts: u64,
    pub password_reset_window_seconds: u64,
    pub oidc_link_ttl_seconds: u64,
}

/// OIDC single sign-on (`AUTH_OIDC_*`).
#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub enabled: bool,
    pub name: String,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    pub group_claim: String,
    pub email_claim: String,
    pub username_claim: String,
    pub group_mappings: OidcGroupMappings,
}

/// SMTP delivery (`EMAIL_*`).
#[derive(Clone, Debug)]
pub struct EmailConfig {
    pub enabled: bool,
    pub from: String,
    pub smtp_host: Option<String>,
    pub smtp_port: u16,
    pub smtp_secure: bool,
    /// Unset resolves to `(user or password set) && !secure`.
    pub smtp_require_tls: bool,
    pub smtp_user: Option<String>,
    pub smtp_password: Option<String>,
}

/// Plugin selection allowlists; `None` = all built-ins.
#[derive(Clone, Debug, Default)]
pub struct PluginAllowlists {
    pub registries: Option<Vec<String>>,
    pub scanners: Option<Vec<String>>,
}

/// Generic cross-scanner runtime knobs (`SCANNER_*`, `SCAN_*`).
/// Per-scanner env vars live in each scanner plugin, not here.
#[derive(Clone, Debug)]
pub struct ScannerConfig {
    pub enabled: bool,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    pub cli_runtime: ScannerCliRuntime,
    pub docker_command: String,
    pub docker_memory: String,
    pub docker_cpus: String,
    pub docker_pids_limit: u64,
    pub docker_storage_size: Option<String>,
    pub scratch_dir: String,
    pub max_bytes: u64,
}

/// Durable queue pool sizing (`PG_BOSS_POOL_MAX`).
#[derive(Clone, Debug)]
pub struct QueueConfig {
    pub pg_boss_pool_max: u64,
}

/// Worker runtime + per-worker tuning (`WORKER_PORT`, `*_WORKER_*`, sweeps).
#[derive(Clone, Debug)]
pub struct WorkersConfig {
    /// When set, workers serve a readiness endpoint on this port.
    pub worker_port: Option<u16>,
    pub scan_worker_batch_size: u64,
    pub scan_worker_concurrency: u64,
    pub scan_worker_poll_interval_seconds: f64,
    pub scan_worker_max_attempts: u64,
    pub upload_reaper_interval_seconds: u64,
    pub upload_reaper_batch_size: u64,
    pub blob_gc_interval_seconds: u64,
    pub blob_gc_batch_size: u64,
    pub blob_gc_grace_seconds: u64,
    pub scan_reclaim_interval_seconds: u64,
    pub scan_reclaim_timeout_seconds: u64,
    pub retention_apply_interval_seconds: u64,
    pub retention_apply_batch_size: u64,
    pub mail_worker_batch_size: u64,
    pub mail_worker_poll_interval_seconds: f64,
}

/// Embedded web UI serving (`WEB_DIST`).
#[derive(Clone, Debug)]
pub struct WebConfig {
    /// When set, the API serves the built web UI (single-container deploys).
    pub dist: Option<String>,
}

/// The validated, frozen runtime environment (TS `Env`).
///
/// Field groups follow the TS schema sections. Defaults mirror docker-compose
/// so dev/test boot without a hand-written .env; production overrides must be
/// supplied by the deployment.
#[derive(Clone, Debug)]
pub struct Env {
    pub node_env: NodeEnv,
    pub log_level: LogLevel,
    pub otel: OtelConfig,
    pub api: ApiConfig,
    pub registry: RegistryConfig,
    pub db: DatabaseConfig,
    pub s3: S3Config,
    pub auth: AuthConfig,
    pub oidc: OidcConfig,
    pub email: EmailConfig,
    pub plugins: PluginAllowlists,
    pub scanner: ScannerConfig,
    pub queue: QueueConfig,
    pub workers: WorkersConfig,
    pub web: WebConfig,
}

impl Env {
    /// Parse and validate from an arbitrary key/value source (tests, files).
    ///
    /// Mirrors zod semantics: unknown keys are ignored, missing keys take
    /// defaults, all issues aggregate into one [`ConfigError`].
    pub fn load_from<I, K, V>(source: I) -> Result<Env, ConfigError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let collected: Vec<(String, String)> = source
            .into_iter()
            .map(|(k, val)| (k.as_ref().to_owned(), val.as_ref().to_owned()))
            .collect();
        let raw: HashMap<&str, &str> =
            collected.iter().map(|(k, val)| (k.as_str(), val.as_str())).collect();
        load_from_map(&raw)
    }

    /// Construct from `std::env`. Non-UTF-8 pairs are skipped (they cannot be
    /// expressed as environment strings in the TS reference either).
    pub fn from_env() -> Result<Env, ConfigError> {
        let collected: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(k, val)| match (k.into_string(), val.into_string()) {
                (Ok(k), Ok(val)) => Some((k, val)),
                _ => None,
            })
            .collect();
        let raw: HashMap<&str, &str> =
            collected.iter().map(|(k, val)| (k.as_str(), val.as_str())).collect();
        load_from_map(&raw)
    }

    /// `isProduction`.
    pub fn is_production(&self) -> bool {
        self.node_env == NodeEnv::Production
    }

    /// `isTest`.
    pub fn is_test(&self) -> bool {
        self.node_env == NodeEnv::Test
    }
}

// Well-known dev-default secret values that must never reach production
// (DEV_DEFAULT_SECRETS + friends in schema.ts).
const DEV_SESSION_SECRET_PREFIX: &str = "dev-session-secret-change-me";
const DEV_DEFAULT_DATABASE_CREDENTIAL: &str = "hootifactory";

fn is_dev_default_session_secret(value: &str) -> bool {
    value.starts_with(DEV_SESSION_SECRET_PREFIX)
}

fn database_url_uses_dev_default_credentials(value: &str) -> bool {
    let parsed = match crate::url::parse_url(value) {
        Ok(parsed) => parsed,
        Err(()) => return false,
    };
    if !matches!(parsed.scheme.as_str(), "postgres" | "postgresql") {
        return false;
    }
    crate::url::credential_matches(&parsed, DEV_DEFAULT_DATABASE_CREDENTIAL)
}

fn get<'a>(raw: &'a HashMap<&'a str, &'a str>, key: &str) -> Option<&'a str> {
    raw.get(key).copied()
}

fn push_enum_issue(sink: &mut Vec<FieldIssue>, field: &str, options: &[&str]) {
    sink.push(FieldIssue {
        path: field.to_owned(),
        message: format!("must be one of {}", options.join(", ")),
    });
}

/// Load from a stringly-typed map; shared by [`Env::load_from`] and
/// [`Env::from_env`].
fn load_from_map(raw: &HashMap<&str, &str>) -> Result<Env, ConfigError> {
    let mut issues: Vec<FieldIssue> = Vec::new();

    // ---- NODE_ENV / LOG_LEVEL ------------------------------------------
    let node_env = match get(raw, "NODE_ENV") {
        None => NodeEnv::Development,
        Some(s) => match s {
            "development" => NodeEnv::Development,
            "test" => NodeEnv::Test,
            "production" => NodeEnv::Production,
            _ => {
                push_enum_issue(&mut issues, "NODE_ENV", &["development", "test", "production"]);
                NodeEnv::Development
            }
        },
    };
    let log_level = match get(raw, "LOG_LEVEL") {
        None => LogLevel::Info,
        Some(s) => s.parse().unwrap_or_else(|_| {
            push_enum_issue(
                &mut issues,
                "LOG_LEVEL",
                &["debug", "info", "warn", "error", "silent"],
            );
            LogLevel::Info
        }),
    };

    // ---- OpenTelemetry --------------------------------------------------
    let otel_sdk_disabled = get(raw, "OTEL_SDK_DISABLED")
        .map(|s| v::boolish(s, "OTEL_SDK_DISABLED", &mut issues))
        .unwrap_or(false);
    let otel_service_name = v::optional_non_empty_string(
        get(raw, "OTEL_SERVICE_NAME"),
        "OTEL_SERVICE_NAME",
        &mut issues,
    );
    let otel_service_version = match get(raw, "OTEL_SERVICE_VERSION") {
        None => "0.0.0".to_owned(),
        Some("") => {
            issues.push(FieldIssue {
                path: "OTEL_SERVICE_VERSION".to_owned(),
                message: "must contain at least 1 character(s)".to_owned(),
            });
            String::new()
        }
        Some(s) => s.to_owned(),
    };
    let otel_resource_attributes = v::plain_string(get(raw, "OTEL_RESOURCE_ATTRIBUTES"), "");
    let otel_endpoint = v::optional_http_url(
        get(raw, "OTEL_EXPORTER_OTLP_ENDPOINT").unwrap_or(""),
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        &mut issues,
    );
    let otel_traces = v::optional_http_url(
        get(raw, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").unwrap_or(""),
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        &mut issues,
    );
    let otel_metrics = v::optional_http_url(
        get(raw, "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").unwrap_or(""),
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        &mut issues,
    );
    let otel_logs = v::optional_http_url(
        get(raw, "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT").unwrap_or(""),
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        &mut issues,
    );
    let otel_headers = v::plain_string(get(raw, "OTEL_EXPORTER_OTLP_HEADERS"), "");
    let otel_metric_export_interval_ms = v::positive_int(
        get(raw, "OTEL_METRIC_EXPORT_INTERVAL_MS"),
        60_000,
        "OTEL_METRIC_EXPORT_INTERVAL_MS",
        &mut issues,
    );

    // ---- API server -----------------------------------------------------
    let api_port_raw = v::positive_int(get(raw, "API_PORT"), 3000, "API_PORT", &mut issues);
    let api_port = u16::try_from(api_port_raw).unwrap_or_else(|_| {
        issues.push(FieldIssue {
            path: "API_PORT".to_owned(),
            message: "must be within 1-65535".to_owned(),
        });
        3000
    });
    let api_host = v::plain_string(get(raw, "API_HOST"), "0.0.0.0");
    let app_public_url = v::absolute_url(
        get(raw, "APP_PUBLIC_URL").unwrap_or("http://localhost:3000"),
        "APP_PUBLIC_URL",
        &mut issues,
    );
    let trusted_origins = v::origin_list(
        get(raw, "API_TRUSTED_ORIGINS").unwrap_or(""),
        "API_TRUSTED_ORIGINS",
        &mut issues,
    );
    let trusted_proxies = v::ip_or_cidr_list(
        get(raw, "API_TRUSTED_PROXIES").unwrap_or(""),
        "API_TRUSTED_PROXIES",
        &mut issues,
    );

    // ---- Registry limits / URLs -----------------------------------------
    let registry_max_upload_bytes = v::positive_int(
        get(raw, "REGISTRY_MAX_UPLOAD_BYTES"),
        100 * 1024 * 1024,
        "REGISTRY_MAX_UPLOAD_BYTES",
        &mut issues,
    );
    let registry_max_staged_upload_bytes = v::positive_int(
        get(raw, "REGISTRY_MAX_STAGED_UPLOAD_BYTES"),
        100 * 1024 * 1024,
        "REGISTRY_MAX_STAGED_UPLOAD_BYTES",
        &mut issues,
    );
    let registry_max_inflight_upload_bytes = v::positive_int(
        get(raw, "REGISTRY_MAX_INFLIGHT_UPLOAD_BYTES"),
        256 * 1024 * 1024,
        "REGISTRY_MAX_INFLIGHT_UPLOAD_BYTES",
        &mut issues,
    );
    let registry_max_virtual_members = v::positive_int(
        get(raw, "REGISTRY_MAX_VIRTUAL_MEMBERS"),
        32,
        "REGISTRY_MAX_VIRTUAL_MEMBERS",
        &mut issues,
    );
    let registry_virtual_member_concurrency = v::positive_int(
        get(raw, "REGISTRY_VIRTUAL_MEMBER_CONCURRENCY"),
        8,
        "REGISTRY_VIRTUAL_MEMBER_CONCURRENCY",
        &mut issues,
    );
    let registry_public_url = v::absolute_url(
        get(raw, "REGISTRY_PUBLIC_URL").unwrap_or("http://localhost:3000"),
        "REGISTRY_PUBLIC_URL",
        &mut issues,
    );
    let allow_private_upstreams = get(raw, "REGISTRY_ALLOW_PRIVATE_UPSTREAMS")
        .map(|s| v::boolish(s, "REGISTRY_ALLOW_PRIVATE_UPSTREAMS", &mut issues))
        .unwrap_or(false);

    // ---- Postgres --------------------------------------------------------
    let database_url = match get(raw, "DATABASE_URL") {
        None => "postgres://hootifactory:hootifactory@localhost:5432/hootifactory".to_owned(),
        Some(url) => {
            let ok = crate::url::parse_url(url)
                .map(|p| matches!(p.scheme.as_str(), "postgres" | "postgresql"))
                .unwrap_or(false);
            if !ok {
                issues.push(FieldIssue {
                    path: "DATABASE_URL".to_owned(),
                    message: "must be a postgres:// connection URL".to_owned(),
                });
            }
            url.to_owned()
        }
    };
    let db_pool_max_raw =
        v::positive_int(get(raw, "DATABASE_POOL_MAX"), 20, "DATABASE_POOL_MAX", &mut issues);
    let db_pool_max = u32::try_from(db_pool_max_raw).unwrap_or(20);
    let db_idle_timeout = v::positive_int(
        get(raw, "DATABASE_POOL_IDLE_TIMEOUT_SECONDS"),
        30,
        "DATABASE_POOL_IDLE_TIMEOUT_SECONDS",
        &mut issues,
    );
    let db_max_lifetime = v::positive_int(
        get(raw, "DATABASE_POOL_MAX_LIFETIME_SECONDS"),
        30 * 60,
        "DATABASE_POOL_MAX_LIFETIME_SECONDS",
        &mut issues,
    );
    let db_connection_timeout = v::positive_int(
        get(raw, "DATABASE_POOL_CONNECTION_TIMEOUT_SECONDS"),
        10,
        "DATABASE_POOL_CONNECTION_TIMEOUT_SECONDS",
        &mut issues,
    );
    let db_statement_timeout_ms = v::positive_int(
        get(raw, "DATABASE_STATEMENT_TIMEOUT_MS"),
        30_000,
        "DATABASE_STATEMENT_TIMEOUT_MS",
        &mut issues,
    ) as i64;
    let db_idle_in_txn_timeout_ms = v::positive_int(
        get(raw, "DATABASE_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS"),
        30_000,
        "DATABASE_IDLE_IN_TRANSACTION_SESSION_TIMEOUT_MS",
        &mut issues,
    ) as i64;

    // ---- Object storage ---------------------------------------------------
    let s3_endpoint = v::absolute_url(
        get(raw, "S3_ENDPOINT").unwrap_or("http://localhost:9000"),
        "S3_ENDPOINT",
        &mut issues,
    );
    let s3_public_endpoint = v::optional_http_url(
        get(raw, "S3_PUBLIC_ENDPOINT").unwrap_or(""),
        "S3_PUBLIC_ENDPOINT",
        &mut issues,
    );
    let s3_region = v::plain_string(get(raw, "S3_REGION"), "us-east-1");
    let s3_bucket = v::plain_string(get(raw, "S3_BUCKET"), "hootifactory");
    let s3_access_key_id = v::plain_string(get(raw, "S3_ACCESS_KEY_ID"), "hootifactory");
    let s3_secret_access_key = v::plain_string(get(raw, "S3_SECRET_ACCESS_KEY"), "hootifactory");
    let s3_force_path_style = get(raw, "S3_FORCE_PATH_STYLE")
        .map(|s| v::boolish(s, "S3_FORCE_PATH_STYLE", &mut issues))
        .unwrap_or(true);

    // ---- Auth --------------------------------------------------------------
    let session_secret = match get(raw, "SESSION_SECRET") {
        None => "dev-session-secret-change-me-please-32chars".to_owned(),
        Some(s) if s.chars().count() >= 16 => s.to_owned(),
        Some(_) => {
            issues.push(FieldIssue {
                path: "SESSION_SECRET".to_owned(),
                message: "must contain at least 16 characters".to_owned(),
            });
            String::new()
        }
    };
    let allow_registration_opt = get(raw, "AUTH_ALLOW_REGISTRATION")
        .map(|s| v::boolish(s, "AUTH_ALLOW_REGISTRATION", &mut issues));
    let breached_password_check = get(raw, "AUTH_BREACHED_PASSWORD_CHECK")
        .map(|s| v::boolish(s, "AUTH_BREACHED_PASSWORD_CHECK", &mut issues))
        .unwrap_or(false);
    let allow_org_creation_opt = get(raw, "AUTH_ALLOW_ORG_CREATION")
        .map(|s| v::boolish(s, "AUTH_ALLOW_ORG_CREATION", &mut issues));
    let system_admin_user_ids = v::uuid_list(
        get(raw, "AUTH_SYSTEM_ADMIN_USER_IDS").unwrap_or(""),
        "AUTH_SYSTEM_ADMIN_USER_IDS",
        &mut issues,
    );
    let login_max_attempts = v::positive_int(
        get(raw, "AUTH_LOGIN_MAX_ATTEMPTS"),
        5,
        "AUTH_LOGIN_MAX_ATTEMPTS",
        &mut issues,
    );
    let login_window_seconds = v::positive_int(
        get(raw, "AUTH_LOGIN_WINDOW_SECONDS"),
        60,
        "AUTH_LOGIN_WINDOW_SECONDS",
        &mut issues,
    );
    let throttle_max_buckets = v::positive_int(
        get(raw, "AUTH_THROTTLE_MAX_BUCKETS"),
        10_000,
        "AUTH_THROTTLE_MAX_BUCKETS",
        &mut issues,
    );
    let throttle_sweep_interval_seconds = v::positive_int(
        get(raw, "AUTH_THROTTLE_SWEEP_INTERVAL_SECONDS"),
        5 * 60,
        "AUTH_THROTTLE_SWEEP_INTERVAL_SECONDS",
        &mut issues,
    );
    let registration_max_attempts = v::positive_int(
        get(raw, "AUTH_REGISTRATION_MAX_ATTEMPTS"),
        3,
        "AUTH_REGISTRATION_MAX_ATTEMPTS",
        &mut issues,
    );
    let registration_window_seconds = v::positive_int(
        get(raw, "AUTH_REGISTRATION_WINDOW_SECONDS"),
        5 * 60,
        "AUTH_REGISTRATION_WINDOW_SECONDS",
        &mut issues,
    );
    let password_reset_ttl_seconds = v::positive_int(
        get(raw, "AUTH_PASSWORD_RESET_TTL_SECONDS"),
        30 * 60,
        "AUTH_PASSWORD_RESET_TTL_SECONDS",
        &mut issues,
    );
    let password_reset_max_attempts = v::positive_int(
        get(raw, "AUTH_PASSWORD_RESET_MAX_ATTEMPTS"),
        3,
        "AUTH_PASSWORD_RESET_MAX_ATTEMPTS",
        &mut issues,
    );
    let password_reset_window_seconds = v::positive_int(
        get(raw, "AUTH_PASSWORD_RESET_WINDOW_SECONDS"),
        5 * 60,
        "AUTH_PASSWORD_RESET_WINDOW_SECONDS",
        &mut issues,
    );
    let oidc_link_ttl_seconds = v::positive_int(
        get(raw, "AUTH_OIDC_LINK_TTL_SECONDS"),
        15 * 60,
        "AUTH_OIDC_LINK_TTL_SECONDS",
        &mut issues,
    );

    // ---- OIDC ----------------------------------------------------------------
    let oidc_enabled = get(raw, "AUTH_OIDC_ENABLED")
        .map(|s| v::boolish(s, "AUTH_OIDC_ENABLED", &mut issues))
        .unwrap_or(false);
    let oidc_name = match get(raw, "AUTH_OIDC_NAME") {
        None => "Single Sign-On".to_owned(),
        Some(s) => {
            let trimmed = s.trim();
            let len = trimmed.chars().count();
            if trimmed.is_empty() || len > 128 {
                issues.push(FieldIssue {
                    path: "AUTH_OIDC_NAME".to_owned(),
                    message: if len > 128 {
                        "must contain at most 128 character(s)".to_owned()
                    } else {
                        "must contain at least 1 character(s)".to_owned()
                    },
                });
            }
            trimmed.to_owned()
        }
    };
    let oidc_issuer = v::optional_http_url(
        get(raw, "AUTH_OIDC_ISSUER").unwrap_or(""),
        "AUTH_OIDC_ISSUER",
        &mut issues,
    );
    let oidc_client_id = v::optional_non_empty_string(
        get(raw, "AUTH_OIDC_CLIENT_ID"),
        "AUTH_OIDC_CLIENT_ID",
        &mut issues,
    );
    let oidc_client_secret = v::optional_non_empty_string(
        get(raw, "AUTH_OIDC_CLIENT_SECRET"),
        "AUTH_OIDC_CLIENT_SECRET",
        &mut issues,
    );
    let oidc_scopes = v::oidc_scopes(
        get(raw, "AUTH_OIDC_SCOPES").unwrap_or("openid profile email groups"),
        "AUTH_OIDC_SCOPES",
        &mut issues,
    );
    let oidc_group_claim = v::trimmed_string(
        get(raw, "AUTH_OIDC_GROUP_CLAIM"),
        "groups",
        "AUTH_OIDC_GROUP_CLAIM",
        &mut issues,
    );
    let oidc_email_claim = v::trimmed_string(
        get(raw, "AUTH_OIDC_EMAIL_CLAIM"),
        "email",
        "AUTH_OIDC_EMAIL_CLAIM",
        &mut issues,
    );
    let oidc_username_claim = v::trimmed_string(
        get(raw, "AUTH_OIDC_USERNAME_CLAIM"),
        "preferred_username",
        "AUTH_OIDC_USERNAME_CLAIM",
        &mut issues,
    );
    let oidc_group_mappings = crate::mappings::parse_group_mappings(
        get(raw, "AUTH_OIDC_GROUP_MAPPINGS").unwrap_or("{}"),
        "AUTH_OIDC_GROUP_MAPPINGS",
        &mut issues,
    );

    // ---- Registry JWT keys (pairing checked below) -----------------------------
    let jwt_private_key = v::optional_plain_string(get(raw, "REGISTRY_JWT_PRIVATE_KEY"));
    let jwt_public_key = v::optional_plain_string(get(raw, "REGISTRY_JWT_PUBLIC_KEY"));
    let registry_jwt_ttl =
        v::positive_int(get(raw, "REGISTRY_JWT_TTL"), 300, "REGISTRY_JWT_TTL", &mut issues);

    // ---- Email ------------------------------------------------------------------
    let email_enabled = get(raw, "EMAIL_ENABLED")
        .map(|s| v::boolish(s, "EMAIL_ENABLED", &mut issues))
        .unwrap_or(false);
    let email_from = v::trimmed_string(
        get(raw, "EMAIL_FROM"),
        "Hootifactory <noreply@localhost>",
        "EMAIL_FROM",
        &mut issues,
    );
    let email_smtp_host =
        v::optional_non_empty_string(get(raw, "EMAIL_SMTP_HOST"), "EMAIL_SMTP_HOST", &mut issues);
    let smtp_port_raw =
        v::positive_int(get(raw, "EMAIL_SMTP_PORT"), 1025, "EMAIL_SMTP_PORT", &mut issues);
    let email_smtp_port = u16::try_from(smtp_port_raw).unwrap_or_else(|_| {
        issues.push(FieldIssue {
            path: "EMAIL_SMTP_PORT".to_owned(),
            message: "must be within 1-65535".to_owned(),
        });
        1025
    });
    let email_smtp_secure = get(raw, "EMAIL_SMTP_SECURE")
        .map(|s| v::boolish(s, "EMAIL_SMTP_SECURE", &mut issues))
        .unwrap_or(false);
    let smtp_require_tls_explicit = get(raw, "EMAIL_SMTP_REQUIRE_TLS")
        .map(|s| v::boolish(s, "EMAIL_SMTP_REQUIRE_TLS", &mut issues));
    let email_smtp_user =
        v::optional_non_empty_string(get(raw, "EMAIL_SMTP_USER"), "EMAIL_SMTP_USER", &mut issues);
    let email_smtp_password = v::optional_non_empty_string(
        get(raw, "EMAIL_SMTP_PASSWORD"),
        "EMAIL_SMTP_PASSWORD",
        &mut issues,
    );

    // ---- Plugin allowlists -------------------------------------------------------
    let plugin_registries = v::plugin_allowlist(get(raw, "REGISTRY_PLUGINS"));
    let plugin_scanners = v::plugin_allowlist(get(raw, "SCANNERS"));

    // ---- Scanning ------------------------------------------------------------------
    let scanner_enabled = get(raw, "SCANNER_ENABLED")
        .map(|s| v::boolish(s, "SCANNER_ENABLED", &mut issues))
        .unwrap_or(false);
    let scanner_timeout_ms =
        v::positive_int(get(raw, "SCANNER_TIMEOUT_MS"), 120_000, "SCANNER_TIMEOUT_MS", &mut issues);
    let scanner_max_output_bytes = v::positive_int(
        get(raw, "SCANNER_MAX_OUTPUT_BYTES"),
        32 * 1024 * 1024,
        "SCANNER_MAX_OUTPUT_BYTES",
        &mut issues,
    );
    let scanner_cli_runtime = match get(raw, "SCANNER_CLI_RUNTIME") {
        None => ScannerCliRuntime::Docker,
        Some(s) => s.parse().unwrap_or_else(|_| {
            push_enum_issue(
                &mut issues,
                "SCANNER_CLI_RUNTIME",
                &["auto", "docker", "host", "disabled"],
            );
            ScannerCliRuntime::Docker
        }),
    };
    let scanner_docker_command = v::plain_string(get(raw, "SCANNER_DOCKER_COMMAND"), "docker");
    let scanner_docker_memory = v::docker_size(
        get(raw, "SCANNER_DOCKER_MEMORY").unwrap_or("1g"),
        "SCANNER_DOCKER_MEMORY",
        &mut issues,
    );
    let scanner_docker_cpus = v::docker_cpus(
        get(raw, "SCANNER_DOCKER_CPUS").unwrap_or("2"),
        "SCANNER_DOCKER_CPUS",
        &mut issues,
    );
    let scanner_docker_pids_limit = v::positive_int(
        get(raw, "SCANNER_DOCKER_PIDS_LIMIT"),
        512,
        "SCANNER_DOCKER_PIDS_LIMIT",
        &mut issues,
    );
    let scanner_docker_storage_size = v::optional_docker_size(
        get(raw, "SCANNER_DOCKER_STORAGE_SIZE").unwrap_or(""),
        "SCANNER_DOCKER_STORAGE_SIZE",
        &mut issues,
    );
    let scanner_scratch_dir = v::plain_string(get(raw, "SCAN_SCRATCH_DIR"), "./scratch");
    let scan_max_bytes = v::positive_int(
        get(raw, "SCAN_MAX_BYTES"),
        100 * 1024 * 1024,
        "SCAN_MAX_BYTES",
        &mut issues,
    );

    // ---- Queue / workers ------------------------------------------------------------
    let pg_boss_pool_max =
        v::positive_int(get(raw, "PG_BOSS_POOL_MAX"), 5, "PG_BOSS_POOL_MAX", &mut issues);
    let worker_port = match get(raw, "WORKER_PORT") {
        // preprocess: blank → unset; else coerced positive int.
        Some(s) if s.trim().is_empty() => None,
        Some(s) => {
            let n = v::positive_int(Some(s), 0, "WORKER_PORT", &mut issues);
            match u16::try_from(n) {
                Ok(p) if n > 0 => Some(p),
                _ => {
                    issues.push(FieldIssue {
                        path: "WORKER_PORT".to_owned(),
                        message: "must be a positive integer within 1-65535".to_owned(),
                    });
                    None
                }
            }
        }
        None => None,
    };
    let scan_worker_batch_size = v::positive_int(
        get(raw, "SCAN_WORKER_BATCH_SIZE"),
        16,
        "SCAN_WORKER_BATCH_SIZE",
        &mut issues,
    );
    let scan_worker_concurrency = v::positive_int(
        get(raw, "SCAN_WORKER_CONCURRENCY"),
        4,
        "SCAN_WORKER_CONCURRENCY",
        &mut issues,
    );
    let scan_worker_poll_interval_seconds = v::seconds_with_min(
        get(raw, "SCAN_WORKER_POLL_INTERVAL_SECONDS"),
        0.5,
        0.5,
        "SCAN_WORKER_POLL_INTERVAL_SECONDS",
        &mut issues,
    );
    let scan_worker_max_attempts = v::positive_int(
        get(raw, "SCAN_WORKER_MAX_ATTEMPTS"),
        5,
        "SCAN_WORKER_MAX_ATTEMPTS",
        &mut issues,
    );
    let upload_reaper_interval_seconds = v::positive_int(
        get(raw, "UPLOAD_REAPER_INTERVAL_SECONDS"),
        300,
        "UPLOAD_REAPER_INTERVAL_SECONDS",
        &mut issues,
    );
    let upload_reaper_batch_size = v::positive_int(
        get(raw, "UPLOAD_REAPER_BATCH_SIZE"),
        100,
        "UPLOAD_REAPER_BATCH_SIZE",
        &mut issues,
    );
    let blob_gc_interval_seconds = v::positive_int(
        get(raw, "BLOB_GC_INTERVAL_SECONDS"),
        300,
        "BLOB_GC_INTERVAL_SECONDS",
        &mut issues,
    );
    let blob_gc_batch_size =
        v::positive_int(get(raw, "BLOB_GC_BATCH_SIZE"), 100, "BLOB_GC_BATCH_SIZE", &mut issues);
    let blob_gc_grace_seconds = v::non_negative_int(
        get(raw, "BLOB_GC_GRACE_SECONDS"),
        60,
        "BLOB_GC_GRACE_SECONDS",
        &mut issues,
    );
    let scan_reclaim_interval_seconds = v::positive_int(
        get(raw, "SCAN_RECLAIM_INTERVAL_SECONDS"),
        300,
        "SCAN_RECLAIM_INTERVAL_SECONDS",
        &mut issues,
    );
    let scan_reclaim_timeout_seconds = v::int_with_min(
        get(raw, "SCAN_RECLAIM_TIMEOUT_SECONDS"),
        60,
        900,
        "SCAN_RECLAIM_TIMEOUT_SECONDS",
        &mut issues,
    );
    let retention_apply_interval_seconds = v::positive_int(
        get(raw, "RETENTION_APPLY_INTERVAL_SECONDS"),
        3600,
        "RETENTION_APPLY_INTERVAL_SECONDS",
        &mut issues,
    );
    let retention_apply_batch_size = v::positive_int(
        get(raw, "RETENTION_APPLY_BATCH_SIZE"),
        100,
        "RETENTION_APPLY_BATCH_SIZE",
        &mut issues,
    );
    let mail_worker_batch_size = v::positive_int(
        get(raw, "MAIL_WORKER_BATCH_SIZE"),
        8,
        "MAIL_WORKER_BATCH_SIZE",
        &mut issues,
    );
    let mail_worker_poll_interval_seconds = v::seconds_with_min(
        get(raw, "MAIL_WORKER_POLL_INTERVAL_SECONDS"),
        0.5,
        0.5,
        "MAIL_WORKER_POLL_INTERVAL_SECONDS",
        &mut issues,
    );

    // ---- Web ---------------------------------------------------------------------------
    let web_dist = v::optional_plain_string(get(raw, "WEB_DIST"));

    // ===========================================================================
    // superRefine — exact order from schema.ts.
    // ===========================================================================
    if node_env == NodeEnv::Production {
        if is_dev_default_session_secret(&session_secret) {
            issues.push(FieldIssue {
                path: "SESSION_SECRET".to_owned(),
                message: "SESSION_SECRET must be overridden in production (it still holds the dev default)"
                    .to_owned(),
            });
        }
        for (field, value) in [
            ("S3_ACCESS_KEY_ID", s3_access_key_id.as_str()),
            ("S3_SECRET_ACCESS_KEY", s3_secret_access_key.as_str()),
        ] {
            if value == "hootifactory" {
                issues.push(FieldIssue {
                    path: field.to_owned(),
                    message: format!(
                        "{field} must be overridden in production (it still holds the dev default)"
                    ),
                });
            }
        }
        if database_url_uses_dev_default_credentials(&database_url) {
            issues.push(FieldIssue {
                path: "DATABASE_URL".to_owned(),
                message:
                    "DATABASE_URL must not use the dev-default database username or password in production"
                        .to_owned(),
            });
        }
    }
    // JWT keypair must be set together ("", like JS falsy, counts as unset),
    // and is mandatory in production.
    let has_priv = jwt_private_key.as_deref().is_some_and(|k| !k.is_empty());
    let has_pub = jwt_public_key.as_deref().is_some_and(|k| !k.is_empty());
    if has_priv != has_pub {
        issues.push(FieldIssue {
            path: if has_priv { "REGISTRY_JWT_PUBLIC_KEY" } else { "REGISTRY_JWT_PRIVATE_KEY" }
                .to_owned(),
            message: "REGISTRY_JWT_PRIVATE_KEY and REGISTRY_JWT_PUBLIC_KEY must be set together"
                .to_owned(),
        });
    }
    if node_env == NodeEnv::Production && (!has_priv || !has_pub) {
        issues.push(FieldIssue {
            path: "REGISTRY_JWT_PRIVATE_KEY".to_owned(),
            message:
                "REGISTRY_JWT_PRIVATE_KEY and REGISTRY_JWT_PUBLIC_KEY are required when NODE_ENV=production"
                    .to_owned(),
        });
    }
    if node_env == NodeEnv::Production && allow_private_upstreams {
        issues.push(FieldIssue {
            path: "REGISTRY_ALLOW_PRIVATE_UPSTREAMS".to_owned(),
            message: "REGISTRY_ALLOW_PRIVATE_UPSTREAMS cannot be enabled in production".to_owned(),
        });
    }
    if node_env == NodeEnv::Production
        && matches!(scanner_cli_runtime, ScannerCliRuntime::Host | ScannerCliRuntime::Auto)
    {
        issues.push(FieldIssue {
            path: "SCANNER_CLI_RUNTIME".to_owned(),
            message: "SCANNER_CLI_RUNTIME must be docker or disabled in production; host and auto can run scanners without Docker isolation"
                .to_owned(),
        });
    }
    if oidc_enabled {
        for (field, value) in [
            ("AUTH_OIDC_ISSUER", oidc_issuer.as_ref()),
            ("AUTH_OIDC_CLIENT_ID", oidc_client_id.as_ref()),
            ("AUTH_OIDC_CLIENT_SECRET", oidc_client_secret.as_ref()),
        ] {
            if value.is_none() {
                issues.push(FieldIssue {
                    path: field.to_owned(),
                    message: format!("{field} is required when AUTH_OIDC_ENABLED=true"),
                });
            }
        }
        if oidc_group_mappings.is_empty() {
            issues.push(FieldIssue {
                path: "AUTH_OIDC_GROUP_MAPPINGS".to_owned(),
                message:
                    "AUTH_OIDC_GROUP_MAPPINGS must map at least one group when OIDC is enabled"
                        .to_owned(),
            });
        }
        if node_env == NodeEnv::Production
            && oidc_issuer.as_deref().is_some_and(|i| i.starts_with("http://"))
        {
            issues.push(FieldIssue {
                path: "AUTH_OIDC_ISSUER".to_owned(),
                message: "AUTH_OIDC_ISSUER must use https in production".to_owned(),
            });
        }
    }
    if email_enabled && email_smtp_host.is_none() {
        issues.push(FieldIssue {
            path: "EMAIL_SMTP_HOST".to_owned(),
            message: "EMAIL_SMTP_HOST is required when EMAIL_ENABLED=true".to_owned(),
        });
    }
    if node_env == NodeEnv::Production
        && email_enabled
        && (email_smtp_user.is_some() || email_smtp_password.is_some())
        && !email_smtp_secure
        && smtp_require_tls_explicit == Some(false)
    {
        issues.push(FieldIssue {
            path: "EMAIL_SMTP_REQUIRE_TLS".to_owned(),
            message: "EMAIL_SMTP_REQUIRE_TLS cannot be false with SMTP auth in production"
                .to_owned(),
        });
    }

    if !issues.is_empty() {
        return Err(ConfigError::new(issues));
    }

    // ---- transform: resolve optional booleans ---------------------------------
    let allow_registration = allow_registration_opt.unwrap_or(node_env != NodeEnv::Production);
    let allow_org_creation = allow_org_creation_opt.unwrap_or(node_env != NodeEnv::Production);
    let smtp_require_tls = smtp_require_tls_explicit.unwrap_or({
        (email_smtp_user.is_some() || email_smtp_password.is_some()) && !email_smtp_secure
    });

    Ok(Env {
        node_env,
        log_level,
        otel: OtelConfig {
            sdk_disabled: otel_sdk_disabled,
            service_name: otel_service_name,
            service_version: otel_service_version,
            resource_attributes: otel_resource_attributes,
            otlp_endpoint: otel_endpoint,
            otlp_traces_endpoint: otel_traces,
            otlp_metrics_endpoint: otel_metrics,
            otlp_logs_endpoint: otel_logs,
            headers: otel_headers,
            metric_export_interval_ms: otel_metric_export_interval_ms,
        },
        api: ApiConfig {
            port: api_port,
            host: api_host,
            app_public_url,
            trusted_origins,
            trusted_proxies,
        },
        registry: RegistryConfig {
            max_upload_bytes: registry_max_upload_bytes,
            max_staged_upload_bytes: registry_max_staged_upload_bytes,
            max_inflight_upload_bytes: registry_max_inflight_upload_bytes,
            max_virtual_members: registry_max_virtual_members,
            virtual_member_concurrency: registry_virtual_member_concurrency,
            public_url: registry_public_url,
            allow_private_upstreams,
            jwt_private_key,
            jwt_public_key,
            jwt_ttl_seconds: registry_jwt_ttl,
        },
        db: DatabaseConfig {
            url: database_url,
            pool_max: db_pool_max,
            idle_timeout_seconds: db_idle_timeout,
            max_lifetime_seconds: db_max_lifetime,
            connection_timeout_seconds: db_connection_timeout,
            statement_timeout_ms: db_statement_timeout_ms,
            idle_in_transaction_session_timeout_ms: db_idle_in_txn_timeout_ms,
        },
        s3: S3Config {
            endpoint: s3_endpoint,
            public_endpoint: s3_public_endpoint,
            region: s3_region,
            bucket: s3_bucket,
            access_key_id: s3_access_key_id,
            secret_access_key: s3_secret_access_key,
            force_path_style: s3_force_path_style,
        },
        auth: AuthConfig {
            session_secret,
            allow_registration,
            breached_password_check,
            allow_org_creation,
            system_admin_user_ids,
            login_max_attempts,
            login_window_seconds,
            throttle_max_buckets,
            throttle_sweep_interval_seconds,
            registration_max_attempts,
            registration_window_seconds,
            password_reset_ttl_seconds,
            password_reset_max_attempts,
            password_reset_window_seconds,
            oidc_link_ttl_seconds,
        },
        oidc: OidcConfig {
            enabled: oidc_enabled,
            name: oidc_name,
            issuer: oidc_issuer,
            client_id: oidc_client_id,
            client_secret: oidc_client_secret,
            scopes: oidc_scopes,
            group_claim: oidc_group_claim,
            email_claim: oidc_email_claim,
            username_claim: oidc_username_claim,
            group_mappings: oidc_group_mappings,
        },
        email: EmailConfig {
            enabled: email_enabled,
            from: email_from,
            smtp_host: email_smtp_host,
            smtp_port: email_smtp_port,
            smtp_secure: email_smtp_secure,
            smtp_require_tls,
            smtp_user: email_smtp_user,
            smtp_password: email_smtp_password,
        },
        plugins: PluginAllowlists { registries: plugin_registries, scanners: plugin_scanners },
        scanner: ScannerConfig {
            enabled: scanner_enabled,
            timeout_ms: scanner_timeout_ms,
            max_output_bytes: scanner_max_output_bytes,
            cli_runtime: scanner_cli_runtime,
            docker_command: scanner_docker_command,
            docker_memory: scanner_docker_memory,
            docker_cpus: scanner_docker_cpus,
            docker_pids_limit: scanner_docker_pids_limit,
            docker_storage_size: scanner_docker_storage_size,
            scratch_dir: scanner_scratch_dir,
            max_bytes: scan_max_bytes,
        },
        queue: QueueConfig { pg_boss_pool_max },
        workers: WorkersConfig {
            worker_port,
            scan_worker_batch_size,
            scan_worker_concurrency,
            scan_worker_poll_interval_seconds,
            scan_worker_max_attempts,
            upload_reaper_interval_seconds,
            upload_reaper_batch_size,
            blob_gc_interval_seconds,
            blob_gc_batch_size,
            blob_gc_grace_seconds,
            scan_reclaim_interval_seconds,
            scan_reclaim_timeout_seconds,
            retention_apply_interval_seconds,
            retention_apply_batch_size,
            mail_worker_batch_size,
            mail_worker_poll_interval_seconds,
        },
        web: WebConfig { dist: web_dist },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type Pair = (&'static str, &'static str);

    fn load(pairs: &[Pair]) -> Result<Env, ConfigError> {
        Env::load_from(pairs.iter().copied())
    }

    /// Rendered error for sources expected to fail.
    fn err_text(pairs: &[Pair]) -> String {
        match load(pairs) {
            Ok(_) => "expected validation failure".to_owned(),
            Err(err) => err.to_string(),
        }
    }

    const PROD_BASE: &[Pair] = &[
        ("NODE_ENV", "production"),
        ("SESSION_SECRET", "prod-session-secret-with-enough-entropy"),
        ("S3_ACCESS_KEY_ID", "prod-access-key"),
        ("S3_SECRET_ACCESS_KEY", "prod-secret-key"),
        ("REGISTRY_JWT_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"),
        ("REGISTRY_JWT_PUBLIC_KEY", "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----"),
    ];

    fn prod_source() -> Vec<Pair> {
        let mut v = PROD_BASE.to_vec();
        v.push(("DATABASE_URL", "postgres://prod_user:prod_password@localhost:5432/hootifactory"));
        v
    }

    fn prod_with(extra: &[Pair]) -> Vec<Pair> {
        let mut v = prod_source();
        v.extend_from_slice(extra);
        v
    }

    #[test]
    fn development_defaults_mirror_the_ts_schema() -> Result<(), Box<dyn std::error::Error>> {
        // Port of index.test.ts "development and test allow self-service creation".
        let env = load(&[("NODE_ENV", "development")])?;
        assert!(env.auth.allow_registration);
        assert!(env.auth.allow_org_creation);
        assert_eq!(env.api.trusted_origins, Vec::<String>::new());
        assert_eq!(env.api.trusted_proxies, Vec::<String>::new());
        assert_eq!(env.auth.login_max_attempts, 5);
        assert_eq!(env.auth.login_window_seconds, 60);
        assert_eq!(env.auth.throttle_max_buckets, 10_000);
        assert_eq!(env.auth.throttle_sweep_interval_seconds, 300);
        assert_eq!(env.auth.registration_max_attempts, 3);
        assert_eq!(env.auth.registration_window_seconds, 300);
        assert_eq!(env.auth.password_reset_ttl_seconds, 1_800);
        assert_eq!(env.auth.oidc_link_ttl_seconds, 900);
        assert!(!env.email.enabled);
        assert_eq!(env.db.pool_max, 20);
        assert_eq!(env.db.idle_timeout_seconds, 30);
        assert_eq!(env.db.max_lifetime_seconds, 1_800);
        assert_eq!(env.db.connection_timeout_seconds, 10);
        assert_eq!(env.db.statement_timeout_ms, 30_000);
        assert_eq!(env.db.idle_in_transaction_session_timeout_ms, 30_000);
        assert_eq!(env.queue.pg_boss_pool_max, 5);
        assert_eq!(env.registry.max_upload_bytes, 104_857_600);
        assert_eq!(env.registry.max_staged_upload_bytes, 104_857_600);
        assert_eq!(env.registry.max_inflight_upload_bytes, 268_435_456);
        assert_eq!(env.registry.max_virtual_members, 32);
        assert_eq!(env.registry.virtual_member_concurrency, 8);
        assert!(!env.registry.allow_private_upstreams);
        assert_eq!(env.s3.public_endpoint, None);
        assert_eq!(env.scanner.max_bytes, 104_857_600);
        assert_eq!(env.scanner.cli_runtime, ScannerCliRuntime::Docker);
        assert_eq!(env.scanner.docker_memory, "1g");
        assert_eq!(env.scanner.docker_cpus, "2");
        assert_eq!(env.scanner.docker_pids_limit, 512);
        assert_eq!(env.plugins.registries, None);
        assert_eq!(env.plugins.scanners, None);
        assert!(!env.otel.sdk_disabled);
        assert_eq!(env.otel.service_version, "0.0.0");
        assert_eq!(env.otel.metric_export_interval_ms, 60_000);
        assert!(load(&[("NODE_ENV", "test")])?.auth.allow_registration);
        assert!(load(&[("NODE_ENV", "test")])?.auth.allow_org_creation);
        assert!(!env.is_production());
        assert!(!env.is_test());
        Ok(())
    }

    #[test]
    fn production_disables_self_service_by_default_and_allows_opt_in()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = load(&prod_source())?;
        assert!(!env.auth.allow_registration);
        assert!(!env.auth.allow_org_creation);
        let env = load(&prod_with(&[
            ("AUTH_ALLOW_REGISTRATION", "true"),
            ("AUTH_ALLOW_ORG_CREATION", "true"),
        ]))?;
        assert!(env.auth.allow_registration);
        assert!(env.auth.allow_org_creation);
        Ok(())
    }

    #[test]
    fn production_rejects_dev_default_database_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let text = err_text(PROD_BASE);
        assert!(
            text.contains("DATABASE_URL must not use the dev-default database username or password in production"),
            "{text}"
        );
        for url in [
            "postgres://hootifactory:prod_password@db:5432/hootifactory",
            "postgres://prod_user:hootifactory@db:5432/hootifactory",
        ] {
            let text = err_text(&prod_with(&[("DATABASE_URL", url)]));
            assert!(text.contains("dev-default database username or password"), "{text}");
        }
        // Non-dev credentials and postgresql:// pass.
        let env = load(&prod_with(&[("DATABASE_URL", "postgresql://alice:s3cret@db:5432/x")]))?;
        assert!(env.db.url.starts_with("postgresql://"));
        // Non-postgres scheme fails the schema refine itself.
        let text = err_text(&[("DATABASE_URL", "mysql://user:pass@db:3306/app")]);
        assert!(text.contains("must be a postgres:// connection URL"), "{text}");
        Ok(())
    }

    #[test]
    fn production_rejects_dev_default_secrets() {
        for case in [
            ("SESSION_SECRET", "dev-session-secret-change-me-please-32chars"),
            ("SESSION_SECRET", "dev-session-secret-change-me-please-32+chars"),
            ("S3_ACCESS_KEY_ID", "hootifactory"),
            ("S3_SECRET_ACCESS_KEY", "hootifactory"),
        ] {
            let mut source = prod_source();
            source.retain(|item| item.0 != case.0);
            source.push(case);
            let text = err_text(&source);
            assert!(
                text.contains(&format!("{} must be overridden in production", case.0)),
                "{text}"
            );
        }
    }

    #[test]
    fn registry_jwt_keypair_invariants_hold() -> Result<(), Box<dyn std::error::Error>> {
        // Private without public.
        let text = err_text(&[("REGISTRY_JWT_PRIVATE_KEY", "priv")]);
        assert!(text.contains("must be set together"), "{text}");
        // Public without private.
        let text = err_text(&[("REGISTRY_JWT_PUBLIC_KEY", "pub")]);
        assert!(text.contains("must be set together"), "{text}");
        // Both unset in production.
        let text = err_text(&[
            ("NODE_ENV", "production"),
            ("SESSION_SECRET", "prod-session-secret-with-enough-entropy"),
            ("S3_ACCESS_KEY_ID", "prod-access-key"),
            ("S3_SECRET_ACCESS_KEY", "prod-secret-key"),
            ("DATABASE_URL", "postgres://prod_user:prod_password@localhost:5432/hootifactory"),
        ]);
        assert!(text.contains("required when NODE_ENV=production"), "{text}");
        // Valid keypair accepted.
        let env = load(&prod_source())?;
        assert!(
            env.registry.jwt_private_key.as_deref().is_some_and(|k| k.contains("PRIVATE KEY")),
            "private key kept"
        );
        assert!(
            env.registry.jwt_public_key.as_deref().is_some_and(|k| k.contains("PUBLIC KEY")),
            "public key kept"
        );
        Ok(())
    }

    #[test]
    fn generic_scanner_knobs_are_validated_and_normalized() -> Result<(), Box<dyn std::error::Error>>
    {
        let env = load(&[
            ("S3_PUBLIC_ENDPOINT", "https://cdn.example.test/s3/"),
            ("SCANNER_CLI_RUNTIME", "host"),
        ])?;
        assert_eq!(env.s3.public_endpoint.as_deref(), Some("https://cdn.example.test/s3"));
        assert_eq!(env.scanner.cli_runtime, ScannerCliRuntime::Host);
        for bad in [
            [("S3_PUBLIC_ENDPOINT", "notaurl")],
            [("SCANNER_CLI_RUNTIME", "local")],
            [("SCANNER_DOCKER_MEMORY", "large")],
            [("SCANNER_DOCKER_CPUS", "0")],
            [("SCANNER_DOCKER_PIDS_LIMIT", "0")],
            [("SCANNER_DOCKER_STORAGE_SIZE", "large")],
        ] {
            let text = err_text(&bad);
            assert!(
                text.starts_with("Invalid environment configuration:"),
                "{bad:?} should fail: {text}"
            );
        }
        // Production refuses host/auto runtimes but allows docker/disabled.
        for runtime in ["host", "auto"] {
            let text = err_text(&prod_with(&[("SCANNER_CLI_RUNTIME", runtime)]));
            assert!(
                text.contains("SCANNER_CLI_RUNTIME must be docker or disabled in production"),
                "{text}"
            );
        }
        assert_eq!(
            load(&prod_with(&[("SCANNER_CLI_RUNTIME", "docker")]))?.scanner.cli_runtime,
            ScannerCliRuntime::Docker
        );
        assert_eq!(
            load(&prod_with(&[("SCANNER_CLI_RUNTIME", "disabled")]))?.scanner.cli_runtime,
            ScannerCliRuntime::Disabled
        );
        Ok(())
    }

    #[test]
    fn plugin_allowlists_parse_or_stay_unset() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(load(&[])?.plugins.scanners, None);
        assert_eq!(load(&[("SCANNERS", "  ")])?.plugins.scanners, None);
        assert_eq!(
            load(&[("SCANNERS", "grype, trivy ,grype,osv")])?.plugins.scanners,
            Some(["grype".to_owned(), "trivy".to_owned(), "osv".to_owned()].to_vec())
        );
        assert_eq!(
            load(&[("REGISTRY_PLUGINS", "npm,oci")])?.plugins.registries,
            Some(["npm".to_owned(), "oci".to_owned()].to_vec())
        );
        Ok(())
    }

    #[test]
    fn positive_integer_fields_reject_zero_and_negatives() -> Result<(), Box<dyn std::error::Error>>
    {
        for bad in [
            [("REGISTRY_MAX_UPLOAD_BYTES", "0")],
            [("REGISTRY_MAX_UPLOAD_BYTES", "-1")],
            [("REGISTRY_MAX_STAGED_UPLOAD_BYTES", "0")],
            [("REGISTRY_MAX_INFLIGHT_UPLOAD_BYTES", "0")],
            [("REGISTRY_MAX_VIRTUAL_MEMBERS", "0")],
            [("REGISTRY_VIRTUAL_MEMBER_CONCURRENCY", "0")],
            [("DATABASE_POOL_MAX", "0")],
            [("DATABASE_STATEMENT_TIMEOUT_MS", "0")],
            [("PG_BOSS_POOL_MAX", "0")],
            [("AUTH_LOGIN_MAX_ATTEMPTS", "0")],
            [("AUTH_LOGIN_WINDOW_SECONDS", "-1")],
            [("AUTH_THROTTLE_MAX_BUCKETS", "0")],
            [("AUTH_THROTTLE_SWEEP_INTERVAL_SECONDS", "0")],
            [("AUTH_REGISTRATION_MAX_ATTEMPTS", "0")],
            [("EMAIL_SMTP_PORT", "0")],
        ] {
            let text = err_text(&bad);
            assert!(text.starts_with("Invalid environment configuration:"), "{text}");
        }
        // Overriding works.
        let env = load(&[
            ("REGISTRY_MAX_UPLOAD_BYTES", "1048576"),
            ("DATABASE_POOL_MAX", "30"),
            ("PG_BOSS_POOL_MAX", "7"),
            ("AUTH_LOGIN_MAX_ATTEMPTS", "7"),
            ("SCAN_WORKER_POLL_INTERVAL_SECONDS", "2"),
        ])?;
        assert_eq!(env.registry.max_upload_bytes, 1_048_576);
        assert_eq!(env.db.pool_max, 30);
        assert_eq!(env.queue.pg_boss_pool_max, 7);
        assert_eq!(env.auth.login_max_attempts, 7);
        Ok(())
    }

    #[test]
    fn private_upstreams_require_explicit_opt_in_and_prod_refusal()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(
            load(&[("REGISTRY_ALLOW_PRIVATE_UPSTREAMS", "true")])?.registry.allow_private_upstreams
        );
        let text = err_text(&prod_with(&[("REGISTRY_ALLOW_PRIVATE_UPSTREAMS", "true")]));
        assert!(
            text.contains("REGISTRY_ALLOW_PRIVATE_UPSTREAMS cannot be enabled in production"),
            "{text}"
        );
        Ok(())
    }

    #[test]
    fn trusted_origins_and_proxies_are_normalized() -> Result<(), Box<dyn std::error::Error>> {
        let env =
            load(&[("API_TRUSTED_ORIGINS", "http://localhost:5173/, https://app.example/path")])?;
        assert_eq!(env.api.trusted_origins, ["http://localhost:5173", "https://app.example"]);
        assert!(err_text(&[("API_TRUSTED_ORIGINS", "notaurl")]).contains("invalid trusted origin"));
        assert!(
            err_text(&[("API_TRUSTED_ORIGINS", "ftp://example.test")])
                .contains("invalid trusted origin")
        );

        let env = load(&[(
            "API_TRUSTED_PROXIES",
            " 10.0.0.0/8, ::ffff:203.0.113.7/128 ,10.0.0.0/8, 2001:db8::/32, ::1 ",
        )])?;
        assert_eq!(
            env.api.trusted_proxies,
            ["10.0.0.0/8", "203.0.113.7/32", "2001:db8::/32", "::1"]
        );
        for bad in ["not-an-ip", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/x"] {
            let text = err_text(&[("API_TRUSTED_PROXIES", bad)]);
            assert!(text.contains(&format!("invalid IP or CIDR \"{bad}\"")), "{text}");
        }
        Ok(())
    }

    #[test]
    fn email_configuration_is_validated_when_enabled() -> Result<(), Box<dyn std::error::Error>> {
        let env = load(&[
            ("EMAIL_ENABLED", "true"),
            ("EMAIL_SMTP_HOST", "mailpit"),
            ("EMAIL_SMTP_PORT", "1025"),
            ("EMAIL_SMTP_SECURE", "false"),
            ("EMAIL_FROM", "Hootifactory <noreply@example.test>"),
            ("APP_PUBLIC_URL", "https://hoot.example.test/"),
        ])?;
        assert!(env.email.enabled);
        assert_eq!(env.email.smtp_host.as_deref(), Some("mailpit"));
        assert_eq!(env.email.smtp_port, 1025);
        assert!(!env.email.smtp_require_tls); // no creds → resolved false
        assert_eq!(env.api.app_public_url, "https://hoot.example.test");
        assert!(err_text(&[("EMAIL_ENABLED", "true")]).contains("EMAIL_SMTP_HOST is required"));

        // Production TLS matrix (port of "production requires TLS ...").
        let credentialed: Vec<Pair> = prod_with(&[
            ("EMAIL_ENABLED", "true"),
            ("EMAIL_SMTP_HOST", "smtp.example.test"),
            ("EMAIL_SMTP_PORT", "587"),
            ("EMAIL_SMTP_USER", "mailer"),
            ("EMAIL_SMTP_PASSWORD", "secret"),
        ]);
        assert!(load(&credentialed)?.email.smtp_require_tls);
        let mut with_tls = credentialed.clone();
        with_tls.push(("EMAIL_SMTP_REQUIRE_TLS", "true"));
        assert!(load(&with_tls)?.email.smtp_require_tls);
        let mut secure_no_tls = credentialed.clone();
        secure_no_tls.extend_from_slice(&[
            ("EMAIL_SMTP_SECURE", "true"),
            ("EMAIL_SMTP_REQUIRE_TLS", "false"),
        ]);
        assert!(!load(&secure_no_tls)?.email.smtp_require_tls);
        let mut plain_false = credentialed;
        plain_false.push(("EMAIL_SMTP_REQUIRE_TLS", "false"));
        assert!(
            err_text(&plain_false)
                .contains("EMAIL_SMTP_REQUIRE_TLS cannot be false with SMTP auth in production")
        );
        Ok(())
    }

    #[test]
    fn oidc_configuration_parses_when_enabled() -> Result<(), Box<dyn std::error::Error>> {
        let mappings = r#"{"developers":[{"org":"acme","group":"developers"}],
            "admins":[{"org":"acme","group":"owners"},{"org":"tools","group":"admins"}]}"#;
        let env = load(&[
            ("NODE_ENV", "test"),
            ("AUTH_OIDC_ENABLED", "true"),
            ("AUTH_OIDC_NAME", "Zitadel"),
            ("AUTH_OIDC_ISSUER", "http://idp.test/"),
            ("AUTH_OIDC_CLIENT_ID", "hootifactory"),
            ("AUTH_OIDC_CLIENT_SECRET", "secret"),
            ("AUTH_OIDC_SCOPES", "openid email profile groups email"),
            ("AUTH_OIDC_GROUP_MAPPINGS", mappings),
            (
                "AUTH_SYSTEM_ADMIN_USER_IDS",
                "11111111-1111-4111-8111-111111111111,22222222-2222-4222-8222-222222222222",
            ),
        ])?;
        assert!(env.oidc.enabled);
        assert_eq!(env.oidc.name, "Zitadel");
        assert_eq!(env.oidc.issuer.as_deref(), Some("http://idp.test"));
        assert_eq!(env.oidc.scopes, ["openid", "email", "profile", "groups"]);
        assert_eq!(env.oidc.group_mappings["admins"][1].org, "tools");
        assert_eq!(env.oidc.group_mappings["admins"][1].group, "admins");
        assert_eq!(
            env.auth.system_admin_user_ids,
            ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"]
        );
        // Invalid user id rejected.
        let text = err_text(&[("AUTH_SYSTEM_ADMIN_USER_IDS", "admin@example.test")]);
        assert!(text.contains(r#"invalid user id "admin@example.test""#), "{text}");
        Ok(())
    }

    #[test]
    fn oidc_fails_closed_without_required_config() {
        let text = err_text(&[("AUTH_OIDC_ENABLED", "true")]);
        assert!(
            text.contains("AUTH_OIDC_ISSUER is required when AUTH_OIDC_ENABLED=true"),
            "{text}"
        );
        assert!(text.contains("AUTH_OIDC_CLIENT_ID is required when AUTH_OIDC_ENABLED=true"));
        assert!(text.contains("AUTH_OIDC_CLIENT_SECRET is required when AUTH_OIDC_ENABLED=true"));
        assert!(text.contains("AUTH_OIDC_GROUP_MAPPINGS must map at least one group"));

        // Empty mappings still fail closed even with issuer present.
        let text = err_text(&[
            ("AUTH_OIDC_ENABLED", "true"),
            ("AUTH_OIDC_ISSUER", "https://idp.test"),
            ("AUTH_OIDC_CLIENT_ID", "hootifactory"),
            ("AUTH_OIDC_CLIENT_SECRET", "secret"),
            ("AUTH_OIDC_GROUP_MAPPINGS", "{}"),
        ]);
        assert!(text.contains("AUTH_OIDC_GROUP_MAPPINGS"), "{text}");

        // Production requires an https issuer.
        let text = err_text(&prod_with(&[
            ("AUTH_OIDC_ENABLED", "true"),
            ("AUTH_OIDC_ISSUER", "http://idp.test"),
            ("AUTH_OIDC_CLIENT_ID", "hootifactory"),
            ("AUTH_OIDC_CLIENT_SECRET", "secret"),
            ("AUTH_OIDC_GROUP_MAPPINGS", r#"{"admins":[{"org":"acme","group":"owners"}]}"#),
        ]));
        assert!(text.contains("AUTH_OIDC_ISSUER must use https in production"), "{text}");
    }

    #[test]
    fn boolish_coercion_flows_through_env() -> Result<(), Box<dyn std::error::Error>> {
        for truthy in ["TRUE", "1", "Yes", "on", "Y"] {
            assert!(load(&[("OTEL_SDK_DISABLED", truthy)])?.otel.sdk_disabled, "{truthy}");
        }
        for falsy in ["false", "0", "NO", "off", "n", "", "   "] {
            assert!(!load(&[("OTEL_SDK_DISABLED", falsy)])?.otel.sdk_disabled, "{falsy:?}");
        }
        let text = err_text(&[("SCANNER_ENABLED", "ture")]);
        assert!(text.contains(r#"expected a boolean, got "ture""#), "{text}");
        Ok(())
    }

    #[test]
    fn worker_port_blank_is_unset_and_values_validate() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(load(&[])?.workers.worker_port, None);
        assert_eq!(load(&[("WORKER_PORT", "   ")])?.workers.worker_port, None);
        assert_eq!(load(&[("WORKER_PORT", "9090")])?.workers.worker_port, Some(9090));
        assert!(err_text(&[("WORKER_PORT", "x")]).contains("WORKER_PORT"));
        assert!(err_text(&[("WORKER_PORT", "99999")]).contains("WORKER_PORT"));
        Ok(())
    }

    #[test]
    fn aggregates_multiple_issues_in_schema_order() -> Result<(), Box<dyn std::error::Error>> {
        let text = err_text(&[
            ("LOG_LEVEL", "verbose"),
            ("SCANNER_ENABLED", "ture"),
            ("API_TRUSTED_PROXIES", "not-an-ip"),
        ]);
        let expected = "Invalid environment configuration:\n\
                        \x20 - LOG_LEVEL: must be one of debug, info, warn, error, silent\n\
                        \x20 - API_TRUSTED_PROXIES: invalid IP or CIDR \"not-an-ip\"\n\
                        \x20 - SCANNER_ENABLED: expected a boolean, got \"ture\"";
        assert_eq!(text, expected);
        Ok(())
    }

    #[test]
    fn unknown_keys_are_ignored_like_non_strict_zod() -> Result<(), Box<dyn std::error::Error>> {
        let env = load(&[("TOTALLY_UNKNOWN", "x"), ("NODE_ENV", "test")])?;
        assert_eq!(env.node_env, NodeEnv::Test);
        Ok(())
    }
}
