//! Opt-in breached-password screening against the Have I Been Pwned range API
//! using k-anonymity. Port of `packages/auth/src/breached-password.ts`: only
//! the first five hex characters of the SHA-1 digest leave the process; the
//! check FAILS OPEN on any network error, timeout, or unexpected response so
//! a HIBP outage can never block registrations or password changes.

use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;

use futures::future::BoxFuture;
use sha1::{Digest, Sha1};

/// User-facing rejection message; deliberately omits the breach count.
pub const BREACHED_PASSWORD_MESSAGE: &str =
    "this password appears in known data breaches; choose a different one";

const HIBP_RANGE_ENDPOINT: &str = "https://api.pwnedpasswords.com/range";
const DEFAULT_TIMEOUT_MS: u64 = 3_000;

/// Injectable range fetcher: receives the five-char prefix and the timeout,
/// returns the raw upstream body or an error description.
pub type RangeFetcher =
    Arc<dyn Fn(String, Duration) -> BoxFuture<'static, Result<String, String>> + Send + Sync>;

/// Test-injectable failure hook (`on_check_failure`).
pub type CheckFailureHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Dependencies overriding env defaults (`BreachedPasswordCheckDeps`).
#[derive(Clone, Default)]
pub struct BreachedPasswordCheckDeps {
    /// Injectable fetch for tests; defaults to reqwest.
    pub fetch: Option<RangeFetcher>,
    /// Overrides `env.auth.breached_password_check` (the check is opt-in).
    pub enabled: Option<bool>,
    /// Upstream timeout in milliseconds; defaults to 3000.
    pub timeout_ms: Option<u64>,
    /// Invoked when the upstream check fails and the password is allowed
    /// through — callers use this for visibility into skipped checks.
    pub on_check_failure: Option<CheckFailureHook>,
}

impl std::fmt::Debug for BreachedPasswordCheckDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachedPasswordCheckDeps")
            .field("enabled", &self.enabled)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

fn sha1_hex_upper(input: &str) -> String {
    let digest = Sha1::digest(input.as_bytes());
    hex::encode(digest).to_uppercase()
}

static DEFAULT_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(reqwest::Client::new);

fn default_fetcher(
    prefix: String,
    timeout: Duration,
) -> BoxFuture<'static, Result<String, String>> {
    Box::pin(async move {
        let response = DEFAULT_CLIENT
            .get(format!("{HIBP_RANGE_ENDPOINT}/{prefix}"))
            // Pads every response to ~800-1000 entries so response size cannot
            // leak which prefix bucket was queried.
            .header("Add-Padding", "true")
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("hibp request failed: {e}"))?;
        let status = response.status();
        let body = response.text().await.map_err(|e| format!("hibp read failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("unexpected HIBP response status {status}"));
        }
        Ok(body)
    })
}

/// Whether the password appears in known data breaches (`isBreachedPassword`).
/// Returns `false` when disabled or when the upstream check fails (fail-open),
/// reporting to `deps.on_check_failure`.
pub async fn is_breached_password(
    env: &config::Env,
    password: &str,
    deps: BreachedPasswordCheckDeps,
) -> bool {
    let enabled = deps.enabled.unwrap_or(env.auth.breached_password_check);
    if !enabled {
        return false;
    }

    let digest = sha1_hex_upper(password);
    let prefix = &digest[..5];
    let suffix = &digest[5..];
    let fetch = deps
        .fetch
        .clone()
        .unwrap_or_else(|| Arc::new(move |prefix, timeout| default_fetcher(prefix, timeout)));
    let timeout = Duration::from_millis(deps.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));

    let body = match fetch(prefix.to_owned(), timeout).await {
        Ok(body) => body,
        Err(error) => {
            if let Some(on_check_failure) = &deps.on_check_failure {
                on_check_failure(&error);
            }
            return false;
        }
    };

    for line in body.split('\n') {
        let line = line.trim();
        let Some((hash_suffix, count)) = line.split_once(':') else { continue };
        if hash_suffix.eq_ignore_ascii_case(suffix) {
            return count.trim().parse::<u64>().unwrap_or(0) > 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "correct horse battery staple";

    fn digest_parts() -> (String, String) {
        let digest = sha1_hex_upper(PASSWORD);
        (digest[..5].to_owned(), digest[5..].to_owned())
    }

    fn env() -> config::Env {
        config::Env::load_from([("NODE_ENV", "test")]).unwrap_or_else(|e| panic!("{e}"))
    }

    fn fetcher(lines: Vec<String>) -> RangeFetcher {
        Arc::new(move |_prefix, _timeout| {
            let lines = lines.clone();
            Box::pin(async move { Ok(lines.join("\r\n")) })
        })
    }

    #[tokio::test]
    async fn matches_suffix_with_nonzero_count() {
        // Port of packages/auth/src/breached-password.test.ts.
        let (_, suffix) = digest_parts();
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetcher(vec![
                "0018A45C4D1DEF81644B54AB7F969B88D65:3".to_owned(),
                format!("{suffix}:1042"),
            ])),
            ..Default::default()
        };
        assert!(is_breached_password(&env(), PASSWORD, deps).await);
    }

    #[tokio::test]
    async fn matches_suffixes_case_insensitively() {
        let (_, suffix) = digest_parts();
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetcher(vec![format!("{}:7", suffix.to_lowercase())])),
            ..Default::default()
        };
        assert!(is_breached_password(&env(), PASSWORD, deps).await);
    }

    #[tokio::test]
    async fn zero_count_padding_entries_are_not_breached() {
        let (_, suffix) = digest_parts();
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetcher(vec![format!("{suffix}:0")])),
            ..Default::default()
        };
        assert!(!is_breached_password(&env(), PASSWORD, deps).await);
    }

    #[tokio::test]
    async fn absent_suffix_is_not_breached() {
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetcher(vec![
                "0018A45C4D1DEF81644B54AB7F969B88D65:3".to_owned(),
                "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2".to_owned(),
            ])),
            ..Default::default()
        };
        assert!(!is_breached_password(&env(), PASSWORD, deps).await);
    }

    #[tokio::test]
    async fn sends_only_the_prefix_never_the_suffix() {
        let (prefix, suffix) = digest_parts();
        let seen = Arc::new(std::sync::Mutex::new(None::<String>));
        let capture = seen.clone();
        let fetch: RangeFetcher = Arc::new(move |requested, _timeout| {
            *capture.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(requested.clone());
            Box::pin(async move { Ok(String::new()) })
        });
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetch),
            ..Default::default()
        };
        let _ = is_breached_password(&env(), PASSWORD, deps).await;
        let requested = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_default();
        // Exactly the five-character prefix is sent upstream; the full digest
        // never leaves the process.
        assert_eq!(requested.len(), 5);
        assert_eq!(requested, prefix);
        assert!(!requested.contains(suffix.as_str()));
    }

    #[tokio::test]
    async fn fails_open_on_fetch_error_reporting_to_caller() {
        let failures: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = failures.clone();
        let fetch: RangeFetcher = Arc::new(move |_prefix, _timeout| {
            Box::pin(async move { Err("connect ECONNREFUSED".to_owned()) })
        });
        let _ = &capture;
        let reported = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reported_capture = reported.clone();
        let deps = BreachedPasswordCheckDeps {
            enabled: Some(true),
            fetch: Some(fetch),
            on_check_failure: Some(Arc::new(move |error: &str| {
                reported_capture
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(error.to_owned());
            })),
            ..Default::default()
        };
        assert!(!is_breached_password(&env(), PASSWORD, deps).await);
        assert_eq!(
            reported
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .first()
                .map(String::as_str),
            Some("connect ECONNREFUSED")
        );
    }

    #[tokio::test]
    async fn skips_upstream_entirely_when_disabled() {
        // Disabled via explicit flag AND via the env default (off in test).
        for enabled in [Some(false), None] {
            let called = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let capture = called.clone();
            let fetch: RangeFetcher = Arc::new(move |_prefix, _timeout| {
                capture.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async move { Ok(String::new()) })
            });
            let deps =
                BreachedPasswordCheckDeps { enabled, fetch: Some(fetch), ..Default::default() };
            assert!(!is_breached_password(&env(), PASSWORD, deps).await);
            assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn rejection_message_hides_the_breach_count() {
        assert_eq!(
            BREACHED_PASSWORD_MESSAGE,
            "this password appears in known data breaches; choose a different one"
        );
    }
}
