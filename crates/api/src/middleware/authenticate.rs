//! Request authentication. Port of `apps/api/src/middleware/authenticate.ts` +
//! `auth-credentials.ts`: resolve the request's identity from (in order)
//! Authorization (Bearer token / registry bearer JWT / Basic with
//! token-as-password or user+password), bare tokens, module API-key headers,
/// then the session cookie. Invalid explicit credentials fail closed instead
/// of falling through to a cookie; requests with no credentials default to
/// anonymous.
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hooti_core::HttpError;
use types::Principal;

use crate::error_response::ApiError;
use crate::state::AppState;

/// The session cookie name (`hoot_session`).
pub const SESSION_COOKIE: &str = "hoot_session";

/// Where the principal came from (`AuthSource`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSource {
    Authorization,
    RegistryApiKey,
    Session,
    Anonymous,
}

/// Why a presented registry bearer token failed validation
/// (`RegistryAuthFailure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryAuthFailure {
    InvalidToken,
}

impl RegistryAuthFailure {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_token",
        }
    }
}

/// The per-request identity resolved by the authenticate layer and consumed by
/// CSRF, handlers, and the registry dispatch.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: Arc<Principal>,
    pub auth_source: AuthSource,
    pub registry_auth_failure: Option<RegistryAuthFailure>,
}

impl AuthContext {
    fn anonymous() -> Self {
        Self {
            principal: Arc::new(Principal::Anonymous),
            auth_source: AuthSource::Anonymous,
            registry_auth_failure: None,
        }
    }
}

/// A parsed Authorization header value (`ParsedAuthorizationHeader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAuthorizationHeader {
    Bearer {
        token: String,
    },
    Basic {
        username: String,
        password: String,
    },
    /// Bare token (Cargo sends the token with no scheme).
    BareToken {
        token: String,
    },
    Invalid,
}

/// A parsed module API-key header value (`ParsedRegistryApiKeyHeader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRegistryApiKeyHeader {
    Token { token: String },
    Invalid,
}

fn header_schema_valid(value: &str, max: usize) -> bool {
    let trimmed_len = value.trim().len();
    trimmed_len >= 1 && trimmed_len <= max
}

/// Decode Basic credentials (strict UTF-8, first `:` splits username/password)
/// (`decodeBasicCredentials`).
#[must_use]
pub fn decode_basic_credentials(value: &str) -> Option<String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.decode(value.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    Some(decoded)
}

/// RFC 7235/6750/7610 parsing: the auth-scheme token is case-insensitive and
/// split from the credentials on a SP run while credential bytes are preserved.
#[must_use]
pub fn parse_authorization_header(raw_authz: Option<&str>) -> Option<ParsedAuthorizationHeader> {
    let raw_authz = raw_authz?;
    if !header_schema_valid(raw_authz, 16_384) {
        return Some(ParsedAuthorizationHeader::Invalid);
    }
    let authz = raw_authz;
    if let Some((scheme_token, credentials)) = authz.split_once(' ') {
        // Only an SP run separates scheme from credentials; find the first run.
        let credentials = credentials.trim_start_matches(' ');
        if !scheme_token.contains(char::is_whitespace) && !credentials.is_empty() {
            match scheme_token.to_ascii_lowercase().as_str() {
                "bearer" => {
                    return Some(ParsedAuthorizationHeader::Bearer {
                        token: credentials.trim().to_owned(),
                    });
                }
                "basic" => {
                    let Some(decoded) = decode_basic_credentials(credentials) else {
                        return Some(ParsedAuthorizationHeader::Invalid);
                    };
                    let Some((username, password)) = decoded.split_once(':') else {
                        return Some(ParsedAuthorizationHeader::Invalid);
                    };
                    return Some(ParsedAuthorizationHeader::Basic {
                        username: username.to_owned(),
                        password: password.to_owned(),
                    });
                }
                _ => {}
            }
        }
    }
    if authz.starts_with(auth::TOKEN_PREFIX) {
        return Some(ParsedAuthorizationHeader::BareToken { token: authz.trim().to_owned() });
    }
    Some(ParsedAuthorizationHeader::Invalid)
}

/// Module API-key headers carry a bare `hoot_` token
/// (`parseRegistryApiKeyHeader`).
#[must_use]
pub fn parse_registry_api_key_header(
    raw_api_key: Option<&str>,
) -> Option<ParsedRegistryApiKeyHeader> {
    let raw_api_key = raw_api_key?;
    if !header_schema_valid(raw_api_key, 4096) {
        return Some(ParsedRegistryApiKeyHeader::Invalid);
    }
    if !raw_api_key.trim().starts_with(auth::TOKEN_PREFIX) {
        return Some(ParsedRegistryApiKeyHeader::Invalid);
    }
    Some(ParsedRegistryApiKeyHeader::Token { token: raw_api_key.trim().to_owned() })
}

/// Whether any plugin that accepts registry bearer tokens owns this path
/// (`isRegistryBearerPath`) — used to soften invalid JWTs into anonymous
/// instead of failing closed on non-registry paths.
#[must_use]
pub fn is_registry_bearer_path(path: &str, state: &AppState) -> bool {
    state.plugins.all().iter().any(|plugin| {
        let descriptor = plugin.descriptor();
        descriptor.accepts_registry_bearer_token && {
            let prefix = format!("/{}", descriptor.mount_segment);
            path == prefix
                || path == format!("{prefix}/")
                || path.starts_with(&format!("{prefix}/"))
        }
    })
}

fn invalid_credentials() -> ApiError {
    ApiError::Application(HttpError::new(
        StatusCode::UNAUTHORIZED,
        "UNAUTHENTICATED",
        "invalid authorization credentials",
    ))
}

/// The deduped union of every module's API-key headers in registration order.
#[must_use]
pub fn registry_api_key_headers(state: &AppState) -> Vec<&'static str> {
    crate::middleware::security_headers::registry_api_key_headers(&state.plugins).0.clone()
}

/// Read the session secret from the request's Cookie header(s) for
/// [`SESSION_COOKIE`] (first value wins; parity with `hono/cookie.getCookie`).
#[must_use]
pub fn read_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(axum::http::header::COOKIE) {
        let value = value.to_str().ok()?;
        for pair in value.split(';') {
            let pair = pair.trim();
            if let Some((key, val)) = pair.split_once('=') {
                if key.trim() == name {
                    return Some(val.trim().to_owned());
                }
            }
        }
    }
    None
}

async fn resolve_hoot_token(
    state: &AppState,
    token: &str,
    source: AuthSource,
) -> Result<Option<(Principal, AuthSource)>, ApiError> {
    match auth::resolve_token(&state.db, token).await {
        Ok(Some(principal)) => Ok(Some((principal, source))),
        Ok(None) => Ok(None),
        Err(err) => Err(ApiError::from(HttpError::with_options(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "token resolution failed",
            hooti_core::HttpErrorOptions {
                cause: None,
                detail: Some(serde_json::json!(err.to_string())),
                expose: Some(false),
            },
        ))),
    }
}

async fn authenticate_bearer(
    state: &AppState,
    path: &str,
    token: &str,
) -> Result<AuthContext, ApiError> {
    if token.starts_with(auth::TOKEN_PREFIX) {
        if let Some((principal, source)) =
            resolve_hoot_token(state, token, AuthSource::Authorization).await?
        {
            return Ok(AuthContext {
                principal: Arc::new(principal),
                auth_source: source,
                registry_auth_failure: None,
            });
        }
        return Err(invalid_credentials());
    }

    // OCI registry Bearer JWT (issued by /token).
    let verified =
        match auth::verify_registry_token(&state.env, token, Some(auth::REGISTRY_TOKEN_SERVICE))
            .await
        {
            Ok(verified) => verified,
            Err(_) => {
                if is_registry_bearer_path(path, state) {
                    return Ok(AuthContext {
                        principal: Arc::new(Principal::Anonymous),
                        auth_source: AuthSource::Authorization,
                        registry_auth_failure: Some(RegistryAuthFailure::InvalidToken),
                    });
                }
                return Err(invalid_credentials());
            }
        };
    let access = verified
        .access
        .into_iter()
        .map(|claim| types::RegistryAccess {
            r#type: claim.r#type,
            name: claim.name,
            actions: claim.actions,
        })
        .collect();
    Ok(AuthContext {
        principal: Arc::new(Principal::RegistryToken {
            subject: verified.subject.unwrap_or_else(|| "anonymous".to_owned()),
            access,
        }),
        auth_source: AuthSource::Authorization,
        registry_auth_failure: None,
    })
}

async fn authenticate_basic(
    state: &AppState,
    username: &str,
    password: &str,
    ip: &str,
) -> Result<AuthContext, ApiError> {
    if password.starts_with(auth::TOKEN_PREFIX)
        && let Some((principal, source)) =
            resolve_hoot_token(state, password, AuthSource::Authorization).await?
    {
        return Ok(AuthContext {
            principal: Arc::new(principal),
            auth_source: source,
            registry_auth_failure: None,
        });
    }
    let throttled = crate::routes::auth_throttle::authenticate_user_password_with_throttle(
        state, username, password, ip,
    )
    .await?;
    match throttled {
        crate::routes::auth_throttle::ThrottledPasswordAuthResult::Authenticated(principal) => {
            Ok(AuthContext {
                principal: Arc::new(principal),
                auth_source: AuthSource::Authorization,
                registry_auth_failure: None,
            })
        }
        crate::routes::auth_throttle::ThrottledPasswordAuthResult::Throttled { retry_after } => {
            Err(ApiError::Application(HttpError::with_options(
                StatusCode::TOO_MANY_REQUESTS,
                "TOO_MANY_REQUESTS",
                "too many login attempts, try again later",
                hooti_core::HttpErrorOptions {
                    cause: None,
                    detail: Some(serde_json::json!({ "retryAfter": retry_after })),
                    expose: Some(true),
                },
            )))
        }
        crate::routes::auth_throttle::ThrottledPasswordAuthResult::Invalid { .. } => {
            Err(invalid_credentials())
        }
    }
}

async fn authenticate_session(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<Option<AuthContext>, ApiError> {
    let Some(secret) = read_cookie(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let resolved = match auth::resolve_session(&state.db, &secret).await {
        Ok(resolved) => resolved,
        Err(err) => {
            tracing::warn!(error = %err, "session resolution failed");
            return Ok(None);
        }
    };
    let Some(row) = resolved else { return Ok(None) };
    let principal = match auth::user_principal_by_id(&state.db, row.user_id).await {
        Ok(Some(principal)) => principal,
        Ok(None) => return Ok(None),
        Err(err) => {
            tracing::warn!(error = %err, "user principal resolution failed");
            return Ok(None);
        }
    };
    Ok(Some(AuthContext {
        principal: Arc::new(principal),
        auth_source: AuthSource::Session,
        registry_auth_failure: None,
    }))
}

/// The full resolution flow (`authenticateInner`). Order matters: explicit
/// credentials fail closed, API keys come before cookies, absence is anonymous.
pub async fn authenticate_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    path: &str,
) -> Result<AuthContext, ApiError> {
    let ip = crate::request_ip::client_ip(
        &state.env,
        None, // socket peer address arrives via ConnectInfo when proxied directly
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
    );

    match parse_authorization_header(headers.get("authorization").and_then(|v| v.to_str().ok())) {
        Some(ParsedAuthorizationHeader::Invalid) => {
            return Err(invalid_credentials());
        }
        None if headers.contains_key("authorization") => {
            return Err(invalid_credentials());
        }
        Some(ParsedAuthorizationHeader::Bearer { token }) => {
            return authenticate_bearer(state, path, &token).await;
        }
        Some(ParsedAuthorizationHeader::Basic { username, password }) => {
            return authenticate_basic(state, &username, &password, &ip).await;
        }
        Some(ParsedAuthorizationHeader::BareToken { token }) => {
            if let Some((principal, source)) =
                resolve_hoot_token(state, &token, AuthSource::Authorization).await?
            {
                return Ok(AuthContext {
                    principal: Arc::new(principal),
                    auth_source: source,
                    registry_auth_failure: None,
                });
            }
            return Err(invalid_credentials());
        }
        None => {}
    }

    for header in registry_api_key_headers(state) {
        let parsed =
            parse_registry_api_key_header(headers.get(header).and_then(|v| v.to_str().ok()));
        match parsed {
            Some(ParsedRegistryApiKeyHeader::Invalid) => return Err(invalid_credentials()),
            Some(ParsedRegistryApiKeyHeader::Token { token }) => {
                if let Some((principal, source)) =
                    resolve_hoot_token(state, &token, AuthSource::RegistryApiKey).await?
                {
                    return Ok(AuthContext {
                        principal: Arc::new(principal),
                        auth_source: source,
                        registry_auth_failure: None,
                    });
                }
                return Err(invalid_credentials());
            }
            None => {}
        }
    }

    if let Some(context) = authenticate_session(state, headers).await? {
        return Ok(context);
    }

    Ok(AuthContext::anonymous())
}

/// The axum layer body (`authenticate`). Runs after telemetry so spans exist,
/// before CSRF which consumes the resolved auth source.
pub async fn authenticate(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    let headers = request.headers().clone();
    let path = request.uri().path().to_owned();
    let context = authenticate_inner(&state, &headers, &path).await.map_err(|err| {
        tracing::warn!(
            method = %request.method(),
            path = request.uri().path(),
            "authentication failed"
        );
        err
    })?;
    if context.registry_auth_failure.is_some() {
        request.extensions_mut().insert(context.registry_auth_failure);
    }
    request.extensions_mut().insert(context.auth_source);
    request.extensions_mut().insert(context.principal.clone());
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses_bearer_basic_and_bare_tokens() {
        assert_eq!(
            parse_authorization_header(Some("Bearer hoot_abc")),
            Some(ParsedAuthorizationHeader::Bearer { token: "hoot_abc".to_owned() })
        );
        // Case-insensitive scheme, credential bytes preserved.
        assert_eq!(
            parse_authorization_header(Some("bEaReR   hoot_x")),
            Some(ParsedAuthorizationHeader::Bearer { token: "hoot_x".to_owned() })
        );
        assert_eq!(
            parse_authorization_header(Some("hoot_abc")),
            Some(ParsedAuthorizationHeader::BareToken { token: "hoot_abc".to_owned() })
        );
        let basic = parse_authorization_header(Some("Basic dXNlcjpwYXNz"));
        assert_eq!(
            basic,
            Some(ParsedAuthorizationHeader::Basic {
                username: "user".to_owned(),
                password: "pass".to_owned()
            })
        );
        // Passwords containing colons split only once.
        let encoded = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode("user:p:a:ss")
        };
        assert_eq!(
            parse_authorization_header(Some(&format!("Basic {encoded}"))),
            Some(ParsedAuthorizationHeader::Basic {
                username: "user".to_owned(),
                password: "p:a:ss".to_owned()
            })
        );
    }

    #[test]
    fn malformed_authorization_fails_closed_as_invalid() {
        assert_eq!(
            parse_authorization_header(Some("Digest xyz")),
            Some(ParsedAuthorizationHeader::Invalid)
        );
        assert_eq!(
            parse_authorization_header(Some("Basic !!!not-base64!!!")),
            Some(ParsedAuthorizationHeader::Invalid)
        );
        assert_eq!(
            parse_authorization_header(Some("Basic bm9jb2xvbg==")),
            Some(ParsedAuthorizationHeader::Invalid)
        );
        assert_eq!(parse_authorization_header(Some("")), Some(ParsedAuthorizationHeader::Invalid));
        assert_eq!(parse_authorization_header(None), None);
    }

    #[test]
    fn oversized_authorization_headers_are_invalid() {
        let huge = "a".repeat(16_385);
        assert_eq!(
            parse_authorization_header(Some(&huge)),
            Some(ParsedAuthorizationHeader::Invalid)
        );
    }

    #[test]
    fn api_key_headers_require_the_hoot_prefix() {
        assert_eq!(
            parse_registry_api_key_header(Some("hoot_abc")),
            Some(ParsedRegistryApiKeyHeader::Token { token: "hoot_abc".to_owned() })
        );
        assert_eq!(
            parse_registry_api_key_header(Some("nope")),
            Some(ParsedRegistryApiKeyHeader::Invalid)
        );
        assert_eq!(parse_registry_api_key_header(None), None);
        let huge = format!("{}{}", auth::TOKEN_PREFIX, "a".repeat(4097));
        assert_eq!(
            parse_registry_api_key_header(Some(&huge)),
            Some(ParsedRegistryApiKeyHeader::Invalid)
        );
    }

    #[test]
    fn cookie_reader_scopes_to_the_requested_name() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("other=1; hoot_session=sec ret; x=y"),
        );
        assert_eq!(read_cookie(&headers, "hoot_session").as_deref(), Some("sec ret"));
        assert_eq!(read_cookie(&headers, "missing"), None);
    }
}
