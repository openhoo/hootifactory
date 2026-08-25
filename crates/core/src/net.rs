//! SSRF-safe outbound fetching for upstream/proxy targets.
//!
//! Port of `packages/core/src/net.ts`. Pull-through repos fetch URLs that are
//! influenced by repo admins and by untrusted upstream JSON, so every such
//! fetch must go through [`safe_fetch`]: public-host validation of the target
//! and of every redirect hop, DNS resolution validated against private ranges
//! before connect, allowlist enforcement, per-hop timeouts, and URL userinfo
//! lifted into a Basic Authorization header that is never replayed across a
//! cross-origin redirect.
//!
//! Defense in depth: an enforcing [`SafeClient`] also installs a validating
//! DNS resolver at the connector level, so even a caller bypassing the manual
//! redirect loop cannot connect to a private address.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use futures::future::BoxFuture;
use http::header::{AUTHORIZATION, HeaderMap, HeaderValue, LOCATION};
use percent_encoding::percent_decode_str;
use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;

use crate::private_network::{is_private_host, is_private_ip};

/// Response produced by [`safe_fetch`] (the final hop's response).
pub type SafeResponse = reqwest::Response;

/// Maximum redirect hops followed by default (each re-validated).
pub const DEFAULT_MAX_HOPS: usize = 3;
/// Default per-hop timeout in milliseconds.
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Error raised anywhere in the SSRF-guarded fetch pipeline; the message is
/// part of the observable behavior (tests assert on these exact texts).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NetError(pub String);

impl NetError {
    fn new(message: impl fmt::Display) -> Self {
        Self(message.to_string())
    }
}

/// Options for [`assert_public_http_url`].
#[derive(Debug, Clone, Copy)]
pub struct PublicUrlOptions {
    /// Enforce public-host SSRF blocking. Defaults to true.
    pub enforce_public_network: bool,
}

impl Default for PublicUrlOptions {
    fn default() -> Self {
        Self { enforce_public_network: true }
    }
}

/// Options mirroring the TS `assertPublicResolvedUrl` argument.
#[derive(Clone, Default)]
pub struct AssertResolvedOptions {
    pub enforce: bool,
    pub lookup_host: Option<HostLookup>,
}

impl fmt::Debug for AssertResolvedOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertResolvedOptions")
            .field("enforce", &self.enforce)
            .field("lookup_host", &self.lookup_host.is_some())
            .finish()
    }
}

/// Test hook replacing real DNS resolution for the SSRF guard checks.
pub type HostLookup =
    Arc<dyn Fn(&str) -> BoxFuture<'static, Result<Vec<IpAddr>, NetError>> + Send + Sync>;

/// Parse + validate that a URL is an http(s) URL to a non-private host.
pub fn assert_public_http_url(raw: &str, opts: PublicUrlOptions) -> Result<Url, NetError> {
    let url = Url::parse(raw)
        .map_err(|_| NetError(format!("invalid URL: {}", redact_url_credentials(raw))))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(NetError(format!("unsupported URL scheme: {scheme}:")));
    }
    if opts.enforce_public_network {
        let host = url.host_str().unwrap_or("");
        if is_private_host(host) {
            return Err(NetError(format!(
                "refusing to fetch a private/loopback/metadata host: {host}"
            )));
        }
    }
    Ok(url)
}

fn strip_userinfo_textual(raw: &str) -> String {
    // Textual fallback for unparseable URLs: strip every `//userinfo@`
    // segment so malformed URLs cannot carry credentials into logs either.
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("//") {
        let (head, tail) = rest.split_at(pos + "//".len());
        out.push_str(head);
        match tail.find(|c: char| c == '@' || c == '/' || c.is_whitespace()) {
            Some(at) if tail[at..].starts_with('@') => {
                // '@' is ASCII: slice past its byte offset (`str` cannot be
                // indexed by usize; `get` is total and lossless here).
                rest = tail.get(at + '@'.len_utf8()..).unwrap_or("");
            }
            _ => {
                out.push_str(tail);
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn strip_url_credentials(url: &mut Url) {
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }
}

/// Strip any userinfo (`user:pass@`) from a URL so it is safe for logs and
/// telemetry. Unparseable input falls back to textual stripping.
pub fn redact_url_credentials(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            if url.username().is_empty() && url.password().is_none() {
                raw.to_owned()
            } else {
                strip_url_credentials(&mut url);
                url.to_string()
            }
        }
        Err(_) => strip_userinfo_textual(raw),
    }
}

fn same_host(left: &Url, right: &Url) -> bool {
    left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

/// Copy userinfo credentials from `base` onto `target` when `target` carries
/// none and points at the same host — letting proxy plugins reuse upstream
/// credentials without ever sending them to a third-party host.
///
/// Userinfo round-trips in percent-encoded form (spliced verbatim into the
/// target string), matching the TS getter/setter semantics.
pub fn inherit_url_credentials(target: &str, base: &str) -> String {
    let (Ok(target_url), Ok(base_url)) = (Url::parse(target), Url::parse(base)) else {
        return target.to_owned();
    };
    if base_url.username().is_empty() && base_url.password().is_none() {
        return target.to_owned();
    }
    if !(target_url.username().is_empty() && target_url.password().is_none()) {
        return target.to_owned();
    }
    if !same_host(&target_url, &base_url) {
        return target.to_owned();
    }
    let userinfo = format!("{}:{}", base_url.username(), base_url.password().unwrap_or(""));
    match target.find("://") {
        Some(pos) => format!("{}://{userinfo}@{}", &target[..pos], &target[pos + "://".len()..]),
        None => target.to_owned(),
    }
}

fn decode_percent(value: &str) -> String {
    // decodeURIComponent equivalent: invalid UTF-8 keeps the raw text.
    percent_decode_str(value).decode_utf8().map(Into::into).unwrap_or_else(|_| value.to_owned())
}

fn basic_authorization(url: &Url) -> String {
    let credentials = format!(
        "{}:{}",
        decode_percent(url.username()),
        decode_percent(url.password().unwrap_or(""))
    );
    format!("Basic {}", BASE64_STANDARD.encode(credentials))
}

/// Authority (`host[:port]`) with default ports normalized away, matching the
/// WHATWG `url.host` getter used by the TS allowlist checks.
fn host_authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    // WHATWG omits the port from `url.host` exactly when it equals the
    // scheme's default. `port_or_known_default()` returns an explicitly set
    // port, so compare against the scheme default directly — otherwise every
    // explicit non-default port is wrongly stripped and the allowlist check
    // compares a bare host against `host:port` entries.
    let default_port = match url.scheme() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    };
    match url.port() {
        Some(port) if Some(port) != default_port => format!("{host}:{port}"),
        _ => host.to_owned(),
    }
}

fn origin_string(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn resolve_via_lookup(
    hostname: &str,
    lookup_host: Option<&HostLookup>,
) -> BoxFuture<'static, Result<Vec<IpAddr>, NetError>> {
    match lookup_host {
        Some(hook) => hook(hostname),
        None => {
            let host = hostname.to_owned();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    (host.as_str(), 0u16)
                        .to_socket_addrs()
                        .map(|addrs| addrs.map(|a| a.ip()).collect::<Vec<IpAddr>>())
                        .map_err(NetError::new)
                })
                .await
                .map_err(|e| NetError(format!("DNS lookup task failed: {e}")))?
            })
        }
    }
}

/// Shared SSRF resolution guard: reject a private literal host, short-circuit
/// on IP literals, otherwise resolve the host and reject if any resolved
/// address is private/loopback/metadata. Returns the first resolved address.
async fn resolve_public_address(
    display_hostname: &str,
    lookup_host: Option<&HostLookup>,
) -> Result<Option<IpAddr>, NetError> {
    let hostname = display_hostname.strip_prefix('[').unwrap_or(display_hostname);
    let hostname = hostname.strip_suffix(']').unwrap_or(hostname);
    if is_private_host(hostname) {
        return Err(NetError(format!(
            "refusing to fetch a private/loopback/metadata host: {display_hostname}"
        )));
    }
    if let Ok(literal) = hostname.parse::<IpAddr>() {
        return Ok(Some(literal));
    }
    let addresses = resolve_via_lookup(hostname, lookup_host).await?;
    if addresses.is_empty() {
        return Err(NetError(format!("could not resolve upstream host: {hostname}")));
    }
    if let Some(blocked) = addresses.iter().copied().find(|&ip| is_private_ip(ip)) {
        return Err(NetError(format!(
            "refusing to fetch {hostname}; DNS resolved to private/loopback/metadata address {blocked}"
        )));
    }
    Ok(addresses.first().copied())
}

/// Validate (via DNS) that a URL does not point at internal infrastructure.
pub async fn assert_public_resolved_url(
    url: &Url,
    opts: AssertResolvedOptions,
) -> Result<(), NetError> {
    if !opts.enforce {
        // Short-circuit without resolving when enforcement is disabled.
        return Ok(());
    }
    let host = url.host_str().unwrap_or("").to_owned();
    resolve_public_address(&host, opts.lookup_host.as_ref()).await.map(|_| ())
}

/// Connector-level resolver: resolves through the OS and rejects before any
/// connection attempt if any resolved address is private/loopback/metadata.
#[derive(Debug)]
struct PublicDnsResolver;

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let blocked_host = host.clone();
            let addrs: Vec<IpAddr> = tokio::task::spawn_blocking(move || {
                (blocked_host.as_str(), 0u16)
                    .to_socket_addrs()
                    .map(|it| it.map(|a| a.ip()).collect::<Vec<IpAddr>>())
                    .map_err(|e| -> BoxError { Box::new(io::Error::other(e.to_string())) })
            })
            .await
            .map_err(|e| -> BoxError { Box::new(io::Error::other(e.to_string())) })??;
            if let Some(blocked) = addrs.iter().copied().find(|&ip| is_private_ip(ip)) {
                return Err(Box::new(NetError(format!(
                    "refusing to fetch {host}; DNS resolved to private/loopback/metadata address {blocked}"
                ))) as BoxError);
            }
            Ok(Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0))) as Addrs)
        })
    }
}

/// An HTTP client whose connections can never reach private infrastructure:
/// redirects are disabled (the caller follows them manually through
/// [`safe_fetch`]) and, when enforcing, DNS resolution validates every
/// address before connect.
#[derive(Debug, Clone)]
pub struct SafeClient {
    inner: reqwest::Client,
    enforcing: bool,
}

impl SafeClient {
    /// Enforcing client (validating DNS connector).
    pub fn new() -> Result<Self, NetError> {
        Self::with_enforcement(true)
    }

    /// Client with explicit enforcement; `false` yields a plain client for
    /// flows that opt out of public-network blocking (and for loopback test
    /// servers).
    pub fn with_enforcement(enforce: bool) -> Result<Self, NetError> {
        let mut builder = reqwest::Client::builder().redirect(Policy::none());
        if enforce {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        Ok(Self {
            inner: builder
                .build()
                .map_err(|e| NetError(format!("failed to build SafeClient: {e}")))?,
            enforcing: enforce,
        })
    }

    pub fn enforcing(&self) -> bool {
        self.enforcing
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.inner
    }
}

/// Options mirroring the TS `SafeFetchOptions`.
#[derive(Clone)]
pub struct SafeFetchOptions {
    pub method: http::Method,
    pub headers: HeaderMap,
    pub body: Option<Vec<u8>>,
    /// Host allowlist (host includes port) enforced on the initial URL and
    /// every redirect hop.
    pub allowed_hosts: Option<Vec<String>>,
    /// Max redirect hops to follow (each re-validated). Default 3.
    pub max_hops: usize,
    /// Per-request timeout in milliseconds. Default 30_000.
    pub timeout_ms: u64,
    /// Enforce public-host SSRF blocking. Defaults to true.
    pub enforce_public_network: bool,
    /// Test hook for DNS-resolution SSRF checks.
    pub lookup_host: Option<HostLookup>,
}

impl Default for SafeFetchOptions {
    fn default() -> Self {
        Self {
            method: http::Method::GET,
            headers: HeaderMap::new(),
            body: None,
            allowed_hosts: None,
            max_hops: DEFAULT_MAX_HOPS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            enforce_public_network: true,
            lookup_host: None,
        }
    }
}

impl fmt::Debug for SafeFetchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeFetchOptions")
            .field("method", &self.method)
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .field("allowed_hosts", &self.allowed_hosts)
            .field("max_hops", &self.max_hops)
            .field("timeout_ms", &self.timeout_ms)
            .field("enforce_public_network", &self.enforce_public_network)
            .field("lookup_host", &self.lookup_host.is_some())
            .finish()
    }
}

struct AuthGuard {
    origin: String,
    header: String,
}

fn map_send_error(err: reqwest::Error, timeout_ms: u64) -> NetError {
    if err.is_timeout() {
        NetError(format!("fetch timed out after {timeout_ms}ms"))
    } else {
        NetError(err.to_string())
    }
}

/// fetch() that (1) validates the target is a public http(s) URL, (2) follows
/// redirects manually, re-validating every hop so an upstream cannot redirect
/// the server into an internal/metadata address, and (3) lifts URL userinfo
/// into a Basic Authorization header sent only to the origin that carried the
/// credentials — never replayed across a cross-origin redirect. Applies a
/// timeout on each hop.
pub async fn safe_fetch(
    client: &SafeClient,
    raw: &str,
    opts: SafeFetchOptions,
) -> Result<SafeResponse, NetError> {
    let SafeFetchOptions {
        method,
        headers,
        body,
        allowed_hosts,
        max_hops,
        timeout_ms,
        enforce_public_network,
        lookup_host,
    } = opts;
    let allowed_hosts: Option<HashSet<String>> =
        allowed_hosts.map(|hosts| hosts.into_iter().collect());

    let mut url = assert_public_http_url(raw, PublicUrlOptions { enforce_public_network })?;
    // Userinfo credentials are lifted out of the URL and forwarded explicitly
    // as a Basic Authorization header, only on hops to the origin that
    // carried them.
    let auth = if url.username().is_empty() && url.password().is_none() {
        None
    } else {
        Some(AuthGuard { origin: origin_string(&url), header: basic_authorization(&url) })
    };
    strip_url_credentials(&mut url);

    for _hop in 0..=max_hops {
        if let Some(allowlist) = &allowed_hosts {
            let authority = host_authority(&url);
            if !allowlist.contains(&authority) {
                return Err(NetError(format!("redirected to disallowed host: {authority}")));
            }
        }
        if enforce_public_network {
            let host = url.host_str().unwrap_or("").to_owned();
            resolve_public_address(&host, lookup_host.as_ref()).await?;
        }

        let mut hop_headers = headers.clone();
        if let Some(guard) = &auth
            && origin_string(&url) == guard.origin
            && !hop_headers.contains_key(AUTHORIZATION)
            && let Ok(value) = HeaderValue::from_str(&guard.header)
        {
            hop_headers.insert(AUTHORIZATION, value);
        }

        let mut request = client
            .inner()
            .request(method.clone(), url.clone())
            .headers(hop_headers)
            .timeout(Duration::from_millis(timeout_ms));
        request = match &body {
            Some(bytes) => request.body(bytes.clone()),
            None => request,
        };

        let response = request.send().await.map_err(|e| map_send_error(e, timeout_ms))?;

        if response.status().is_redirection() {
            let Some(location) = response.headers().get(LOCATION).and_then(|v| v.to_str().ok())
            else {
                // A 3xx without Location is returned instead of followed.
                return Ok(response);
            };
            let next = url.join(location).map_err(|e| NetError(e.to_string()))?;
            drop(response); // Release the redirect body/connection promptly.
            let mut next =
                assert_public_http_url(next.as_str(), PublicUrlOptions { enforce_public_network })?;
            // A redirect target never contributes credentials of its own.
            strip_url_credentials(&mut next);
            url = next;
            continue;
        }
        return Ok(response);
    }
    Err(NetError("too many redirects".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn unenforced_client() -> SafeClient {
        match SafeClient::with_enforcement(false) {
            Ok(client) => client,
            Err(e) => panic!("unenforced client must build: {e}"),
        }
    }

    fn static_lookup(addresses: Vec<IpAddr>, called: Option<Arc<AtomicBool>>) -> HostLookup {
        Arc::new(move |_| {
            let addresses = addresses.clone();
            let called = called.clone();
            Box::pin(async move {
                if let Some(flag) = &called {
                    flag.store(true, Ordering::SeqCst);
                }
                Ok(addresses.clone())
            })
        })
    }

    #[tokio::test]
    async fn rejects_public_hostnames_resolving_to_private_addresses() {
        let url = match Url::parse("https://registry.example.test") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        let err = match assert_public_resolved_url(
            &url,
            AssertResolvedOptions {
                enforce: true,
                lookup_host: Some(static_lookup(
                    vec!["10.0.0.8".parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))],
                    None,
                )),
            },
        )
        .await
        {
            Err(e) => e,
            Ok(()) => panic!("private resolution must be rejected"),
        };
        assert!(err.to_string().contains("DNS resolved to private"), "{err}");
    }

    #[tokio::test]
    async fn rejects_resolved_ipv6_literals_with_private_embedded_ipv4() {
        let url = match Url::parse("https://registry.example.test") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        let nat64 = "64:ff9b::a9fe:a9fe";
        let err = match assert_public_resolved_url(
            &url,
            AssertResolvedOptions {
                enforce: true,
                lookup_host: Some(static_lookup(
                    vec![nat64.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))],
                    None,
                )),
            },
        )
        .await
        {
            Err(e) => e,
            Ok(()) => panic!("NAT64-embedded private IPv4 must be rejected"),
        };
        assert!(err.to_string().contains("DNS resolved to private"), "{err}");
    }

    #[tokio::test]
    async fn allows_public_hostnames_when_all_addresses_are_public() {
        let url = match Url::parse("https://registry.example.test") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        assert_public_resolved_url(
            &url,
            AssertResolvedOptions {
                enforce: true,
                lookup_host: Some(static_lookup(
                    vec![
                        "93.184.216.34"
                            .parse()
                            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                    ],
                    None,
                )),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("public resolution must pass: {e}"));
    }

    #[tokio::test]
    async fn short_circuits_without_resolving_when_enforcement_disabled() {
        let called = Arc::new(AtomicBool::new(false));
        let url = match Url::parse("https://anything.test") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        assert_public_resolved_url(
            &url,
            AssertResolvedOptions {
                enforce: false,
                lookup_host: Some(static_lookup(
                    vec!["10.0.0.1".parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))],
                    Some(Arc::clone(&called)),
                )),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("disabled enforcement must not block: {e}"));
        assert!(!called.load(Ordering::SeqCst), "hook must not be invoked");
    }

    #[tokio::test]
    async fn rejects_when_dns_returns_no_addresses() {
        let url = match Url::parse("https://unresolvable.test") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        let err = match assert_public_resolved_url(
            &url,
            AssertResolvedOptions { enforce: true, lookup_host: Some(static_lookup(vec![], None)) },
        )
        .await
        {
            Err(e) => e,
            Ok(()) => panic!("empty resolution must be rejected"),
        };
        assert!(err.to_string().contains("could not resolve upstream host"), "{err}");
    }

    #[tokio::test]
    async fn rejects_an_ipv6_literal_host_that_is_private() {
        let url = match Url::parse("https://[::1]/") {
            Ok(u) => u,
            Err(e) => panic!("test url must parse: {e}"),
        };
        match assert_public_resolved_url(
            &url,
            AssertResolvedOptions { enforce: true, lookup_host: None },
        )
        .await
        {
            Err(e) => assert!(e.to_string().contains("private/loopback/metadata"), "{e}"),
            Ok(()) => panic!("::1 must be rejected"),
        }
    }

    #[test]
    fn rejects_non_http_schemes() {
        let file_error =
            match assert_public_http_url("file:///etc/passwd", PublicUrlOptions::default()) {
                Err(e) => e,
                Ok(_) => panic!("file scheme must be rejected"),
            };
        assert!(file_error.to_string().contains("unsupported URL scheme"), "{file_error}");
        assert!(
            assert_public_http_url("gopher://example.test/", PublicUrlOptions::default()).is_err(),
            "gopher scheme must be rejected"
        );
    }

    #[test]
    fn rejects_private_loopback_and_metadata_literal_hosts() {
        for raw in
            ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/"]
        {
            match assert_public_http_url(raw, PublicUrlOptions::default()) {
                Err(e) => {
                    assert!(e.to_string().contains("private/loopback/metadata"), "{raw}: {e}")
                }
                Ok(_) => panic!("{raw} must be rejected"),
            }
        }
    }

    #[test]
    fn returns_the_url_for_a_public_https_host() {
        let url = assert_public_http_url(
            "https://registry.example.test/path",
            PublicUrlOptions::default(),
        )
        .unwrap_or_else(|e| panic!("public url must pass: {e}"));
        assert_eq!(url.host_str(), Some("registry.example.test"));
    }

    #[test]
    fn private_host_block_is_gated_by_enforce_public_network() {
        assert!(
            assert_public_http_url(
                "http://127.0.0.1/",
                PublicUrlOptions { enforce_public_network: false }
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_unparseable_urls_with_redacted_message() {
        for raw in ["http://", "not a url"] {
            match assert_public_http_url(raw, PublicUrlOptions::default()) {
                Err(e) => assert!(e.to_string().contains("invalid URL"), "{raw}: {e}"),
                Ok(_) => panic!("{raw} must be rejected"),
            }
        }
    }

    #[tokio::test]
    async fn safe_fetch_rejects_schemes_and_private_literals_before_network() {
        let client = unenforced_client();

        let scheme_error =
            match safe_fetch(&client, "file:///etc/passwd", SafeFetchOptions::default()).await {
                Err(e) => e,
                Ok(_) => panic!("file scheme must be rejected"),
            };
        assert!(scheme_error.to_string().contains("unsupported URL scheme"));

        for raw in ["http://127.0.0.1/", "http://169.254.169.254/latest/"] {
            match safe_fetch(&client, raw, SafeFetchOptions::default()).await {
                Err(e) => {
                    assert!(e.to_string().contains("private/loopback/metadata"), "{raw}: {e}")
                }
                Ok(_) => panic!("{raw} must be rejected"),
            }
        }
    }

    #[tokio::test]
    async fn safe_fetch_rejects_initial_host_outside_allowlist_before_network() {
        let client = unenforced_client();
        let options = SafeFetchOptions {
            allowed_hosts: Some(vec!["good.test".to_owned()]),
            ..SafeFetchOptions::default()
        };
        match safe_fetch(&client, "https://evil.test/x", options).await {
            Err(e) => assert!(e.to_string().contains("redirected to disallowed host"), "{e}"),
            Ok(_) => panic!("disallowed host must be rejected"),
        }
    }

    #[test]
    fn redacts_url_credentials() {
        assert_eq!(
            redact_url_credentials("https://user:p%40ss@host.test/a?b=c#d"),
            "https://host.test/a?b=c#d"
        );
        assert_eq!(redact_url_credentials("https://user@host.test/a"), "https://host.test/a");
        assert_eq!(redact_url_credentials("https://host.test/a?b=c"), "https://host.test/a?b=c");
        assert_eq!(redact_url_credentials("http://user:pass@"), "http://");
    }

    #[test]
    fn inherits_url_credentials_only_same_host() {
        assert_eq!(
            inherit_url_credentials("https://host.test/pkg.tgz", "https://u:p%40w@host.test/npm"),
            "https://u:p%40w@host.test/pkg.tgz"
        );
        assert_eq!(
            inherit_url_credentials("https://other.test/pkg.tgz", "https://u:p@host.test/"),
            "https://other.test/pkg.tgz"
        );
        assert_eq!(
            inherit_url_credentials("https://a:b@host.test/x", "https://u:p@host.test/"),
            "https://a:b@host.test/x"
        );
        assert_eq!(
            inherit_url_credentials("https://host.test/x", "https://host.test/"),
            "https://host.test/x"
        );
        assert_eq!(inherit_url_credentials("not a url", "https://u:p@host.test/"), "not a url");
    }

    // ---- Loopback-server suite: exercises the manual redirect loop. ----

    struct RecordedHit {
        path: String,
        authorization: Option<String>,
    }

    struct TestServer {
        authority: String,
        hits: Arc<std::sync::Mutex<Vec<RecordedHit>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            302 => "Found",
            303 => "See Other",
            307 => "Temporary Redirect",
            _ => "Response",
        }
    }

    /// Canned route table entry for [`spawn_test_server`]:
    /// (path, status, response headers, response body).
    type TestRoute<'a> = (&'a str, u16, Vec<(&'a str, &'a str)>, &'a str);

    /// Owned counterpart moved into the server task (requires `'static`).
    type OwnedTestRoute = (String, u16, Vec<(String, String)>, String);

    async fn spawn_test_server<'a>(routes: Vec<TestRoute<'a>>) -> TestServer {
        let listener = match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(listener) => listener,
            Err(e) => panic!("bind failed: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(addr) => addr,
            Err(e) => panic!("local_addr failed: {e}"),
        };
        let routes: Vec<OwnedTestRoute> = routes
            .into_iter()
            .map(|(path, status, headers, body)| {
                (
                    path.to_owned(),
                    status,
                    headers.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
                    body.to_owned(),
                )
            })
            .collect();
        let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hit_log = Arc::clone(&hits);

        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let mut buffer: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let read = match socket.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.windows(4).any(|w| w == b"\r\n\r\n") || buffer.len() > 64 * 1024 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buffer).into_owned();
                let mut lines = text.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let path = request_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let authorization = lines.by_ref().take_while(|l| !l.is_empty()).find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("authorization").then(|| value.trim().to_owned())
                });

                if let Ok(mut log) = hit_log.lock() {
                    log.push(RecordedHit { path: path.clone(), authorization });
                }

                let route = routes.iter().find(|(route_path, _, _, _)| *route_path == path);
                let (status, extra_headers, body): (_, Vec<(String, String)>, _) = match route {
                    Some((_, s, hs, b)) => (*s, hs.clone(), b.clone()),
                    None => (200, vec![], "not-found".to_owned()),
                };
                let mut response = format!(
                    "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reason(status),
                    body.len()
                );
                for (name, value) in &extra_headers {
                    response.push_str(&format!("{name}: {value}\r\n"));
                }
                response.push_str("\r\n");
                response.push_str(&body);
                let bytes = response.as_bytes();
                let mut written = 0usize;
                while written < bytes.len() {
                    match socket.write(&bytes[written..]).await {
                        Ok(0) => break,
                        Ok(n) => written += n,
                        Err(_) => break,
                    }
                }
            }
        });

        TestServer { authority: format!("127.0.0.1:{}", addr.port()), hits, task }
    }

    fn seen_hits(server: &TestServer) -> Vec<(String, Option<String>)> {
        match server.hits.lock() {
            Ok(log) => {
                log.iter().map(|hit| (hit.path.clone(), hit.authorization.clone())).collect()
            }
            Err(_) => Vec::new(),
        }
    }

    #[tokio::test]
    async fn redirect_to_disallowed_host_is_rejected_per_hop() {
        let server = spawn_test_server(vec![(
            "/redirect-external",
            302,
            vec![("location", "http://evil.test/")],
            "",
        )])
        .await;
        let client = unenforced_client();
        let options = SafeFetchOptions {
            enforce_public_network: false,
            allowed_hosts: Some(vec![server.authority.clone()]),
            ..SafeFetchOptions::default()
        };
        match safe_fetch(
            &client,
            &format!("http://{}/redirect-external", server.authority),
            options,
        )
        .await
        {
            Err(e) => {
                assert!(e.to_string().contains("redirected to disallowed host: evil.test"), "{e}")
            }
            Ok(_) => panic!("external redirect must violate the allowlist"),
        }
    }

    #[tokio::test]
    async fn same_host_redirect_follows_through_to_final_200() {
        let server = spawn_test_server(vec![
            ("/redirect-local", 302, vec![("location", "/final")], ""),
            ("/final", 200, vec![], "ok"),
        ])
        .await;
        let client = unenforced_client();
        let options = SafeFetchOptions {
            enforce_public_network: false,
            allowed_hosts: Some(vec![server.authority.clone()]),
            ..SafeFetchOptions::default()
        };
        let response =
            safe_fetch(&client, &format!("http://{}/redirect-local", server.authority), options)
                .await
                .unwrap_or_else(|e| panic!("same-host redirect must succeed: {e}"));
        assert_eq!(response.status().as_u16(), 200);
        let bytes = response.bytes().await.unwrap_or_default();
        assert_eq!(&bytes[..], b"ok");
    }

    #[tokio::test]
    async fn exhausts_redirect_budget() {
        // The TS test's Bun.serve handler answers every path with the
        // redirect; route both endpoints so /start loops like the original.
        let server = spawn_test_server(vec![
            ("/start", 302, vec![("location", "/again")], ""),
            ("/again", 302, vec![("location", "/again")], ""),
        ])
        .await;
        let client = unenforced_client();
        let options = SafeFetchOptions {
            enforce_public_network: false,
            allowed_hosts: Some(vec![server.authority.clone()]),
            max_hops: 1,
            ..SafeFetchOptions::default()
        };
        match safe_fetch(&client, &format!("http://{}/start", server.authority), options).await {
            Err(e) => assert!(e.to_string().contains("too many redirects"), "{e}"),
            Ok(_) => panic!("redirect budget must terminate the loop"),
        }
    }

    #[tokio::test]
    async fn returns_3xx_without_location_header_instead_of_following() {
        let server = spawn_test_server(vec![("/x", 303, vec![], "see other")]).await;
        let client = unenforced_client();
        let options = SafeFetchOptions {
            enforce_public_network: false,
            allowed_hosts: Some(vec![server.authority.clone()]),
            ..SafeFetchOptions::default()
        };
        let response = safe_fetch(&client, &format!("http://{}/x", server.authority), options)
            .await
            .unwrap_or_else(|e| panic!("3xx without location must return: {e}"));
        assert_eq!(response.status().as_u16(), 303);
    }

    #[tokio::test]
    async fn credential_forwarding_semantics() {
        let client = unenforced_client();
        let auth_server = spawn_test_server(vec![("/auth", 200, vec![], "ok")]).await;
        let redirect_server = spawn_test_server(vec![
            ("/redirect-same-origin", 302, vec![("location", "/final")], ""),
            ("/final", 200, vec![], "ok"),
            ("/plain", 200, vec![], "ok"),
            ("/explicit", 200, vec![], "ok"),
        ])
        .await;
        let other = spawn_test_server(vec![("/landed", 200, vec![], "other ok")]).await;

        // The redirect host needs its target's port, so spawn it now.
        let cross_server = spawn_test_server(vec![(
            "/go",
            302,
            vec![("location", &format!("http://{}/landed", other.authority))],
            "",
        )])
        .await;

        let user_pass_at = format!("Basic {}", BASE64_STANDARD.encode("user:p@ss"));
        let plain_auth = format!("Basic {}", BASE64_STANDARD.encode("user:pass"));
        let base_options =
            || SafeFetchOptions { enforce_public_network: false, ..SafeFetchOptions::default() };

        // Lifts URL userinfo into a Basic Authorization header (decoded).
        safe_fetch(
            &client,
            &format!("http://user:p%40ss@{}/auth", auth_server.authority),
            base_options(),
        )
        .await
        .unwrap_or_else(|e| panic!("auth fetch failed: {e}"));
        assert_eq!(seen_hits(&auth_server), vec![("/auth".to_owned(), Some(user_pass_at))]);

        // Keeps the credentials across a same-origin redirect.
        safe_fetch(
            &client,
            &format!("http://user:pass@{}/redirect-same-origin", redirect_server.authority),
            base_options(),
        )
        .await
        .unwrap_or_else(|e| panic!("same-origin redirect failed: {e}"));
        assert_eq!(
            seen_hits(&redirect_server),
            vec![
                ("/redirect-same-origin".to_owned(), Some(plain_auth.clone())),
                ("/final".to_owned(), Some(plain_auth.clone())),
            ]
        );

        // Never replays the credentials across a cross-origin redirect.
        safe_fetch(
            &client,
            &format!("http://user:pass@{}/go", cross_server.authority),
            base_options(),
        )
        .await
        .unwrap_or_else(|e| panic!("cross-origin redirect failed: {e}"));
        assert_eq!(seen_hits(&other).last().map(|(_, auth)| auth.clone()), Some(None));

        // Sends no Authorization header when the URL carries no userinfo.
        safe_fetch(&client, &format!("http://{}/plain", redirect_server.authority), base_options())
            .await
            .unwrap_or_else(|e| panic!("plain fetch failed: {e}"));
        assert_eq!(seen_hits(&redirect_server).last().map(|(_, auth)| auth.clone()), Some(None));

        // An explicit Authorization header wins over URL userinfo.
        let mut headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str("Bearer token-123") {
            headers.insert(AUTHORIZATION, value);
        }
        safe_fetch(
            &client,
            &format!("http://user:pass@{}/explicit", redirect_server.authority),
            SafeFetchOptions {
                enforce_public_network: false,
                headers,
                ..SafeFetchOptions::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("explicit-header fetch failed: {e}"));
        assert_eq!(
            seen_hits(&redirect_server).last().map(|(_, auth)| auth.clone()),
            Some(Some("Bearer token-123".to_owned()))
        );
    }
}
