//! Axum/config integration for shared trusted-proxy client IP resolution.

use std::net::SocketAddr;
use std::sync::OnceLock;

use axum::extract::ConnectInfo;
use config::Env;

pub use hooti_core::client_ip::{
    ClientIpSources, TrustedProxyRange, UNKNOWN_CLIENT_IP, compile_trusted_proxies,
    resolve_client_ip,
};

fn env_trusted_proxies(env: &Env) -> &[TrustedProxyRange] {
    static CACHE: OnceLock<Vec<TrustedProxyRange>> = OnceLock::new();
    CACHE.get_or_init(|| compile_trusted_proxies(&env.api.trusted_proxies))
}

/// Resolve client IP from explicit transport and forwarding sources.
#[must_use]
pub fn client_ip(env: &Env, peer_address: Option<&str>, forwarded_for: Option<&str>) -> String {
    resolve_client_ip(&ClientIpSources {
        peer_address,
        forwarded_for,
        trusted_proxies: env_trusted_proxies(env),
    })
}

/// Resolve the client IP directly from an Axum request.
#[must_use]
pub fn request_client_ip<B>(env: &Env, request: &axum::http::Request<B>) -> String {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip().to_string());
    let forwarded_for =
        request.headers().get("x-forwarded-for").and_then(|value| value.to_str().ok());
    client_ip(env, peer.as_deref(), forwarded_for)
}

/// `client_ip`, but the unknown sentinel mapped to `None`.
#[must_use]
pub fn client_ip_or_none(
    env: &Env,
    peer_address: Option<&str>,
    forwarded_for: Option<&str>,
) -> Option<String> {
    match client_ip(env, peer_address, forwarded_for) {
        ip if ip == UNKNOWN_CLIENT_IP => None,
        ip => Some(ip),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn proxies(entries: &[&str]) -> Vec<TrustedProxyRange> {
        compile_trusted_proxies(&entries.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn compiles_plain_ips_and_cidrs_and_skips_garbage() {
        let ranges = proxies(&["10.0.0.1", "10.1.0.0/16", "::1", "fd00::/8", "bogus"]);
        assert_eq!(ranges.len(), 4);
        assert!(proxies(&["10.0.0.0/33"]).is_empty());
        assert!(proxies(&["fd00::/129"]).is_empty());
    }

    #[test]
    fn untrusted_peer_is_the_client_and_header_is_never_consulted() {
        let ranges = proxies(&["10.0.0.0/8"]);
        let ip = resolve_client_ip(&ClientIpSources {
            peer_address: Some("203.0.113.7"),
            forwarded_for: Some("1.2.3.4"),
            trusted_proxies: &ranges,
        });
        assert_eq!(ip, "203.0.113.7");
    }

    #[test]
    fn trusted_peer_walks_forwarded_for_right_to_left() {
        let ranges = proxies(&["10.0.0.0/8"]);
        let ip = resolve_client_ip(&ClientIpSources {
            peer_address: Some("10.0.0.2"),
            forwarded_for: Some("203.0.113.9, 10.0.0.1"),
            trusted_proxies: &ranges,
        });
        assert_eq!(ip, "203.0.113.9");
    }

    #[test]
    fn all_trusted_hops_report_the_peer() {
        let ranges = proxies(&["10.0.0.0/8"]);
        let ip = resolve_client_ip(&ClientIpSources {
            peer_address: Some("10.0.0.2"),
            forwarded_for: Some("10.0.0.1"),
            trusted_proxies: &ranges,
        });
        assert_eq!(ip, "10.0.0.2");
    }

    #[test]
    fn malformed_hop_yields_unknown_instead_of_misattribution() {
        let ranges = proxies(&["10.0.0.0/8"]);
        let ip = resolve_client_ip(&ClientIpSources {
            peer_address: Some("10.0.0.2"),
            forwarded_for: Some("not-an-ip, 10.0.0.1"),
            trusted_proxies: &ranges,
        });
        assert_eq!(ip, UNKNOWN_CLIENT_IP);
    }

    #[test]
    fn missing_peer_is_unknown() {
        let ip = resolve_client_ip(&ClientIpSources {
            peer_address: None,
            forwarded_for: Some("1.2.3.4"),
            trusted_proxies: &[],
        });
        assert_eq!(ip, UNKNOWN_CLIENT_IP);
    }

    #[test]
    fn ipv4_mapped_ipv6_collapses_to_ipv4_range_matching() {
        let ranges = proxies(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(&ClientIpSources {
                peer_address: Some("::ffff:10.1.2.3"),
                forwarded_for: None,
                trusted_proxies: &ranges,
            }),
            "10.1.2.3"
        );
    }

    #[test]
    fn ipv6_prefixes_match_within_the_network() {
        let ranges = proxies(&["2001:db8::/32"]);
        assert_eq!(
            resolve_client_ip(&ClientIpSources {
                peer_address: Some("2001:db8:1::1"),
                forwarded_for: Some("2001:db9::2"),
                trusted_proxies: &ranges,
            }),
            "2001:db9::2"
        );
        assert_eq!(
            resolve_client_ip(&ClientIpSources {
                peer_address: Some("2001:db9::1"),
                forwarded_for: Some("2001:db9::2"),
                trusted_proxies: &ranges,
            }),
            "2001:db9::1"
        );
    }
}
