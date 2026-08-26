//! Client IP resolution behind trusted proxies. Port of `apps/api/src/request-ip.ts`
//! (`resolveClientIp` + `compileTrustedProxies`); the byte-level IP parsing
//! leans on the standard library instead of hand-rolled parsers.

use std::net::IpAddr;
use std::sync::OnceLock;

use config::Env;

/// Sentinel returned when no transport information is available
/// (`UNKNOWN_CLIENT_IP`).
pub const UNKNOWN_CLIENT_IP: &str = "unknown";

/// One compiled trusted-proxy entry: a network address plus prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxyRange {
    addr: IpAddr,
    prefix_bits: u8,
}

/// Compile operator-supplied trusted-proxy entries (plain IPs or CIDR ranges)
/// once so per-request matching is a cheap prefix comparison. Entries that do
/// not parse are skipped; `API_TRUSTED_PROXIES` is validated at startup, so a
/// skip can only happen for hand-built lists in tests.
#[must_use]
pub fn compile_trusted_proxies(entries: &[String]) -> Vec<TrustedProxyRange> {
    entries.iter().filter_map(|e| parse_proxy_range(e)).collect()
}

fn env_trusted_proxies(env: &Env) -> &[TrustedProxyRange] {
    static CACHE: OnceLock<Vec<TrustedProxyRange>> = OnceLock::new();
    // The cache is keyed to nothing: Env is constructed once per process and
    // threaded everywhere, so the first caller's list is authoritative (same
    // as the TS module-level memo).
    CACHE.get_or_init(|| compile_trusted_proxies(&env.api.trusted_proxies))
}

/// Sources for [`resolve_client_ip`] (`ClientIpSources`).
#[derive(Debug, Clone)]
pub struct ClientIpSources<'a> {
    /// The transport-level peer address, if known.
    pub peer_address: Option<&'a str>,
    /// The raw `x-forwarded-for` header value, if present.
    pub forwarded_for: Option<&'a str>,
    pub trusted_proxies: &'a [TrustedProxyRange],
}

/// Resolve the client IP using the standard trusted-proxy algorithm:
///
/// - No peer address available: "unknown".
/// - Peer is not a trusted proxy: the peer IS the client; `x-forwarded-for`
///   is attacker-controlled input and is never consulted.
/// - Peer is a trusted proxy: walk `x-forwarded-for` right-to-left, skipping
///   trusted hops; the first untrusted address is the client. A malformed hop
///   reached during the walk yields "unknown" rather than misattributing, and
///   if every hop is trusted (or the header is absent) the peer is reported.
#[must_use]
pub fn resolve_client_ip(sources: &ClientIpSources<'_>) -> String {
    let Some(peer) = parse_candidate(sources.peer_address) else {
        return UNKNOWN_CLIENT_IP.to_owned();
    };
    if !is_trusted(peer, sources.trusted_proxies) {
        return peer.to_string();
    }

    if let Some(header) = sources.forwarded_for.map(str::trim).filter(|h| !h.is_empty()) {
        for hop in header.rsplit(',') {
            let Some(candidate) = parse_candidate(Some(hop)) else {
                return UNKNOWN_CLIENT_IP.to_owned();
            };
            if !is_trusted(candidate, sources.trusted_proxies) {
                return candidate.to_string();
            }
        }
    }
    peer.to_string()
}

/// The client IP for a request: the direct socket peer, or the right-most
/// untrusted `x-forwarded-for` hop when the peer is one of
/// `API_TRUSTED_PROXIES`. Returns "unknown" when no transport information is
/// available.
#[must_use]
pub fn client_ip(env: &Env, peer_address: Option<&str>, forwarded_for: Option<&str>) -> String {
    resolve_client_ip(&ClientIpSources {
        peer_address,
        forwarded_for,
        trusted_proxies: env_trusted_proxies(env),
    })
}

/// `client_ip`, but "unknown" mapped to `None` for optional columns.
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

fn parse_proxy_range(entry: &str) -> Option<TrustedProxyRange> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if let Some((addr, bits)) = entry.split_once('/') {
        let addr: IpAddr = addr.trim().parse().ok()?;
        let bits = bits.trim().parse::<u8>().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max {
            return None;
        }
        return Some(TrustedProxyRange { addr, prefix_bits: bits });
    }
    let addr: IpAddr = entry.parse().ok()?;
    let prefix_bits = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    Some(TrustedProxyRange { addr, prefix_bits })
}

fn parse_candidate(raw: Option<&str>) -> Option<IpAddr> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    // Collapse an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4 so
    // range matching agrees between textual forms (TS `normalizeMapped`).
    raw.parse::<IpAddr>().ok().map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

fn is_trusted(ip: IpAddr, ranges: &[TrustedProxyRange]) -> bool {
    ranges.iter().any(|range| range_contains(*range, ip))
}

fn range_contains(range: TrustedProxyRange, ip: IpAddr) -> bool {
    match (range.addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let bits = u32::from(net);
            let other = u32::from(ip);
            let shift = 32 - i32::from(range.prefix_bits);
            mask(bits, shift) == mask(other, shift)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let bits = u128::from(net);
            let other = u128::from(ip);
            let shift = 128 - i32::from(range.prefix_bits);
            mask(bits, shift) == mask(other, shift)
        }
        _ => false,
    }
}

fn mask<
    T: std::ops::Shl<i32, Output = T>
        + std::ops::Shr<i32, Output = T>
        + std::ops::BitAnd<Output = T>
        + From<u8>,
>(
    value: T,
    shift: i32,
) -> T {
    if shift <= 0 {
        return value;
    }
    (value >> shift) << shift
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
        assert!(is_trusted("2001:db8:1::1".parse().unwrap(), &ranges));
        assert!(!is_trusted("2001:db9::1".parse().unwrap(), &ranges));
    }
}
