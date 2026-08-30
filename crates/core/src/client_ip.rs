//! Trusted-proxy-aware client IP resolution shared by API and SSR surfaces.

use std::net::IpAddr;

/// Sentinel returned when no transport information is available.
pub const UNKNOWN_CLIENT_IP: &str = "unknown";

/// One compiled trusted-proxy entry: a network address plus prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxyRange {
    addr: IpAddr,
    prefix_bits: u8,
}

/// Sources used to resolve one request's client address.
#[derive(Debug, Clone)]
pub struct ClientIpSources<'a> {
    pub peer_address: Option<&'a str>,
    pub forwarded_for: Option<&'a str>,
    pub trusted_proxies: &'a [TrustedProxyRange],
}

/// Compile plain IPs and CIDR ranges. Invalid entries are skipped; runtime
/// configuration validates them before this seam.
#[must_use]
pub fn compile_trusted_proxies(entries: &[String]) -> Vec<TrustedProxyRange> {
    entries.iter().filter_map(|entry| parse_proxy_range(entry)).collect()
}

/// Resolve a direct peer, or the right-most untrusted forwarded hop when the
/// direct peer is trusted. Forwarding input from untrusted peers is ignored.
#[must_use]
pub fn resolve_client_ip(sources: &ClientIpSources<'_>) -> String {
    let Some(peer) = parse_candidate(sources.peer_address) else {
        return UNKNOWN_CLIENT_IP.to_owned();
    };
    if !is_trusted(peer, sources.trusted_proxies) {
        return peer.to_string();
    }
    if let Some(header) = sources.forwarded_for.map(str::trim).filter(|header| !header.is_empty()) {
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

fn parse_proxy_range(entry: &str) -> Option<TrustedProxyRange> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if let Some((addr, bits)) = entry.split_once('/') {
        let addr: IpAddr = addr.trim().parse().ok()?;
        let prefix_bits = bits.trim().parse::<u8>().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        return (prefix_bits <= max).then_some(TrustedProxyRange { addr, prefix_bits });
    }
    let addr: IpAddr = entry.parse().ok()?;
    let prefix_bits = if addr.is_ipv4() { 32 } else { 128 };
    Some(TrustedProxyRange { addr, prefix_bits })
}

fn parse_candidate(raw: Option<&str>) -> Option<IpAddr> {
    raw?.trim().parse::<IpAddr>().ok().map(|ip| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

fn is_trusted(ip: IpAddr, ranges: &[TrustedProxyRange]) -> bool {
    ranges.iter().any(|range| range_contains(*range, ip))
}

fn range_contains(range: TrustedProxyRange, ip: IpAddr) -> bool {
    match (range.addr, ip) {
        (IpAddr::V4(network), IpAddr::V4(candidate)) => {
            let shift = 32 - i32::from(range.prefix_bits);
            mask(u32::from(network), shift) == mask(u32::from(candidate), shift)
        }
        (IpAddr::V6(network), IpAddr::V6(candidate)) => {
            let shift = 128 - i32::from(range.prefix_bits);
            mask(u128::from(network), shift) == mask(u128::from(candidate), shift)
        }
        _ => false,
    }
}

fn mask<T>(value: T, shift: i32) -> T
where
    T: std::ops::Shl<i32, Output = T> + std::ops::Shr<i32, Output = T>,
{
    if shift <= 0 { value } else { (value >> shift) << shift }
}
