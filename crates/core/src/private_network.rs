//! Private / non-routable host classification for SSRF guards.
//!
//! Port of `packages/core/src/private-network.ts`: literal IPv4 and IPv6
//! hosts (including compressed forms and embedded IPv4 in NAT64, 6to4, and
//! RFC6052-style prefixes) are classified with manual range checks.

/// The four octets of an IPv4 literal.
type Ipv4Octets = [u8; 4];

/// The eight hextets of an expanded IPv6 literal.
type Ipv6Hextets = [u16; 8];

fn parse_ipv4_literal(hostname: &str) -> Option<Ipv4Octets> {
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    for (i, group) in hostname.split('.').enumerate() {
        if i >= 4 {
            return None;
        }
        let bytes = group.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        // No leading-zero rejection here on purpose: the TS source accepts
        // `01.2.3.4`-style literals (`\d{1,3}` + Number()), so we do too.
        let value = group.parse::<u32>().ok()?;
        if value > 255 {
            return None;
        }
        octets[idx] = value as u8;
        idx += 1;
    }
    if idx != 4 {
        return None;
    }
    Some(octets)
}

/// Whether the string merely *looks* like a dotted quad (shape check only).
fn looks_like_ipv4(hostname: &str) -> bool {
    let mut groups = 0usize;
    for group in hostname.split('.') {
        let bytes = group.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 || !bytes.iter().all(u8::is_ascii_digit) {
            return false;
        }
        groups += 1;
    }
    groups == 4
}

/// Expand an IPv6 literal into its eight hextets, accepting one `::`
/// compression and an optional trailing dotted-quad tail.
fn expand_ipv6_literal(hostname: &str) -> Option<Ipv6Hextets> {
    let text = hostname;

    // Rewrite a trailing embedded IPv4 tail to two hex hextets.
    if text.contains('.') {
        // TS regex `^(.*:)(quad)$` anchors the split at the LAST colon.
        let pos = text.rfind(':')?;
        let (prefix, dotted) = text.split_at(pos + 1);
        let octets = parse_ipv4_literal(dotted)?;
        let high = ((octets[0] as u16) << 8) | octets[1] as u16;
        let low = ((octets[2] as u16) << 8) | octets[3] as u16;
        // Rebuild from prefix plus the two hextets in hex form.
        let mut rebuilt = String::with_capacity(prefix.len() + 10);
        rebuilt.push_str(prefix);
        rebuilt.push_str(&format!("{high:x}:{low:x}"));
        return expand_hex_only(&rebuilt);
    }

    expand_hex_only(text)
}

/// Parse an already-hex-only IPv6 literal.
fn expand_hex_only(h: &str) -> Option<Ipv6Hextets> {
    let halves: Vec<&str> = h.split("::").collect();
    if halves.len() > 2 {
        return None;
    }

    let mut groups: Vec<u16> = Vec::with_capacity(8);
    for side in [halves.first().copied().unwrap_or(""), halves.get(1).copied().unwrap_or("")] {
        if side.is_empty() {
            continue;
        }
        for part in side.split(':') {
            let bytes = part.as_bytes();
            if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            groups.push(u16::from_str_radix(part, 16).ok()?);
        }
    }

    let explicit = groups.len();
    if halves.len() == 2 {
        // "::" must stand for at least one zero group (RFC 5952); node's
        // isIP likewise rejects a compressed form with all eight groups set.
        if explicit >= 8 {
            return None;
        }
    } else if explicit != 8 {
        return None;
    }

    // Rebuild: left groups, zero run (already zeroed), right groups.
    let mut result = [0u16; 8];
    let left_count = if halves[0].is_empty() { 0 } else { halves[0].split(':').count() };
    let right_count = explicit - left_count;
    result[..left_count].copy_from_slice(&groups[..left_count]);
    let right_start = 8 - right_count;
    result[right_start..].copy_from_slice(&groups[left_count..]);
    Some(result)
}

fn ipv4_octets_private([a, b, ..]: Ipv4Octets) -> bool {
    if a == 127 || a == 10 || a == 0 {
        return true;
    }
    if a == 169 && b == 254 {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    a >= 224
}

fn rfc6052_embedded_ipv4(bytes: &[u8], prefix_length: u8) -> Option<Ipv4Octets> {
    if prefix_length == 96 {
        return Some([bytes[12], bytes[13], bytes[14], bytes[15]]);
    }
    // Drop the reserved octet (index 8) of the u.b.u.b format first.
    let mut without_reserved = [0u8; 15];
    without_reserved[..8].copy_from_slice(&bytes[..8]);
    without_reserved[8..].copy_from_slice(&bytes[9..16]);
    let start = (prefix_length / 8) as usize;
    Some([
        without_reserved[start],
        without_reserved[start + 1],
        without_reserved[start + 2],
        without_reserved[start + 3],
    ])
}

fn embedded_ipv4_host(bytes: &[u8]) -> Option<Ipv4Octets> {
    let starts_with = |prefix: &[u8]| bytes.starts_with(prefix);

    // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (deprecated, all-zero high half).
    if starts_with(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff])
        || starts_with(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    {
        return Some([bytes[12], bytes[13], bytes[14], bytes[15]]);
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if starts_with(&[0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]) {
        return rfc6052_embedded_ipv4(bytes, 96);
    }
    // Local-use NAT64 64:ff9b:1::/48 (RFC 8215).
    if starts_with(&[0, 0x64, 0xff, 0x9b, 0, 1]) {
        return rfc6052_embedded_ipv4(bytes, 48);
    }
    // 6to4 2002::/16 carries the IPv4 address in bits 16-47.
    if bytes[0] == 0x20 && bytes[1] == 0x02 {
        return Some([bytes[2], bytes[3], bytes[4], bytes[5]]);
    }
    None
}

fn ipv6_hextets_private(hextets: Ipv6Hextets) -> bool {
    let first = hextets[0];
    if (0xfe80..=0xfebf).contains(&first)
        || (0xfec0..=0xfeff).contains(&first)
        || (0xfc00..=0xfdff).contains(&first)
        || (0xff00..=0xffff).contains(&first)
    {
        return true;
    }
    let bytes: Vec<u8> = hextets.iter().flat_map(|h| [(h >> 8) as u8, (h & 0xff) as u8]).collect();
    match embedded_ipv4_host(&bytes) {
        Some(v4) => ipv4_octets_private(v4),
        None => false,
    }
}

/// Classify an already-parsed IP address (used by DNS resolution guards).
pub fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => ipv4_octets_private(v4.octets()),
        std::net::IpAddr::V6(v6) => ipv6_hextets_private(v6.segments()),
    }
}

/// Literal hosts that must never be fetched server-side: loopback, private,
/// link-local, metadata, ULA, multicast, or reserved.
pub fn is_private_host(hostname: &str) -> bool {
    let stripped_start = hostname.strip_prefix('[').unwrap_or(hostname);
    let h = stripped_start.strip_suffix(']').unwrap_or(stripped_start).to_lowercase();

    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }

    if looks_like_ipv4(&h) {
        return match parse_ipv4_literal(&h) {
            Some(octets) => ipv4_octets_private(octets),
            None => true,
        };
    }

    match expand_ipv6_literal(&h) {
        Some(hextets) => ipv6_hextets_private(hextets),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_private_host;

    #[test]
    fn detects_private_and_non_routable_host_literals() {
        for host in [
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
            "172.20.0.5",
            "192.168.1.10",
            "169.254.169.254",
            "999.1.1.1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:a9fe:a9fe]",
            "64:ff9b::a9fe:a9fe",
            "[64:ff9b::169.254.169.254]",
            "64:ff9b:1:a9fe:a9:fe00::",
            "::a9fe:a9fe",
            "2002:a9fe:a9fe::",
            "fe81::1",
            "fec0::1",
        ] {
            assert!(is_private_host(host), "expected private: {host}");
        }
    }

    #[test]
    fn allows_public_host_literals() {
        for host in [
            "example.com",
            "93.184.216.34",
            "64:ff9b::0808:0808",
            "64:ff9b:1:808:8:800::",
            "::0808:0808",
            "2002:0808:0808::",
        ] {
            assert!(!is_private_host(host), "expected public: {host}");
        }
    }
}
