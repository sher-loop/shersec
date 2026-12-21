//! Parse scan ranges the way people type them, enumerate addresses, and find the local subnet.
//! Mirrors the Android app's Targets.kt: "a-b", "a to b", "a.b.c.d/nn", "a.b.c.*", short last-octet
//! ranges and comma/space lists. Only private (RFC 1918 / CGNAT / link-local) ranges are allowed.

use std::net::{Ipv4Addr, UdpSocket};

pub fn to_u32(a: Ipv4Addr) -> u32 {
    u32::from(a)
}
pub fn from_u32(n: u32) -> Ipv4Addr {
    Ipv4Addr::from(n)
}

/// 10/8, 172.16/12, 192.168/16, 100.64/10 (carrier-grade NAT), 169.254/16, 127/8 (loopback — own host).
pub fn is_private(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 169 && o[1] == 254)
        || o[0] == 127
}

/// The primary local IPv4, found by asking the OS which source address it would use (no packet is sent).
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Addresses of the /24 (or the given prefix) around `ip`, host addresses only.
pub fn hosts_of(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let p = prefix.clamp(8, 30);
    let mask: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    let net = to_u32(ip) & mask;
    let bcast = net | !mask;
    let mut out = Vec::new();
    let mut n = net + 1;
    while n < bcast {
        out.push(from_u32(n));
        n += 1;
    }
    out
}

fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

/// Expand one token into addresses. Returns None if the token is malformed.
fn expand_token(tok: &str) -> Option<Vec<Ipv4Addr>> {
    let t = tok.trim();
    if t.is_empty() {
        return Some(vec![]);
    }
    // CIDR a.b.c.d/nn
    if let Some((base, bits)) = t.split_once('/') {
        let ip = parse_ip(base)?;
        let p: u8 = bits.trim().parse().ok()?;
        if p > 32 {
            return None;
        }
        return Some(hosts_of(ip, p));
    }
    // Wildcard a.b.c.*
    if let Some(prefix) = t.strip_suffix(".*") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() == 3 {
            let a: u8 = parts[0].parse().ok()?;
            let b: u8 = parts[1].parse().ok()?;
            let c: u8 = parts[2].parse().ok()?;
            return Some((1..=254).map(|d| Ipv4Addr::new(a, b, c, d)).collect());
        }
        return None;
    }
    // Range a-b, with "b" possibly short (missing leading octets taken from "a").
    if let Some((lo, hi)) = t.split_once('-') {
        let a = parse_ip(lo)?;
        let hi = hi.trim();
        let b = if hi.contains('.') {
            // Fill missing leading octets of "hi" from "lo": "10.0.0.0-1.254" -> 10.0.1.254.
            let la: Vec<&str> = lo.trim().split('.').collect();
            let hp: Vec<&str> = hi.split('.').collect();
            if hp.len() > 4 || hp.len() == 0 {
                return None;
            }
            let mut full = la[..4 - hp.len()].to_vec();
            full.extend_from_slice(&hp);
            parse_ip(&full.join("."))?
        } else {
            // "10.0.0.10-50": only the last octet changes.
            let d: u8 = hi.parse().ok()?;
            let o = a.octets();
            Ipv4Addr::new(o[0], o[1], o[2], d)
        };
        let (lo_n, hi_n) = (to_u32(a), to_u32(b));
        if hi_n < lo_n || hi_n - lo_n > 65_535 {
            return None;
        }
        return Some((lo_n..=hi_n).map(from_u32).collect());
    }
    // Single address
    Some(vec![parse_ip(t)?])
}

/// Parse a whole spec (tokens split by comma or whitespace). Returns the de-duplicated, sorted
/// address list, or an error string naming the first non-local / malformed token.
pub fn parse_targets(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut all: Vec<Ipv4Addr> = Vec::new();
    for tok in spec.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        let addrs = expand_token(tok).ok_or_else(|| format!("'{tok}' is not a valid address or range"))?;
        if let Some(bad) = addrs.iter().find(|a| !is_private(**a)) {
            return Err(format!("{bad} is not a local address. Only private ranges can be scanned."));
        }
        all.extend(addrs);
    }
    all.sort_unstable();
    all.dedup();
    if all.len() > 65_535 {
        return Err(format!("that is {} addresses; at most 65535 per scan", all.len()));
    }
    Ok(all)
}
