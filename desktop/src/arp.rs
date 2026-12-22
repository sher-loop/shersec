//! Read the OS ARP / neighbour table. A desktop keeps this table (filled by the connect sweep and
//! normal traffic), so it sees hosts that answer at layer 2 even when they drop every ping and TCP
//! probe — exactly the devices the unrooted Android app cannot see. This is the Part-1 fix.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::Command;

/// Normalise a MAC to lower-case colon form, or None for a null/broadcast/multicast address.
fn clean_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().replace('-', ":").to_ascii_lowercase();
    let bytes: Vec<&str> = mac.split(':').collect();
    if bytes.len() != 6 || bytes.iter().any(|b| b.len() != 2 || !b.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    // IPv4 multicast MACs (01:00:5e:...) are not hosts.
    if mac.starts_with("01:00:5e") || mac.starts_with("33:33") {
        return None;
    }
    Some(mac)
}

#[cfg(windows)]
fn read_table() -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    let Ok(o) = Command::new("arp").arg("-a").output() else { return out };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        if let (Ok(ip), Some(mac)) = (cols[0].parse::<Ipv4Addr>(), clean_mac(cols[1])) {
            out.insert(ip, mac);
        }
    }
    out
}

#[cfg(not(windows))]
fn read_table() -> HashMap<Ipv4Addr, String> {
    let mut out = HashMap::new();
    // Prefer the kernel's own file; fall back to `ip neigh` if it is missing.
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // IP, HWtype, Flags, HWaddress, Mask, Device
            if cols.len() >= 4 && cols[2] != "0x0" {
                if let (Ok(ip), Some(mac)) = (cols[0].parse::<Ipv4Addr>(), clean_mac(cols[3])) {
                    out.insert(ip, mac);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Ok(o) = Command::new("ip").args(["neigh", "show"]).output() {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            // 192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = cols.iter().position(|c| *c == "lladdr") {
                if let (Ok(ip), Some(mac)) = (cols[0].parse::<Ipv4Addr>(), cols.get(pos + 1).and_then(|m| clean_mac(m))) {
                    out.insert(ip, mac);
                }
            }
        }
    }
    out
}

/// The current ARP/neighbour table as IPv4 -> MAC.
pub fn table() -> HashMap<Ipv4Addr, String> {
    read_table()
}

/// The machine's default-gateway IPv4, if one can be read from the OS routing table.
#[cfg(windows)]
pub fn default_gateway() -> Option<Ipv4Addr> {
    let o = Command::new("ipconfig").output().ok()?;
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        if line.contains("Default Gateway") {
            if let Some(rest) = line.split(':').nth(1) {
                if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                    if !ip.is_unspecified() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub fn default_gateway() -> Option<Ipv4Addr> {
    if let Ok(o) = Command::new("ip").args(["route", "show", "default"]).output() {
        let text = String::from_utf8_lossy(&o.stdout);
        // default via 192.168.1.1 dev wlan0 ...
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = cols.iter().position(|c| *c == "via") {
                if let Some(ip) = cols.get(pos + 1).and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                    return Some(ip);
                }
            }
        }
    }
    None
}
