//! The vulnerability engine: name services, read the shared vulndb.json, turn a banner's product and
//! version into findings by range/exact match, and add a few non-intrusive "exposed service" notes.
//! Version matches are flagged confirmed=false — a banner cannot tell whether a distro back-ported a fix.

use crate::model::{CveRef, Finding, Host, Severity};
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::HashMap;

/// Human label for a finding family (mirrors the Android app's family labels).
pub fn family_label(family: &str) -> &'static str {
    match family {
        "REMOTE_ACCESS" => "Remote access",
        "NETWORK" => "Network gear",
        "WIFI" => "Wi-Fi",
        "WINDOWS" => "Windows & SMB",
        "SSH" => "SSH",
        "TLS" => "SSL / TLS",
        "WEB" => "Web servers",
        "DATABASES" => "Databases & caches",
        "IOT" => "IoT & embedded",
        "CONTAINERS" => "Containers & DevOps",
        "UNSUPPORTED" => "Unsupported software",
        "SOFTWARE" => "Vulnerable software (CVE)",
        "SERVICES" => "Network services",
        "LOCAL" => "Local / credentialed",
        "CONFIG" => "Configuration",
        "VERSION" => "Vulnerable software (CVE)",
        _ => "General / informational",
    }
}

/// A priority (0.1–10), VPR-style: CVSS, raised for known-exploited and likely-exploited (EPSS).
pub fn priority_of(cvss: f64, kev: bool, epss: f64) -> f64 {
    let mut p = cvss;
    if kev {
        p = (p + 1.5).max(9.0);
    }
    p += epss * 1.5;
    (p.clamp(0.1, 10.0) * 10.0).round() / 10.0
}

fn priority_from_severity(s: Severity) -> f64 {
    match s {
        Severity::Critical => 8.0,
        Severity::High => 6.0,
        Severity::Medium => 4.0,
        Severity::Low => 2.0,
        Severity::Info => 0.5,
    }
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 | 8080 | 8000 | 8008 | 8081 | 8088 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 | 8443 => "https",
        445 => "microsoft-ds",
        465 | 587 => "smtps",
        515 => "printer",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1025 => "msrpc",
        1433 => "ms-sql",
        1883 => "mqtt",
        2179 => "vmrdp",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "ms-wbt",
        5000 => "upnp",
        5357 => "wsdapi",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        7000 => "http-alt",
        7547 => "cwmp",
        9090 => "http-admin",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        32400 => "plex",
        62078 => "itunes",
        _ => "tcp",
    }
}

// ---- version comparison ------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
enum Tok {
    Num(u64),
    Str(String),
}

fn tokenize(v: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut num = String::new();
    let mut alpha = String::new();
    let flush_num = |num: &mut String, out: &mut Vec<Tok>| {
        if !num.is_empty() {
            out.push(Tok::Num(num.parse().unwrap_or(0)));
            num.clear();
        }
    };
    let flush_alpha = |alpha: &mut String, out: &mut Vec<Tok>| {
        if !alpha.is_empty() {
            out.push(Tok::Str(std::mem::take(alpha)));
        }
    };
    for c in v.chars() {
        if c == '.' || c == '-' || c == '_' {
            flush_num(&mut num, &mut out);
            flush_alpha(&mut alpha, &mut out);
        } else if c.is_ascii_digit() {
            flush_alpha(&mut alpha, &mut out);
            num.push(c);
        } else {
            flush_num(&mut num, &mut out);
            alpha.push(c);
        }
    }
    flush_num(&mut num, &mut out);
    flush_alpha(&mut alpha, &mut out);
    out
}

/// Compare two dotted versions ("8.9p1", "2.9.9", "1.1.1k"). A plain prefix sorts below a suffixed
/// one (8.9 < 8.9p1); release-candidate suffixes are not special-cased (a documented simplification).
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (tokenize(a), tokenize(b));
    for i in 0..ta.len().max(tb.len()) {
        match (ta.get(i), tb.get(i)) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let o = match (x, y) {
                    (Tok::Num(m), Tok::Num(n)) => m.cmp(n),
                    (Tok::Str(m), Tok::Str(n)) => m.cmp(n),
                    (Tok::Num(_), Tok::Str(_)) => Ordering::Less,
                    (Tok::Str(_), Tok::Num(_)) => Ordering::Greater,
                };
                if o != Ordering::Equal {
                    return o;
                }
            }
        }
    }
    Ordering::Equal
}

// ---- database ----------------------------------------------------------------------------------

#[derive(Deserialize)]
struct Product {
    name: String,
    #[serde(default)]
    ranges: Vec<Vec<Option<String>>>, // [cve, startIncl, startExcl, endExcl, endIncl]
    #[serde(default)]
    exact: HashMap<String, String>, // cve -> space-separated exact versions
}

#[derive(Deserialize)]
pub struct VulnDb {
    #[serde(default)]
    #[allow(dead_code)] // kept for provenance / future display
    pub version: String,
    products: HashMap<String, Product>,
    #[serde(default)]
    cves: HashMap<String, serde_json::Value>,
    #[serde(default)]
    kev: HashMap<String, serde_json::Value>,
    #[serde(default)]
    epss: HashMap<String, f64>,
}

impl VulnDb {
    #[allow(dead_code)] // the binary embeds the DB; load() is for running against an external file
    pub fn load(path: &std::path::Path) -> std::io::Result<VulnDb> {
        Self::parse(&std::fs::read(path)?)
    }

    pub fn parse(bytes: &[u8]) -> std::io::Result<VulnDb> {
        serde_json::from_slice(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn product_count(&self) -> usize {
        self.products.len()
    }

    fn cvss(&self, cve: &str) -> Option<f64> {
        self.cves.get(cve)?.get(0)?.as_f64()
    }
    fn cve_summary(&self, cve: &str) -> Option<String> {
        self.cves.get(cve)?.get(2)?.as_str().map(|s| s.to_string())
    }
    fn is_kev(&self, cve: &str) -> bool {
        self.kev.contains_key(cve)
    }
    fn epss(&self, cve: &str) -> Option<f64> {
        self.epss.get(cve).copied()
    }

    /// CVE ids affecting `version` of product key `key`.
    fn match_product(&self, key: &str, version: &str) -> Vec<String> {
        let Some(p) = self.products.get(key) else { return vec![] };
        let mut hits: Vec<String> = Vec::new();
        for r in &p.ranges {
            let Some(Some(cve)) = r.get(0) else { continue };
            let start_incl = r.get(1).and_then(|o| o.as_deref());
            let start_excl = r.get(2).and_then(|o| o.as_deref());
            let end_excl = r.get(3).and_then(|o| o.as_deref());
            let end_incl = r.get(4).and_then(|o| o.as_deref());
            let ok = start_incl.map_or(true, |s| cmp_version(version, s) != Ordering::Less)
                && start_excl.map_or(true, |s| cmp_version(version, s) == Ordering::Greater)
                && end_excl.map_or(true, |s| cmp_version(version, s) == Ordering::Less)
                && end_incl.map_or(true, |s| cmp_version(version, s) != Ordering::Greater);
            // A range with no bounds at all would match everything — require at least one bound.
            let bounded = start_incl.is_some() || start_excl.is_some() || end_excl.is_some() || end_incl.is_some();
            if ok && bounded {
                hits.push(cve.clone());
            }
        }
        for (cve, versions) in &p.exact {
            if versions.split_whitespace().any(|v| cmp_version(version, v) == Ordering::Equal) {
                hits.push(cve.clone());
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }

    /// Build one summarising finding for a product+version seen on a port.
    fn version_finding(&self, key: &str, version: &str, port: u16) -> Option<Finding> {
        let cves = self.match_product(key, version);
        if cves.is_empty() {
            return None;
        }
        let name = self.products.get(key).map(|p| p.name.clone()).unwrap_or_else(|| key.to_string());
        let mut scored: Vec<(String, f64, bool, f64)> = cves
            .iter()
            .map(|c| (c.clone(), self.cvss(c).unwrap_or(0.0), self.is_kev(c), self.epss(c).unwrap_or(0.0)))
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal));
        let max_cvss = scored.first().map(|s| s.1).unwrap_or(0.0);
        let any_kev = scored.iter().any(|s| s.2);
        let severity = if any_kev {
            Severity::Critical
        } else {
            sev_from_cvss(max_cvss)
        };
        let top: Vec<String> = scored
            .iter()
            .take(8)
            .map(|(c, cvss, kev, epss)| {
                let mut s = c.clone();
                if *cvss > 0.0 {
                    s.push_str(&format!(" (CVSS {cvss:.1}"));
                    if *kev {
                        s.push_str(", KEV");
                    }
                    if *epss >= 0.1 {
                        s.push_str(&format!(", EPSS {:.0}%", epss * 100.0));
                    }
                    s.push(')');
                }
                s
            })
            .collect();
        let more = if cves.len() > 8 { format!(" … and {} more", cves.len() - 8) } else { String::new() };
        let epss_max = scored.iter().map(|s| s.3).fold(0.0_f64, f64::max);
        let priority = priority_of(max_cvss, any_kev, epss_max);
        // Per-CVE detail rows for the issue's CVE table (highest CVSS first, capped).
        let cve_details: Vec<CveRef> = scored
            .iter()
            .take(40)
            .map(|(c, cvss, kev, epss)| CveRef {
                id: c.clone(),
                cvss: if *cvss > 0.0 { Some(*cvss) } else { None },
                kev: *kev,
                epss: if *epss > 0.0 { Some(*epss) } else { None },
                summary: self.cve_summary(c),
                fix: None,
            })
            .collect();
        Some(Finding {
            severity,
            title: format!("{name} {version} — {} known CVE(s)", cves.len()),
            detail: format!(
                "The banner reports {name} {version}. The vulnerability database lists {} CVE(s) affecting that version:\n{}{}",
                cves.len(),
                top.join("\n"),
                more
            ),
            port: Some(port),
            plugin_id: format!("ver:{key}:{port}"),
            family: "SOFTWARE".to_string(),
            cvss: if max_cvss > 0.0 { Some(max_cvss) } else { None },
            cves: scored.into_iter().map(|s| s.0).collect(),
            kev: any_kev,
            epss: if epss_max > 0.0 { Some(epss_max) } else { None },
            priority: Some(priority),
            solution: Some(format!("Update {name} to a fixed release, or confirm your build has back-ported patches.")),
            evidence: None,
            confirmed: false,
            see_also: vec![],
            cve_details,
        })
    }

    /// All findings for a host: version→CVE matches from banners, plus the non-intrusive plugin engine
    /// (port, banner and probe-fact rules — the same checks the Android app runs).
    pub fn assess(&self, host: &mut Host) {
        let mut findings: Vec<Finding> = Vec::new();
        for p in &host.open_ports {
            if let Some(banner) = &p.banner {
                for (key, version) in detect(p.port, banner) {
                    if let Some(f) = self.version_finding(&key, &version, p.port) {
                        findings.push(f);
                    }
                }
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        findings.extend(crate::plugins::evaluate(host, now));
        findings.sort_by(|a, b| b.severity.cmp(&a.severity));
        host.findings = findings;
    }
}

pub fn sev_from_cvss(c: f64) -> Severity {
    if c >= 9.0 {
        Severity::Critical
    } else if c >= 7.0 {
        Severity::High
    } else if c >= 4.0 {
        Severity::Medium
    } else if c > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

/// Pull a version string that follows a marker in a banner: digits, dots and lower-case patch
/// letters ("8.9p1", "1.1.1k"), stopping at the first space, paren or other separator.
fn after(banner: &str, marker: &str) -> Option<String> {
    let i = banner.find(marker)? + marker.len();
    let rest = &banner[i..];
    let v: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || c.is_ascii_lowercase())
        .collect();
    let v = v.trim_matches('.').to_string();
    if v.chars().next().map_or(false, |c| c.is_ascii_digit()) {
        Some(v)
    } else {
        None
    }
}

/// Map a port + banner to (product-key, version) pairs the database understands.
pub fn detect(port: u16, banner: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let b = banner;
    let mut push = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            if !v.is_empty() {
                out.push((k.to_string(), v));
            }
        }
    };
    if b.contains("OpenSSH_") {
        push("openbsd:openssh", after(b, "OpenSSH_"));
    }
    if b.to_ascii_lowercase().contains("dropbear_") {
        let low = b.to_ascii_lowercase();
        push("dropbear_ssh_project:dropbear_ssh", after(&low, "dropbear_"));
    }
    if b.contains("Apache/") {
        push("apache:http_server", after(b, "Apache/"));
    }
    if b.contains("nginx/") {
        push("f5:nginx", after(b, "nginx/"));
    }
    if b.contains("lighttpd/") {
        push("lighttpd:lighttpd", after(b, "lighttpd/"));
    }
    if b.contains("Microsoft-IIS/") {
        push("microsoft:internet_information_services", after(b, "Microsoft-IIS/"));
    }
    if b.contains("PHP/") {
        push("php:php", after(b, "PHP/"));
    }
    if b.contains("Werkzeug/") {
        push("palletsprojects:werkzeug", after(b, "Werkzeug/"));
    }
    if b.contains("squid/") {
        push("squid-cache:squid", after(b, "squid/"));
    }
    if b.contains("GoAhead/") {
        push("embedthis:goahead", after(b, "GoAhead/"));
    }
    if b.contains("RomPager/") {
        push("allegrosoft:rompager", after(b, "RomPager/"));
    }
    if b.contains("MiniUPnPd/") {
        push("miniupnp_project:miniupnpd", after(b, "MiniUPnPd/"));
    }
    if b.contains("OpenSSL/") {
        push("openssl:openssl", after(b, "OpenSSL/"));
    }
    // FTP / SMTP greetings
    if b.contains("ProFTPD ") {
        push("proftpd:proftpd", after(b, "ProFTPD "));
    }
    if b.contains("vsFTPd ") {
        push("vsftpd_project:vsftpd", after(b, "vsFTPd "));
    }
    if b.contains("Exim ") {
        push("exim:exim", after(b, "Exim "));
    }
    // MySQL / MariaDB greeting (port 3306): version string sits near the start of the handshake.
    if port == 3306 {
        if b.contains("MariaDB") {
            push("mariadb:mariadb", after(b, "-"));
        } else if let Some(v) = b.split(|c: char| !(c.is_ascii_digit() || c == '.')).find(|s| s.matches('.').count() >= 2 && !s.is_empty()) {
            push("oracle:mysql", Some(v.to_string()));
        }
    }
    out
}

/// Load the vulnerability database. Preference order: an explicit `--vulndb` path, a `vulndb.json`
/// sidecar beside the executable, a `vulndb.json` in the working directory, then the built-in copy.
/// This is the "vulnerability database" option: drop in a newer `vulndb.json` (for example one exported
/// from the phone app) to update detection without rebuilding. Returns the database and a source note.
pub fn load_db(explicit: Option<&str>) -> (VulnDb, String) {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(p) = explicit {
        candidates.push(std::path::PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("vulndb.json"));
        }
    }
    candidates.push(std::path::PathBuf::from("vulndb.json"));
    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(db) = VulnDb::parse(&bytes) {
                let note = format!("{} ({} products)", path.display(), db.product_count());
                return (db, note);
            }
        }
    }
    let db = VulnDb::parse(crate::VULNDB).expect("built-in vulndb must parse");
    let note = format!("built-in ({} products)", db.product_count());
    (db, note)
}

/// A non-intrusive note for a plainly exposed service (superseded by the plugin engine; kept for tests/fallback).
#[allow(dead_code)]
fn exposure(port: u16) -> Option<Finding> {
    let (sev, title, detail) = match port {
        23 => (Severity::High, "Telnet exposed", "Telnet carries logins and data in clear text. Disable it and use SSH."),
        6379 => (Severity::Medium, "Redis reachable", "Redis is reachable over the network. Confirm it requires authentication and is not bound to a public interface."),
        11211 => (Severity::Medium, "memcached reachable", "memcached is reachable. If it is open without auth it can leak data and be abused for amplification."),
        5900 => (Severity::Medium, "VNC exposed", "VNC is reachable over the network. Ensure it needs a strong password and is tunnelled."),
        3389 => (Severity::Low, "RDP exposed", "Remote Desktop is reachable from the network. Restrict it to a VPN or trusted hosts."),
        445 | 139 => (Severity::Info, "SMB reachable", "Windows file sharing is reachable. Make sure shares require authentication and SMBv1 is off."),
        3306 | 5432 | 1433 | 27017 => (Severity::Low, "Database port exposed", "A database port is reachable from the network. Databases should not be exposed to the LAN at large."),
        9200 => (Severity::Medium, "Elasticsearch reachable", "Elasticsearch is reachable. Ensure it is not open without authentication."),
        _ => return None,
    };
    let family = match port {
        23 | 3389 | 5900 => "REMOTE_ACCESS",
        6379 | 11211 | 9200 | 3306 | 5432 | 1433 | 27017 => "DATABASES",
        445 | 139 => "WINDOWS",
        _ => "SERVICES",
    };
    Some(Finding {
        severity: sev,
        title: title.to_string(),
        detail: detail.to_string(),
        port: Some(port),
        plugin_id: format!("expose:{port}"),
        family: family.to_string(),
        cvss: None,
        cves: vec![],
        kev: false,
        epss: None,
        priority: Some(priority_from_severity(sev)),
        solution: None,
        evidence: Some(format!("TCP port {port} is open.")),
        confirmed: true,
        see_also: vec![],
        cve_details: vec![],
    })
}
