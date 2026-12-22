//! Port of the Android app's non-intrusive plugin engine (Plugins.kt + the port-based GearPlugins).
//!
//! Each rule turns a host's open ports, banners and probe "facts" into findings — the same ids,
//! titles, severities and advice the phone uses, so the desktop reports read identically. Rules come
//! in three kinds:
//!   * port rules   — fire from the connect scan alone (e.g. Redis reachable on 6379);
//!   * banner rules — fire from a grabbed banner (e.g. SSH-1, Boa, anonymous FTP);
//!   * fact rules   — fire only once an active service probe (probes.rs) has filled a fact such as
//!                    `redis.6379.auth=none`. They stay dormant and harmless until then.
//!
//! Nothing here logs in, guesses a password, injects or exploits — it only reasons over what the
//! safe checks already observed.

use crate::model::{Finding, Host, Severity};
use crate::vuln::priority_of;

const KEV_URL: &str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

/// Gear device-type names (a router/firewall/switch/AP), for the gear rules.
fn is_gear_kind(kind: &str) -> bool {
    matches!(kind, "ROUTER" | "FIREWALL" | "SWITCH" | "ACCESS_POINT")
}

/// A read-only view of one host, mirroring the app's `Ctx`.
struct Ctx<'a> {
    host: &'a Host,
    now: u64,
}

impl<'a> Ctx<'a> {
    fn has(&self, port: u16) -> bool {
        self.host.open_ports.iter().any(|p| p.port == port)
    }
    fn banner(&self, port: u16) -> Option<&str> {
        self.host.open_ports.iter().find(|p| p.port == port).and_then(|p| p.banner.as_deref())
    }
    fn fact(&self, ns: &str, port: u16, name: &str) -> Option<&str> {
        self.host.facts.get(&format!("{ns}.{port}.{name}")).map(|s| s.as_str())
    }
    fn f(&self, key: &str) -> Option<&str> {
        self.host.facts.get(key).map(|s| s.as_str())
    }
    /// Ports that have facts in a namespace, e.g. "tls" -> ports with tls.<port>.* facts.
    fn ports(&self, ns: &str) -> Vec<u16> {
        let pre = format!("{ns}.");
        let mut v: Vec<u16> = self
            .host
            .facts
            .keys()
            .filter(|k| k.starts_with(&pre))
            .filter_map(|k| k.split('.').nth(1).and_then(|s| s.parse().ok()))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
    fn is_tls(&self, port: u16) -> bool {
        self.host.facts.contains_key(&format!("tls.{port}.proto"))
            || self.banner(port).map_or(false, |b| b.starts_with("TLS:"))
    }
    fn is_gear(&self) -> bool {
        self.host.is_gateway || is_gear_kind(&self.host.kind)
    }
    /// A comma-separated ssh fact as a list of non-empty algorithm names.
    fn list(&self, port: u16, name: &str) -> Vec<String> {
        self.fact("ssh", port, name)
            .map(|s| s.split(',').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect())
            .unwrap_or_default()
    }
}

/// One detection, mirroring the app's `Hit`.
struct Hit {
    port: Option<u16>,
    evidence: Option<String>,
    detail: Option<String>,
    severity: Option<Severity>,
    confirmed: bool,
    title: Option<String>,
    id_suffix: Option<String>,
    cvss: Option<f64>,
}

impl Hit {
    fn at(port: u16) -> Hit {
        Hit::base(Some(port))
    }
    fn host() -> Hit {
        Hit::base(None)
    }
    fn base(port: Option<u16>) -> Hit {
        Hit { port, evidence: None, detail: None, severity: None, confirmed: true, title: None, id_suffix: None, cvss: None }
    }
    fn ev(mut self, e: impl Into<String>) -> Hit {
        self.evidence = Some(e.into());
        self
    }
    fn evo(mut self, e: Option<String>) -> Hit {
        self.evidence = e;
        self
    }
    fn unconfirmed(mut self) -> Hit {
        self.confirmed = false;
        self
    }
    fn with_confirmed(mut self, b: bool) -> Hit {
        self.confirmed = b;
        self
    }
}

/// Plugin metadata (everything but the detection closure).
struct Meta {
    id: &'static str,
    family: &'static str,
    sev: Severity,
    title: &'static str,
    syn: &'static str,
    sol: &'static str,
    see: &'static [&'static str],
    cves: &'static [&'static str],
    cvss: Option<f64>,
    exploit: f64,
}

/// Base score used for priority when a rule has no CVSS (mirrors priorityFromSeverity).
fn sev_base(s: Severity) -> f64 {
    match s {
        Severity::Critical => 8.0,
        Severity::High => 6.0,
        Severity::Medium => 4.0,
        Severity::Low => 2.0,
        Severity::Info => 0.5,
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Turn a rule's metadata + its hits into findings.
fn emit(out: &mut Vec<Finding>, m: &Meta, hits: Vec<Hit>) {
    for h in hits {
        let sev = h.severity.unwrap_or(m.sev);
        let cvss = h.cvss.or(m.cvss);
        let base = cvss.unwrap_or_else(|| sev_base(sev));
        let priority = priority_of(base, false, m.exploit);
        let plugin_id = match &h.id_suffix {
            Some(s) => format!("{}-{}", m.id, s),
            None => m.id.to_string(),
        };
        out.push(Finding {
            severity: sev,
            title: h.title.unwrap_or_else(|| m.title.to_string()),
            detail: h.detail.unwrap_or_else(|| m.syn.to_string()),
            port: h.port,
            plugin_id,
            family: m.family.to_string(),
            cvss,
            cves: m.cves.iter().map(|s| s.to_string()).collect(),
            kev: false,
            epss: None,
            priority: Some(priority),
            solution: Some(m.sol.to_string()),
            evidence: h.evidence,
            confirmed: h.confirmed,
            see_also: m.see.iter().map(|s| s.to_string()).collect(),
            cve_details: vec![],
        });
    }
}

/// A plain "this port is open" rule, with an optional skip predicate.
fn port_rule(c: &Ctx, out: &mut Vec<Finding>, m: &Meta, ports: &[u16], skip: impl Fn(&Ctx, u16) -> bool) {
    let hits: Vec<Hit> = ports
        .iter()
        .filter(|&&p| c.has(p) && !skip(c, p))
        .map(|&p| Hit::at(p).evo(c.banner(p).map(|b| truncate(b, 140))))
        .collect();
    emit(out, m, hits);
}

fn never(_: &Ctx, _: u16) -> bool {
    false
}

/// yyyy-mm-dd for an epoch-millisecond timestamp (civil date, UTC).
fn day(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// All non-intrusive findings for one host.
pub fn evaluate(host: &Host, now: u64) -> Vec<Finding> {
    let c = Ctx { host, now };
    let mut out: Vec<Finding> = Vec::new();
    remote(&c, &mut out);
    windows(&c, &mut out);
    ssh(&c, &mut out);
    tls(&c, &mut out);
    web(&c, &mut out);
    databases(&c, &mut out);
    containers(&c, &mut out);
    iot(&c, &mut out);
    services(&c, &mut out);
    gear(&c, &mut out);
    out
}

// ====================================================================== remote access
fn remote(c: &Ctx, out: &mut Vec<Finding>) {
    port_rule(c, out, &Meta { id: "IS-TELNET", family: "REMOTE_ACCESS", sev: Severity::High, title: "Telnet server exposed",
        syn: "Telnet sends logins and commands in cleartext. Devices with Telnet open are a common botnet target (Mirai).",
        sol: "Disable Telnet and use SSH. On IoT devices, update the firmware or block port 23.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.5 }, &[23, 2323], never);
    port_rule(c, out, &Meta { id: "IS-RDP", family: "REMOTE_ACCESS", sev: Severity::Medium, title: "Remote Desktop (RDP) exposed",
        syn: "Remote Desktop is reachable from the network and is a frequent brute-force and exploit target.",
        sol: "Limit RDP to admin hosts with the firewall or a VPN, require Network Level Authentication and keep Windows patched.",
        see: &["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"], cves: &[], cvss: Some(5.0), exploit: 0.0 }, &[3389], never);

    let m = Meta { id: "IS-RDP-NLA", family: "REMOTE_ACCESS", sev: Severity::Medium, title: "RDP does not require Network Level Authentication",
        syn: "The server accepts RDP sessions without NLA, so anyone can reach the Windows login screen and pre-authentication bugs are exposed.",
        sol: "Enable 'Require user authentication for remote connections by using Network Level Authentication' in System Properties or Group Policy.",
        see: &[], cves: &[], cvss: Some(5.1), exploit: 0.0 };
    emit(out, &m, c.ports("rdp").into_iter().filter(|&p| c.fact("rdp", p, "nla") == Some("optional")).map(Hit::at).collect());

    let m = Meta { id: "IS-RDP-STDSEC", family: "REMOTE_ACCESS", sev: Severity::Medium, title: "RDP allows Standard RDP Security",
        syn: "The server accepts the legacy RDP encryption layer instead of TLS, which can be intercepted by a man in the middle.",
        sol: "Set the RDP security layer to SSL/TLS (or Negotiate with NLA) in Group Policy.", see: &[], cves: &[], cvss: Some(5.1), exploit: 0.0 };
    emit(out, &m, c.ports("rdp").into_iter().filter(|&p| c.fact("rdp", p, "stdsec") == Some("true")).map(Hit::at).collect());

    let m = Meta { id: "IS-VNC-NOAUTH", family: "REMOTE_ACCESS", sev: Severity::Critical, title: "VNC server without authentication",
        syn: "The VNC server offers the 'None' security type: anyone on the network can view and control the screen.",
        sol: "Set a VNC password or disable the VNC server.", see: &[], cves: &[], cvss: Some(10.0), exploit: 1.0 };
    emit(out, &m, c.ports("vnc").into_iter().filter(|&p| c.fact("vnc", p, "auth") == Some("none"))
        .map(|p| Hit::at(p).evo(c.fact("vnc", p, "types").map(|s| s.to_string()))).collect());

    port_rule(c, out, &Meta { id: "IS-VNC", family: "REMOTE_ACCESS", sev: Severity::High, title: "VNC server exposed",
        syn: "VNC gives full remote control and its password scheme is weak (8 characters, DES); traffic is usually unencrypted.",
        sol: "Restrict VNC to trusted hosts, tunnel it over SSH or a VPN, and use a strong password.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 },
        &[5800, 5900, 5901, 5902], |c, p| c.fact("vnc", p, "auth") == Some("none"));

    port_rule(c, out, &Meta { id: "IS-ADB", family: "REMOTE_ACCESS", sev: Severity::Critical, title: "Android Debug Bridge over network",
        syn: "ADB over TCP lets any host that is allowed to connect run shell commands and install apps on the device.",
        sol: "Turn off 'Wireless debugging' / ADB over network in Developer options, or block port 5555.",
        see: &["https://developer.android.com/tools/adb"], cves: &[], cvss: Some(9.8), exploit: 0.9 }, &[5555], never);
    port_rule(c, out, &Meta { id: "IS-RSH", family: "REMOTE_ACCESS", sev: Severity::High, title: "Legacy r-services (rexec / rlogin / rsh)",
        syn: "These services trust host names and send credentials in cleartext.", sol: "Disable the r-services and use SSH.",
        see: &[], cves: &[], cvss: Some(7.5), exploit: 0.5 }, &[512, 513, 514], never);
    port_rule(c, out, &Meta { id: "IS-WINRM", family: "REMOTE_ACCESS", sev: Severity::Medium, title: "WinRM over HTTP reachable",
        syn: "Windows Remote Management (remote PowerShell) is reachable; it is a common lateral-movement path.",
        sol: "Limit WinRM to management hosts with the firewall, or disable it when unused.", see: &[], cves: &[], cvss: Some(5.0), exploit: 0.0 }, &[5985], never);
    port_rule(c, out, &Meta { id: "IS-ANYDESK", family: "REMOTE_ACCESS", sev: Severity::Low, title: "Remote-access port 7070 (often AnyDesk)",
        syn: "AnyDesk direct connections are reachable from the network.",
        sol: "Disable direct connections or protect unattended access with a strong password and 2FA.", see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[7070], never);
    port_rule(c, out, &Meta { id: "IS-TEAMVIEWER", family: "REMOTE_ACCESS", sev: Severity::Low, title: "TeamViewer service reachable",
        syn: "TeamViewer accepts LAN connections on this host.",
        sol: "Disable incoming LAN connections in TeamViewer if not needed and enable two-factor authentication.", see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[5938], never);
    port_rule(c, out, &Meta { id: "IS-X11", family: "REMOTE_ACCESS", sev: Severity::Medium, title: "X11 display server reachable",
        syn: "An open X11 server may allow screen capture and keystroke injection if access control is off.",
        sol: "Start the X server with -nolisten tcp or block ports 6000-6063.", see: &[], cves: &[], cvss: Some(6.5), exploit: 0.0 }, &[6000, 6001], never);
}

// ====================================================================== Windows & SMB
fn windows(c: &Ctx, out: &mut Vec<Finding>) {
    port_rule(c, out, &Meta { id: "IS-SMB-EXPOSED", family: "WINDOWS", sev: Severity::Medium, title: "SMB file sharing exposed",
        syn: "SMB is the most attacked service on internal networks (worms such as WannaCry spread over it).",
        sol: "Allow SMB only from hosts that need it, disable SMBv1 and keep Windows patched.",
        see: &["https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010"], cves: &[], cvss: Some(5.0), exploit: 0.0 }, &[445], never);

    let m = Meta { id: "IS-SMB-V1", family: "WINDOWS", sev: Severity::Medium, title: "SMBv1 enabled",
        syn: "The server accepts the SMB version 1 protocol, the attack surface of EternalBlue (MS17-010) and WannaCry. SMBv1 is deprecated.",
        sol: "Disable SMBv1: on Windows run 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'; on Samba set 'server min protocol = SMB2'.",
        see: &["https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"], cves: &[], cvss: Some(5.9), exploit: 0.3 };
    if c.f("smb.v1") == Some("true") {
        emit(out, &m, vec![Hit::at(445).evo(c.f("smb.v1.dialect").map(|s| s.to_string()))]);
    }

    let m = Meta { id: "IS-SMB-SIGNING", family: "WINDOWS", sev: Severity::Medium, title: "SMB signing not required",
        syn: "The server does not require message signing, which allows NTLM relay and man-in-the-middle attacks against SMB.",
        sol: "Require SMB signing: Group Policy 'Microsoft network server: Digitally sign communications (always)'; on Samba 'server signing = mandatory'.",
        see: &["https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"], cves: &[], cvss: Some(5.3), exploit: 0.0 };
    if let Some(s) = c.f("smb.signing") {
        if s != "required" {
            emit(out, &m, vec![Hit::at(445).ev(format!("Signing {s}, dialect {}", c.f("smb.dialect").unwrap_or("?")))]);
        }
    }

    port_rule(c, out, &Meta { id: "IS-NETBIOS", family: "WINDOWS", sev: Severity::Low, title: "NetBIOS session service",
        syn: "Legacy SMB transport; it reveals host and share names to the network.",
        sol: "Disable NetBIOS over TCP/IP in the adapter's WINS settings if no legacy clients need it.", see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[139], never);
    port_rule(c, out, &Meta { id: "IS-MSRPC", family: "WINDOWS", sev: Severity::Low, title: "MS-RPC endpoint mapper reachable",
        syn: "Windows RPC is reachable from the network; it is used for remote management and lateral movement.",
        sol: "Limit RPC to management hosts with Windows Firewall.", see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[135], never);
    port_rule(c, out, &Meta { id: "IS-WSD", family: "WINDOWS", sev: Severity::Low, title: "WSDAPI (network discovery) exposed",
        syn: "Windows Web Services for Devices answers on the network.",
        sol: "Turn off network discovery on networks you don't trust (set the network to Public).", see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[5357], never);
    port_rule(c, out, &Meta { id: "IS-HYPERV", family: "WINDOWS", sev: Severity::Medium, title: "Hyper-V VM console (vmrdp) reachable",
        syn: "VMConnect access to virtual machine consoles is reachable from the network.",
        sol: "Restrict port 2179 to admin hosts with the firewall.", see: &[], cves: &[], cvss: Some(5.0), exploit: 0.0 }, &[2179], never);
}

// ====================================================================== SSH
const WEAK_CIPHERS: &[&str] = &["arcfour", "arcfour128", "arcfour256", "none", "des-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc"];
const WEAK_MACS: &[&str] = &["hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
    "hmac-sha1-96-etm@openssh.com", "umac-32@openssh.com", "hmac-ripemd160", "hmac-ripemd160@openssh.com"];
const WEAK_KEX: &[&str] = &["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1",
    "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==", "rsa1024-sha1"];

fn ssh(c: &Ctx, out: &mut Vec<Finding>) {
    // Terrapin (CVE-2023-48795)
    let m = Meta { id: "IS-SSH-TERRAPIN", family: "SSH", sev: Severity::Medium, title: "SSH Terrapin prefix truncation (CVE-2023-48795)",
        syn: "The server supports ChaCha20-Poly1305 or CBC with encrypt-then-MAC and does not offer strict key exchange, so an attacker in the middle can silently drop messages at the start of the session.",
        sol: "Update the SSH server (OpenSSH 9.6+ adds strict key exchange) or disable chacha20-poly1305@openssh.com and *-etm MACs.",
        see: &["https://terrapin-attack.com", "https://nvd.nist.gov/vuln/detail/CVE-2023-48795"], cves: &["CVE-2023-48795"], cvss: Some(5.9), exploit: 0.0 };
    let mut hits = Vec::new();
    for p in c.ports("ssh") {
        let kex = c.list(p, "kex");
        if kex.is_empty() {
            continue;
        }
        let enc = c.list(p, "enc");
        let mac = c.list(p, "mac");
        let chacha = enc.iter().any(|e| e == "chacha20-poly1305@openssh.com");
        let cbc_etm = enc.iter().any(|e| e.ends_with("-cbc")) && mac.iter().any(|m| m.ends_with("-etm@openssh.com"));
        if (chacha || cbc_etm) && !kex.iter().any(|k| k == "kex-strict-s-v00@openssh.com") {
            hits.push(Hit::at(p).ev(if chacha { "chacha20-poly1305@openssh.com without kex-strict" } else { "CBC + EtM without kex-strict" }));
        }
    }
    emit(out, &m, hits);

    ssh_algo_rule(c, out, "IS-SSH-WEAKCIPHER", Severity::Medium, "SSH weak ciphers enabled",
        "The server offers RC4, DES, 3DES, Blowfish, CAST or no encryption.",
        "Remove weak ciphers from the server's Ciphers setting; keep aes*-gcm, aes*-ctr and chacha20-poly1305.",
        &["https://datatracker.ietf.org/doc/html/rfc8758"], 4.3, "enc", |a| WEAK_CIPHERS.contains(&a));
    ssh_algo_rule(c, out, "IS-SSH-CBC", Severity::Low, "SSH CBC-mode ciphers enabled",
        "CBC ciphers in SSH are vulnerable to plaintext-recovery attacks.", "Disable *-cbc ciphers and use CTR or GCM modes.",
        &[], 2.6, "enc", |a| a.ends_with("-cbc") || a.ends_with("-cbc@lysator.liu.se"));
    ssh_algo_rule(c, out, "IS-SSH-WEAKMAC", Severity::Low, "SSH weak MAC algorithms enabled",
        "The server offers MD5-based or truncated 96-bit MACs.", "Remove weak MACs; use hmac-sha2-256/512 (preferably the -etm@openssh.com variants).",
        &[], 2.6, "mac", |a| WEAK_MACS.contains(&a));
    ssh_algo_rule(c, out, "IS-SSH-WEAKKEX", Severity::Low, "SSH weak key exchange algorithms enabled",
        "The server offers SHA-1 or 1024-bit Diffie-Hellman key exchange.",
        "Remove the listed algorithms from KexAlgorithms; prefer curve25519-sha256 and diffie-hellman-group16/18-sha512.",
        &["https://datatracker.ietf.org/doc/html/rfc9142"], 3.7, "kex", |a| WEAK_KEX.contains(&a));

    // SSH-1 from the banner
    let m = Meta { id: "IS-SSH-V1", family: "SSH", sev: Severity::Medium, title: "SSH protocol version 1 supported",
        syn: "The server still speaks SSH-1, which has known cryptographic weaknesses.",
        sol: "Disable protocol 1 (Protocol 2 in sshd_config) or upgrade the SSH server.", see: &[], cves: &[], cvss: Some(5.9), exploit: 0.0 };
    let hits: Vec<Hit> = c.host.open_ports.iter()
        .filter(|p| p.banner.as_deref().map_or(false, |b| b.starts_with("SSH-1.")))
        .map(|p| Hit::at(p.port).evo(p.banner.as_deref().map(|b| truncate(b, 60))))
        .collect();
    emit(out, &m, hits);
}

fn ssh_algo_rule(c: &Ctx, out: &mut Vec<Finding>, id: &'static str, sev: Severity, title: &'static str, syn: &'static str, sol: &'static str,
    see: &'static [&'static str], cvss: f64, name: &str, bad: impl Fn(&str) -> bool) {
    let m = Meta { id, family: "SSH", sev, title, syn, sol, see, cves: &[], cvss: Some(cvss), exploit: 0.0 };
    let mut hits = Vec::new();
    for p in c.ports("ssh") {
        let weak: Vec<String> = c.list(p, name).into_iter().filter(|a| bad(a)).collect();
        if !weak.is_empty() {
            hits.push(Hit::at(p).ev(weak.join(", ")));
        }
    }
    emit(out, &m, hits);
}

// ====================================================================== TLS
fn tls(c: &Ctx, out: &mut Vec<Finding>) {
    let now = c.now as i64;
    // Expired
    let m = Meta { id: "IS-TLS-EXPIRED", family: "TLS", sev: Severity::Medium, title: "TLS certificate expired",
        syn: "The server's certificate has expired, so clients cannot trust it and users learn to click through warnings.",
        sol: "Renew the certificate.", see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 };
    let hits: Vec<Hit> = c.ports("tls").into_iter().filter_map(|p| {
        let na = c.fact("tls", p, "notAfter").and_then(|s| s.parse::<i64>().ok())?;
        if na < now { Some(Hit::at(p).ev(format!("Expired {}", day(na)))) } else { None }
    }).collect();
    emit(out, &m, hits);

    // Expiring within 30 days
    let m = Meta { id: "IS-TLS-EXPIRING", family: "TLS", sev: Severity::Info, title: "TLS certificate expires within 30 days",
        syn: "The certificate will expire soon.", sol: "Renew the certificate before it expires.", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    let hits: Vec<Hit> = c.ports("tls").into_iter().filter_map(|p| {
        let na = c.fact("tls", p, "notAfter").and_then(|s| s.parse::<i64>().ok())?;
        if na >= now && na < now + 30 * 86_400_000 { Some(Hit::at(p).ev(format!("Expires {}", day(na)))) } else { None }
    }).collect();
    emit(out, &m, hits);

    let m = Meta { id: "IS-TLS-SELFSIGNED", family: "TLS", sev: Severity::Medium, title: "Self-signed TLS certificate",
        syn: "Clients can't verify the server, so an attacker on the network can impersonate it.",
        sol: "Use a certificate from a trusted or internal CA and distribute the CA to clients.", see: &[], cves: &[], cvss: Some(6.5), exploit: 0.0 };
    emit(out, &m, c.ports("tls").into_iter().filter(|&p| c.fact("tls", p, "selfSigned") == Some("true"))
        .map(|p| Hit::at(p).evo(c.fact("tls", p, "subject").map(|s| s.to_string()))).collect());

    let m = Meta { id: "IS-TLS-UNTRUSTED", family: "TLS", sev: Severity::Medium, title: "TLS certificate cannot be trusted",
        syn: "The certificate chain does not lead to a CA trusted by this host.",
        sol: "Use a certificate issued by a trusted CA, or install your internal CA on clients.", see: &[], cves: &[], cvss: Some(6.5), exploit: 0.0 };
    emit(out, &m, c.ports("tls").into_iter()
        .filter(|&p| c.fact("tls", p, "trusted") == Some("false") && c.fact("tls", p, "selfSigned") != Some("true"))
        .map(|p| Hit::at(p).evo(c.fact("tls", p, "issuer").map(|s| s.to_string()))).collect());

    let m = Meta { id: "IS-TLS-WEAKKEY", family: "TLS", sev: Severity::Low, title: "TLS certificate uses a short RSA key",
        syn: "The RSA key is shorter than 2048 bits.", sol: "Reissue the certificate with an RSA key of at least 2048 bits or an EC key.",
        see: &[], cves: &[], cvss: Some(3.7), exploit: 0.0 };
    emit(out, &m, c.ports("tls").into_iter().filter_map(|p| {
        let bits = c.fact("tls", p, "keyBits").and_then(|s| s.parse::<i32>().ok())?;
        if c.fact("tls", p, "keyAlg") == Some("RSA") && bits < 2048 { Some(Hit::at(p).ev(format!("RSA {bits} bits"))) } else { None }
    }).collect());

    tls_ver_rule(c, out, "IS-TLS-V10", "TLS 1.0 supported", "TLS 1.0 is deprecated (RFC 8996) and lacks modern cipher suites.",
        "Disable TLS 1.0 and keep TLS 1.2 and 1.3.", "TLSv1");
    tls_ver_rule(c, out, "IS-TLS-V11", "TLS 1.1 supported", "TLS 1.1 is deprecated (RFC 8996).",
        "Disable TLS 1.1 and keep TLS 1.2 and 1.3.", "TLSv1.1");

    // Legacy version negotiated (from a fact or a "TLS:" banner)
    let m = Meta { id: "IS-TLS-LEGACY", family: "TLS", sev: Severity::Medium, title: "Legacy TLS version negotiated",
        syn: "The server picked TLS 1.0 or 1.1 even though the client offered TLS 1.2+.", sol: "Enable TLS 1.2 and 1.3 on the server.",
        see: &[], cves: &[], cvss: Some(6.5), exploit: 0.0 };
    let hits: Vec<Hit> = c.host.open_ports.iter().filter_map(|p| {
        let proto = c.fact("tls", p.port, "proto").map(|s| s.to_string()).or_else(|| {
            p.banner.as_deref().filter(|b| b.starts_with("TLS:")).map(|b| b.trim_start_matches("TLS:").trim().split(' ').next().unwrap_or("").to_string())
        })?;
        if proto == "TLSv1" || proto == "TLSv1.1" { Some(Hit::at(p.port).ev(proto)) } else { None }
    }).collect();
    emit(out, &m, hits);
}

fn tls_ver_rule(c: &Ctx, out: &mut Vec<Finding>, id: &'static str, title: &'static str, syn: &'static str, sol: &'static str, fact: &str) {
    let m = Meta { id, family: "TLS", sev: Severity::Medium, title, syn, sol, see: &["https://datatracker.ietf.org/doc/html/rfc8996"], cves: &[], cvss: Some(6.5), exploit: 0.0 };
    emit(out, &m, c.ports("tls").into_iter().filter(|&p| c.fact("tls", p, fact) == Some("yes")).map(Hit::at).collect());
}

// ====================================================================== web
fn web(c: &Ctx, out: &mut Vec<Finding>) {
    // Login over plain HTTP
    let m = Meta { id: "IS-WEB-LOGIN-HTTP", family: "WEB", sev: Severity::Low, title: "Login page served over plain HTTP",
        syn: "Credentials typed into this page cross the network unencrypted.", sol: "Serve the login over HTTPS and redirect HTTP to HTTPS.",
        see: &[], cves: &[], cvss: Some(2.6), exploit: 0.0 };
    let hits: Vec<Hit> = c.host.open_ports.iter().filter(|p| login_over_http(c, p.port, p.banner.as_deref(), &p.service))
        .map(|p| Hit::at(p.port).evo(banner_title(p.banner.as_deref()))).collect();
    emit(out, &m, hits);

    web_fact_rule(c, out, "IS-WEB-BASIC", Severity::Low, "HTTP Basic authentication without TLS",
        "The server asks for a password with Basic authentication over cleartext HTTP; the password is only Base64-encoded.",
        "Use HTTPS for any page that asks for credentials.", &[], Some(2.6), "basicAuth", "true", |c, p| c.fact("http", p, "realm").map(|s| s.to_string()));
    web_fact_present(c, out, "IS-WEB-HEADERS", Severity::Low, "Missing HTTP security headers",
        "The web server does not send recommended security headers (clickjacking, MIME sniffing and HTTPS enforcement protections).",
        "Add the listed headers, e.g. Strict-Transport-Security (HTTPS only), Content-Security-Policy with frame-ancestors, X-Frame-Options and X-Content-Type-Options: nosniff.",
        &["https://owasp.org/www-project-secure-headers/"], Some(2.6), "missing");
    web_fact_present(c, out, "IS-WEB-COOKIES", Severity::Low, "Cookies without Secure / HttpOnly flags",
        "Session cookies missing HttpOnly can be read by scripts; on HTTPS, cookies missing Secure can leak over HTTP.",
        "Set the HttpOnly flag, the Secure flag on HTTPS, and SameSite on session cookies.", &[], Some(3.1), "badCookies");

    // Version disclosure (server / powered headers that carry a version number)
    let m = Meta { id: "IS-WEB-VERSION", family: "WEB", sev: Severity::Info, title: "Web server discloses its version",
        syn: "The Server or X-Powered-By header names exact software versions, which helps attackers pick exploits.",
        sol: "Hide version details (ServerTokens Prod, server_tokens off, expose_php Off).", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    let mut hits = Vec::new();
    for p in c.ports("http") {
        let parts: Vec<String> = [c.fact("http", p, "server"), c.fact("http", p, "powered")].into_iter().flatten()
            .filter(|s| has_version(s)).map(|s| s.to_string()).collect();
        if !parts.is_empty() {
            hits.push(Hit::at(p).ev(parts.join(" · ")));
        }
    }
    emit(out, &m, hits);

    web_fact_rule(c, out, "IS-WEB-LISTING", Severity::Medium, "Directory listing enabled",
        "The web server lists the files in a directory, exposing content that was never meant to be linked.",
        "Disable directory indexes (Options -Indexes, autoindex off) or add an index page.", &[], Some(5.3), "listing", "true", |_, _| Some("GET / returned a directory index".to_string()));
    web_fact_rule(c, out, "IS-WEB-GIT", Severity::High, "Git repository exposed by the web server",
        "/.git/ is downloadable, so the site's source code and history (often with passwords or keys) can be reconstructed.",
        "Remove the .git directory from the web root or deny access to /.git.", &[], Some(7.5), "git", "true", |_, _| Some("GET /.git/HEAD returned a git ref".to_string()));
    web_fact_rule(c, out, "IS-WEB-STATUS", Severity::Medium, "Apache server-status page exposed",
        "/server-status shows client addresses, requested URLs and server load to anyone.",
        "Restrict mod_status to localhost or admin addresses.", &[], Some(5.3), "serverStatus", "true", |_, _| Some("GET /server-status".to_string()));
    web_fact_rule(c, out, "IS-WEB-PHPINFO", Severity::Medium, "phpinfo() page exposed",
        "A phpinfo page reveals PHP configuration, paths, modules and environment variables.",
        "Delete the phpinfo file from the web server.", &[], Some(5.3), "phpinfo", "true", |_, _| Some("GET /phpinfo.php".to_string()));

    // TRACE method
    let m = Meta { id: "IS-WEB-TRACE", family: "WEB", sev: Severity::Medium, title: "HTTP TRACE method allowed",
        syn: "TRACE echoes requests back, which can expose cookies and auth headers (cross-site tracing).",
        sol: "Disable TRACE (TraceEnable off in Apache).", see: &["https://owasp.org/www-community/attacks/Cross_Site_Tracing"], cves: &[], cvss: Some(5.3), exploit: 0.0 };
    let hits: Vec<Hit> = c.ports("http").into_iter()
        .filter(|&p| c.fact("http", p, "methods").map_or(false, |m| m.split(',').any(|x| x == "TRACE")))
        .map(|p| Hit::at(p).evo(c.fact("http", p, "methods").map(|s| s.to_string()))).collect();
    emit(out, &m, hits);

    // Write methods
    let m = Meta { id: "IS-WEB-METHODS", family: "WEB", sev: Severity::Low, title: "Write methods advertised (PUT / DELETE / WebDAV)",
        syn: "The server advertises methods that can change files on the server.",
        sol: "Disable methods that are not needed, or require authentication for them.", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    const WRITE: &[&str] = &["PUT", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "MOVE", "COPY"];
    let mut hits = Vec::new();
    for p in c.ports("http") {
        if let Some(methods) = c.fact("http", p, "methods") {
            let m: Vec<&str> = methods.split(',').filter(|x| WRITE.contains(x)).collect();
            if !m.is_empty() {
                hits.push(Hit::at(p).ev(m.join(", ")));
            }
        }
    }
    emit(out, &m, hits);

    // Default page
    let m = Meta { id: "IS-WEB-DEFAULT", family: "WEB", sev: Severity::Info, title: "Default web server page",
        syn: "The server shows its out-of-the-box welcome page, which suggests an unused or unmanaged install.",
        sol: "Remove the default site or the web server if it is not used.", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    emit(out, &m, c.ports("http").into_iter().filter_map(|p| c.fact("http", p, "default").map(|d| Hit::at(p).ev(d.to_string()))).collect());

    // Router admin over HTTP only
    let m = Meta { id: "IS-ROUTER-HTTP", family: "WEB", sev: Severity::Low, title: "Admin page over HTTP only",
        syn: "The web interface of this router, firewall, switch or access point has no HTTPS, so the admin password crosses the network in cleartext.",
        sol: "Turn on HTTPS management and turn plain HTTP off, or manage the device only from a wired admin network.", see: &[], cves: &[], cvss: Some(2.6), exploit: 0.0 };
    if c.is_gear() {
        let http = [80u16, 8080, 8000];
        let https = [443u16, 8443, 4443, 4444, 9443, 10443];
        if http.iter().any(|&p| c.has(p)) && !https.iter().any(|&p| c.has(p)) {
            let p = http.into_iter().find(|&p| c.has(p)).unwrap();
            emit(out, &m, vec![Hit::at(p)]);
        }
    }
}

fn login_over_http(c: &Ctx, port: u16, banner: Option<&str>, service: &str) -> bool {
    if c.is_tls(port) || service.contains("https") {
        return false;
    }
    if c.fact("http", port, "loginForm") == Some("true") {
        return true;
    }
    let b = match banner {
        Some(b) => b,
        None => return false,
    };
    if !service.contains("http") {
        return false;
    }
    let low = b.to_ascii_lowercase();
    if let Some(i) = low.find("title:") {
        let t = &low[i..];
        return ["login", "log in", "sign in", "admin", "router", "password"].iter().any(|k| t.contains(k));
    }
    false
}

fn banner_title(banner: Option<&str>) -> Option<String> {
    let b = banner?;
    let i = b.find("Title: ")? + "Title: ".len();
    let t: String = b[i..].chars().take(60).collect();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn has_version(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'.' && i > 0 && bytes[i - 1].is_ascii_digit() && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            return true;
        }
    }
    false
}

/// A web rule that fires when a fact equals a value, with a custom evidence builder.
#[allow(clippy::too_many_arguments)]
fn web_fact_rule(c: &Ctx, out: &mut Vec<Finding>, id: &'static str, sev: Severity, title: &'static str, syn: &'static str, sol: &'static str,
    see: &'static [&'static str], cvss: Option<f64>, name: &'static str, value: &str, ev: impl Fn(&Ctx, u16) -> Option<String>) {
    let m = Meta { id, family: "WEB", sev, title, syn, sol, see, cves: &[], cvss, exploit: 0.0 };
    emit(out, &m, c.ports("http").into_iter().filter(|&p| c.fact("http", p, name) == Some(value))
        .map(|p| Hit::at(p).evo(ev(c, p))).collect());
}

/// A web rule that fires when a (non-blank) fact is present, using the fact value as evidence.
#[allow(clippy::too_many_arguments)]
fn web_fact_present(c: &Ctx, out: &mut Vec<Finding>, id: &'static str, sev: Severity, title: &'static str, syn: &'static str, sol: &'static str,
    see: &'static [&'static str], cvss: Option<f64>, name: &'static str) {
    let m = Meta { id, family: "WEB", sev, title, syn, sol, see, cves: &[], cvss, exploit: 0.0 };
    emit(out, &m, c.ports("http").into_iter().filter_map(|p| {
        c.fact("http", p, name).filter(|s| !s.is_empty()).map(|s| Hit::at(p).ev(s.to_string()))
    }).collect());
}

// ====================================================================== databases & caches
fn databases(c: &Ctx, out: &mut Vec<Finding>) {
    let m = Meta { id: "IS-REDIS-NOAUTH", family: "DATABASES", sev: Severity::Critical, title: "Redis without authentication",
        syn: "Redis answered commands without a password. Anyone on the network can read and change all data, and often run code on the host.",
        sol: "Set requirepass (or ACL users), bind Redis to localhost and enable protected-mode.",
        see: &["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], cves: &[], cvss: Some(9.8), exploit: 1.0 };
    emit(out, &m, c.ports("redis").into_iter().filter(|&p| c.fact("redis", p, "auth") == Some("none"))
        .map(|p| Hit::at(p).evo(c.fact("redis", p, "version").map(|v| format!("redis_version:{v}")))).collect());

    port_rule(c, out, &Meta { id: "IS-REDIS", family: "DATABASES", sev: Severity::High, title: "Redis reachable",
        syn: "Redis is reachable from the network; authentication could not be confirmed.", sol: "Bind Redis to localhost or require a password.",
        see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[6379],
        |c, p| matches!(c.fact("redis", p, "auth"), Some("none") | Some("required") | Some("protected")));

    let m = Meta { id: "IS-REDIS-AUTH", family: "DATABASES", sev: Severity::Low, title: "Redis reachable (password required)",
        syn: "Redis requires a password but is reachable from the whole network, so it can be brute-forced.",
        sol: "Bind Redis to localhost or limit it with the firewall.", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    emit(out, &m, c.ports("redis").into_iter().filter(|&p| c.fact("redis", p, "auth") == Some("required")).map(Hit::at).collect());

    let m = Meta { id: "IS-ES-NOAUTH", family: "DATABASES", sev: Severity::High, title: "Elasticsearch without authentication",
        syn: "The Elasticsearch REST API answered without credentials; all indexed data can be read or deleted.",
        sol: "Enable Elasticsearch security (xpack.security.enabled) and do not expose port 9200.",
        see: &["https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"], cves: &[], cvss: Some(7.5), exploit: 1.0 };
    emit(out, &m, c.ports("es").into_iter().filter(|&p| c.fact("es", p, "auth") == Some("none"))
        .map(|p| Hit::at(p).evo(c.fact("es", p, "cluster").map(|s| s.to_string()))).collect());

    port_rule(c, out, &Meta { id: "IS-ES", family: "DATABASES", sev: Severity::Medium, title: "Elasticsearch reachable",
        syn: "The Elasticsearch REST port is reachable.", sol: "Enable authentication and restrict port 9200.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[9200], |c, p| c.fact("es", p, "auth") == Some("none"));

    // Memcached (confirmed only when a version was read back)
    let m = Meta { id: "IS-MEMCACHED", family: "DATABASES", sev: Severity::High, title: "Memcached without authentication",
        syn: "Memcached answered without authentication: cached data can be read or changed, and UDP can be abused for DDoS amplification.",
        sol: "Bind memcached to localhost (-l 127.0.0.1), disable UDP (-U 0) and restrict port 11211.",
        see: &["https://nvd.nist.gov/vuln/detail/CVE-2018-1000115"], cves: &[], cvss: Some(7.5), exploit: 0.8 };
    if c.has(11211) {
        let v = c.fact("memcached", 11211, "version");
        emit(out, &m, vec![Hit::at(11211).evo(v.map(|x| format!("memcached {x}"))).with_confirmed(v.is_some())]);
    }

    port_rule(c, out, &Meta { id: "IS-MONGODB", family: "DATABASES", sev: Severity::High, title: "MongoDB reachable",
        syn: "MongoDB is reachable from the network; older or misconfigured installs allow access without a password.",
        sol: "Enable authorization in mongod.conf, bind to localhost or a private interface, and restrict the port.",
        see: &["https://www.mongodb.com/docs/manual/administration/security-checklist/"], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[27017, 27018], never);
    port_rule(c, out, &Meta { id: "IS-MYSQL", family: "DATABASES", sev: Severity::Medium, title: "MySQL / MariaDB reachable",
        syn: "The database accepts connections from the network.", sol: "Bind the database to localhost or restrict port 3306 with the firewall.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[3306], never);
    port_rule(c, out, &Meta { id: "IS-POSTGRES", family: "DATABASES", sev: Severity::Medium, title: "PostgreSQL reachable",
        syn: "The database accepts connections from the network.", sol: "Restrict listen_addresses and pg_hba.conf, or block port 5432.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[5432], never);
    port_rule(c, out, &Meta { id: "IS-MSSQL", family: "DATABASES", sev: Severity::Medium, title: "Microsoft SQL Server reachable",
        syn: "SQL Server is reachable; the 'sa' account is a common brute-force target.", sol: "Restrict port 1433 and use Windows authentication.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[1433], never);
    port_rule(c, out, &Meta { id: "IS-ORACLE", family: "DATABASES", sev: Severity::Medium, title: "Oracle TNS listener reachable",
        syn: "The Oracle listener is reachable from the network.", sol: "Restrict port 1521 and set a listener password / valid node checking.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[1521], never);
    port_rule(c, out, &Meta { id: "IS-COUCHDB", family: "DATABASES", sev: Severity::Medium, title: "CouchDB reachable",
        syn: "The CouchDB HTTP API is reachable.", sol: "Require authentication and restrict port 5984.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[5984], never);
}

// ====================================================================== containers
fn containers(c: &Ctx, out: &mut Vec<Finding>) {
    let m = Meta { id: "IS-DOCKER", family: "CONTAINERS", sev: Severity::Critical, title: "Docker API without TLS",
        syn: "The Docker Engine API is reachable without TLS or authentication. Anyone on the network can start a privileged container and take over the host.",
        sol: "Do not expose the Docker socket over TCP; if remote access is needed use TLS client certificates (port 2376) or SSH.",
        see: &["https://docs.docker.com/engine/security/protect-access/"], cves: &[], cvss: Some(10.0), exploit: 1.0 };
    if c.has(2375) {
        let v = c.fact("docker", 2375, "version");
        emit(out, &m, vec![Hit::at(2375).evo(v.map(|x| format!("Docker {x}, API answered /version"))).with_confirmed(v.is_some())]);
    }
    port_rule(c, out, &Meta { id: "IS-KUBELET", family: "CONTAINERS", sev: Severity::Medium, title: "Kubernetes kubelet API reachable",
        syn: "The kubelet API is reachable; with anonymous auth enabled it allows running commands in pods.",
        sol: "Set --anonymous-auth=false and --authorization-mode=Webhook, and restrict port 10250.",
        see: &[], cves: &[], cvss: Some(6.5), exploit: 0.0 }, &[10250], never);
    port_rule(c, out, &Meta { id: "IS-ETCD", family: "CONTAINERS", sev: Severity::High, title: "etcd client API reachable",
        syn: "etcd stores cluster secrets; without client certificate auth it can be read by anyone.",
        sol: "Require client TLS certificates and restrict port 2379.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[2379], never);
}

// ====================================================================== IoT & embedded
fn iot(c: &Ctx, out: &mut Vec<Finding>) {
    port_rule(c, out, &Meta { id: "IS-TR069", family: "IOT", sev: Severity::High, title: "TR-069 (CWMP) management port exposed",
        syn: "ISP remote-management service; exposed TR-069 stacks were mass-exploited (Mirai, 2016).",
        sol: "Ask the ISP to restrict TR-069, or update the router firmware.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[7547], never);

    // UPnP (from an SSDP announcement captured in extra)
    let m = Meta { id: "IS-UPNP", family: "IOT", sev: Severity::Low, title: "UPnP enabled",
        syn: "UPnP lets devices on the network open ports on the router automatically, and old UPnP stacks have remote bugs.",
        sol: "Disable UPnP on the router if you don't need it.", see: &[], cves: &[], cvss: None, exploit: 0.0 };
    if let Some(v) = c.host.extra.get("UPnP server").or_else(|| c.host.extra.get("UPnP")) {
        emit(out, &m, vec![Hit::host().ev(v.clone())]);
    }

    port_rule(c, out, &Meta { id: "IS-DAHUA", family: "IOT", sev: Severity::High, title: "Dahua DVR / camera service",
        syn: "Dahua's proprietary service has a history of authentication-bypass CVEs.", sol: "Update the firmware and do not expose port 37777.",
        see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[37777], never);
    port_rule(c, out, &Meta { id: "IS-XMEYE", family: "IOT", sev: Severity::High, title: "XMEye / Xiongmai DVR service",
        syn: "Xiongmai NetSurveillance devices on port 34567 have hard-coded accounts and were used by Mirai.",
        sol: "Update or replace the device and block port 34567.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[34567], never);
    port_rule(c, out, &Meta { id: "IS-RTSP", family: "IOT", sev: Severity::Low, title: "RTSP video stream",
        syn: "A camera stream is available on the network.", sol: "Make sure the stream requires a password.",
        see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[554, 8554], never);
    port_rule(c, out, &Meta { id: "IS-JETDIRECT", family: "IOT", sev: Severity::Low, title: "Raw printing (JetDirect) open",
        syn: "The printer accepts print jobs and PJL commands without authentication.", sol: "Restrict port 9100 to print servers.",
        see: &[], cves: &[], cvss: None, exploit: 0.0 }, &[9100], never);
    port_rule(c, out, &Meta { id: "IS-MQTT", family: "IOT", sev: Severity::Medium, title: "MQTT without TLS",
        syn: "IoT message broker without encryption; anonymous access exposes device data and control.",
        sol: "Disable anonymous access and use MQTT over TLS (port 8883).", see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[1883], never);
    port_rule(c, out, &Meta { id: "IS-MODBUS", family: "IOT", sev: Severity::High, title: "Modbus/TCP exposed",
        syn: "Industrial control protocol with no authentication; any host can read and write registers.",
        sol: "Isolate Modbus devices on a separate network.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[502], never);
    port_rule(c, out, &Meta { id: "IS-IPMI", family: "IOT", sev: Severity::High, title: "IPMI exposed",
        syn: "IPMI 2.0 leaks password hashes to unauthenticated clients (RAKP).", sol: "Put BMC interfaces on an isolated management network.",
        see: &["https://www.cisa.gov/news-events/alerts/2013/07/26/risks-using-intelligent-platform-management-interface-ipmi"], cves: &[], cvss: Some(7.5), exploit: 0.0 }, &[623], never);

    // Boa web server (from banner)
    let m = Meta { id: "IS-BOA", family: "IOT", sev: Severity::High, title: "Boa web server (abandoned)",
        syn: "Boa has been unmaintained since 2005 and is common in cameras and routers with known remote bugs.",
        sol: "Update the device firmware or replace the device.", see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 };
    let hits: Vec<Hit> = c.host.open_ports.iter().filter(|p| p.banner.as_deref().map_or(false, |b| b.contains("Boa/0.9")))
        .map(|p| Hit::at(p.port).evo(p.banner.as_deref().map(|b| truncate(b, 80)))).collect();
    emit(out, &m, hits);
}

// ====================================================================== network services
fn services(c: &Ctx, out: &mut Vec<Finding>) {
    port_rule(c, out, &Meta { id: "IS-FTP", family: "SERVICES", sev: Severity::Medium, title: "FTP server exposed",
        syn: "FTP sends credentials and files in cleartext.", sol: "Use SFTP or FTPS instead.", see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[21], never);

    // Anonymous FTP from the banner
    let m = Meta { id: "IS-FTP-ANON", family: "SERVICES", sev: Severity::High, title: "FTP may allow anonymous login",
        syn: "The FTP banner mentions anonymous access.", sol: "Disable anonymous FTP unless it is intended for public files.",
        see: &[], cves: &[], cvss: Some(7.5), exploit: 0.0 };
    let hits: Vec<Hit> = c.host.open_ports.iter().filter(|p| {
        p.banner.as_deref().map_or(false, |b| {
            let low = b.to_ascii_lowercase();
            low.starts_with("220") && (low.contains("anonymous") || low.contains("anon"))
        })
    }).map(|p| Hit::at(p.port).evo(p.banner.as_deref().map(|b| truncate(b, 80))).unconfirmed()).collect();
    emit(out, &m, hits);

    // SNMP community public (from an answered SNMP probe recorded in extra)
    let m = Meta { id: "IS-SNMP-PUBLIC", family: "SERVICES", sev: Severity::High, title: "SNMP community 'public' readable",
        syn: "Device details (interfaces, routes, sometimes ARP tables and config) can be read with the default community string.",
        sol: "Change the community string, use SNMPv3 with authentication, or disable SNMP.",
        see: &["https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse"], cves: &[], cvss: Some(7.5), exploit: 0.6 };
    if c.host.extra.contains_key("SNMP") {
        emit(out, &m, vec![Hit::at(161).evo(c.host.extra.get("sysDescr").map(|s| truncate(s, 100)))]);
    }

    port_rule(c, out, &Meta { id: "IS-NFS", family: "SERVICES", sev: Severity::Medium, title: "NFS reachable",
        syn: "NFS exports may be mountable by any host.", sol: "Restrict exports to specific hosts and use root_squash.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[2049], never);
    port_rule(c, out, &Meta { id: "IS-RSYNC", family: "SERVICES", sev: Severity::Medium, title: "rsync daemon reachable",
        syn: "rsync modules may be readable or writable without authentication.", sol: "Require auth users / secrets for every module or restrict port 873.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[873], never);
    port_rule(c, out, &Meta { id: "IS-TFTP", family: "SERVICES", sev: Severity::Medium, title: "TFTP reachable",
        syn: "TFTP has no authentication and often serves device configurations.", sol: "Disable TFTP when not provisioning devices.",
        see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 }, &[69], never);
}

// ====================================================================== network gear (port-based subset)
fn gear(c: &Ctx, out: &mut Vec<Finding>) {
    let m = Meta { id: "IS-GEAR-SMI", family: "NETWORK", sev: Severity::Critical, title: "Cisco Smart Install open",
        syn: "Port 4786 (Cisco Smart Install) accepts connections. Smart Install has no login: anyone on the network can copy or replace the switch configuration and firmware, and CVE-2018-0171 gives remote code execution. Attackers scan for it.",
        sol: "Run 'no vstack' on the switch to turn Smart Install off, and block port 4786.",
        see: &["https://nvd.nist.gov/vuln/detail/CVE-2018-0171", KEV_URL], cves: &["CVE-2018-0171"], cvss: Some(9.8), exploit: 0.9 };
    if c.has(4786) {
        emit(out, &m, vec![Hit::at(4786).ev("TCP 4786 accepts connections")]);
    }
    let m = Meta { id: "IS-GEAR-ROSAPI", family: "NETWORK", sev: Severity::Medium, title: "RouterOS API without encryption",
        syn: "The MikroTik API on port 8728 sends the login and every command in cleartext.",
        sol: "Disable the 'api' service or use 'api-ssl' (8729), allowed only from admin addresses.", see: &[], cves: &[], cvss: Some(5.3), exploit: 0.0 };
    if c.has(8728) {
        emit(out, &m, vec![Hit::at(8728).ev("TCP 8728 open")]);
    }
    let m = Meta { id: "IS-GEAR-PPTP", family: "NETWORK", sev: Severity::Medium, title: "PPTP VPN enabled",
        syn: "PPTP relies on MS-CHAPv2, which can be cracked offline; captured VPN traffic can then be decrypted.",
        sol: "Replace PPTP with IKEv2/IPsec, WireGuard or OpenVPN.", see: &[], cves: &[], cvss: Some(5.9), exploit: 0.0 };
    if c.has(1723) {
        emit(out, &m, vec![Hit::at(1723).ev(c.banner(1723).map(|b| truncate(b, 80)).unwrap_or_else(|| "TCP 1723 open".to_string()))]);
    }
    let m = Meta { id: "IS-GEAR-WINBOX", family: "NETWORK", sev: Severity::High, title: "MikroTik Winbox reachable",
        syn: "Winbox on RouterOS up to 6.42 lets anyone read files, including the user database with passwords (CVE-2018-14847). It was used to build large botnets.",
        sol: "Update RouterOS to 6.42.1 or later, change all passwords, and allow Winbox only from admin addresses.",
        see: &["https://nvd.nist.gov/vuln/detail/CVE-2018-14847", KEV_URL], cves: &["CVE-2018-14847"], cvss: Some(9.1), exploit: 0.9 };
    if c.has(8291) {
        emit(out, &m, vec![Hit::at(8291).ev("Winbox port 8291 open").unconfirmed()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Host, Port};

    fn port(p: u16) -> Port {
        Port { port: p, service: String::new(), banner: None, product: None }
    }

    fn ids(f: &[Finding]) -> Vec<String> {
        f.iter().map(|x| x.plugin_id.clone()).collect()
    }

    #[test]
    fn port_rules_fire_from_open_ports_alone() {
        let mut h = Host::new("10.0.0.5");
        h.open_ports = vec![port(23), port(445), port(6379), port(3389), port(4786)];
        let got = ids(&evaluate(&h, 0));
        for want in ["IS-TELNET", "IS-SMB-EXPOSED", "IS-REDIS", "IS-RDP", "IS-GEAR-SMI"] {
            assert!(got.iter().any(|x| x == want), "missing {want}; got {got:?}");
        }
    }

    #[test]
    fn redis_without_auth_is_critical_and_suppresses_the_reachable_note() {
        let mut h = Host::new("10.0.0.6");
        h.open_ports = vec![port(6379), port(445), port(2375)];
        h.facts.insert("redis.6379.auth".into(), "none".into());
        h.facts.insert("redis.6379.version".into(), "7.0.5".into());
        h.facts.insert("smb.v1".into(), "true".into());
        h.facts.insert("docker.2375.version".into(), "24.0.5".into());
        let f = evaluate(&h, 0);
        let got = ids(&f);
        assert!(got.iter().any(|x| x == "IS-REDIS-NOAUTH"), "{got:?}");
        assert!(!got.iter().any(|x| x == "IS-REDIS"), "reachable note must drop when auth known");
        assert!(got.iter().any(|x| x == "IS-SMB-V1"));
        let redis = f.iter().find(|x| x.plugin_id == "IS-REDIS-NOAUTH").unwrap();
        assert_eq!(redis.severity, Severity::Critical);
        assert!(!redis.see_also.is_empty(), "noauth finding carries a reference link");
        let docker = f.iter().find(|x| x.plugin_id == "IS-DOCKER").unwrap();
        assert!(docker.confirmed, "docker with a version fact is confirmed");
    }

    #[test]
    fn ssh_algorithm_facts_fire_weak_rules() {
        let mut h = Host::new("10.0.0.7");
        h.open_ports = vec![port(22)];
        h.facts.insert("ssh.22.enc".into(), "aes128-ctr,3des-cbc,arcfour".into());
        h.facts.insert("ssh.22.kex".into(), "curve25519-sha256".into());
        h.facts.insert("ssh.22.mac".into(), "hmac-sha2-256,hmac-md5".into());
        let got = ids(&evaluate(&h, 0));
        for want in ["IS-SSH-WEAKCIPHER", "IS-SSH-CBC", "IS-SSH-WEAKMAC"] {
            assert!(got.iter().any(|x| x == want), "missing {want}; got {got:?}");
        }
    }

    #[test]
    fn tls_expiry_uses_the_clock() {
        let mut h = Host::new("10.0.0.8");
        h.open_ports = vec![port(443)];
        // Certificate that expired at epoch day 1; "now" is well after it.
        h.facts.insert("tls.443.notAfter".into(), "1000000000000".into());
        let now = 1_700_000_000_000u64;
        let got = ids(&evaluate(&h, now));
        assert!(got.iter().any(|x| x == "IS-TLS-EXPIRED"), "{got:?}");
    }

    #[test]
    fn banner_rules_fire() {
        let mut h = Host::new("10.0.0.9");
        h.open_ports = vec![Port { port: 21, service: "ftp".into(), banner: Some("220 Welcome, anonymous access allowed".into()), product: None }];
        let got = ids(&evaluate(&h, 0));
        assert!(got.iter().any(|x| x == "IS-FTP"), "{got:?}");
        assert!(got.iter().any(|x| x == "IS-FTP-ANON"), "{got:?}");
    }
}
