//! Non-intrusive active service probes — the desktop port of the Android app's `ServiceChecks`.
//!
//! Everything here is pure `std` TCP/UDP with no cryptography, so the probes that need a TLS
//! handshake or X.509 parsing in the phone app (TLS certificate facts, HTTPS web checks, the RDP
//! certificate name, credentialed SSH audit, vendor HTTPS portals) are deliberately NOT done here.
//! Each probe only fills `facts` (and, for SNMP, `extra`); `plugins.rs` turns those into findings.
//!
//! Read-only by design: we send a service's own status/negotiate request and parse the reply. No
//! logins, no writes, no exploit payloads.

use crate::model::Host;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

type Facts = BTreeMap<String, String>;

/// Run every applicable probe for one host and merge the facts it learns.
/// `deep` enables the extra HTTP requests (OPTIONS, /.git/HEAD, …), matching the app's deep web check.
pub fn probe_host(host: &mut Host, timeout: Duration, deep: bool) {
    let Ok(ip) = host.ip.parse::<Ipv4Addr>() else { return };
    let mut facts = Facts::new();

    // Per open port, dispatched the same way the Android app dispatches: SSH/VNC by banner prefix,
    // the databases and remote-access services strictly by port number (this is what the phone does,
    // and why keying these off the banner would miss them).
    let ports: Vec<(u16, String, String)> = host
        .open_ports
        .iter()
        .map(|p| (p.port, p.banner.clone().unwrap_or_default(), p.service.clone()))
        .collect();

    for (port, banner, service) in &ports {
        let b = banner.as_str();
        if b.starts_with("SSH-") {
            merge(&mut facts, ssh(ip, *port, timeout));
        }
        if b.starts_with("RFB ") {
            merge(&mut facts, vnc(ip, *port, timeout));
        }
        match port {
            6379 => merge(&mut facts, redis(ip, *port, timeout)),
            11211 => merge(&mut facts, memcached(ip, *port, timeout)),
            9200 => merge(&mut facts, elasticsearch(ip, *port, timeout)),
            2375 => merge(&mut facts, docker(ip, *port, timeout)),
            445 => merge(&mut facts, smb(ip, timeout)),
            3389 => merge(&mut facts, rdp(ip, *port, timeout)),
            _ => {}
        }
        if is_http(*port, b, service) {
            merge(&mut facts, web(ip, *port, timeout, deep));
        }
    }

    // SNMP community-"public" discovery (UDP 161). Sets extra["SNMP"]/extra["sysDescr"] like the
    // phone's discovery sweep, which is what the IS-SNMP-PUBLIC rule keys on.
    if let Some((snmp_flag, descr)) = snmp_public(ip, timeout) {
        host.extra.insert("SNMP".into(), snmp_flag);
        if let Some(d) = descr {
            host.extra.insert("sysDescr".into(), d.clone());
            facts.insert("snmp.descr".into(), d);
        }
    }

    for (k, v) in facts {
        host.facts.entry(k).or_insert(v);
    }
}

fn is_http(port: u16, banner: &str, service: &str) -> bool {
    banner.starts_with("HTTP/")
        || banner.contains("| HTTP/")
        || service.contains("http")
        || matches!(port, 80 | 81 | 591 | 2080 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8088 | 8181 | 8880 | 8888 | 9080 | 9090 | 10000)
}

fn merge(dst: &mut Facts, src: Facts) {
    for (k, v) in src {
        dst.insert(k, v);
    }
}

// ---- shared I/O helpers ----------------------------------------------------

fn connect(ip: Ipv4Addr, port: u16, t: Duration) -> Option<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), t).ok()?;
    s.set_read_timeout(Some(t)).ok()?;
    s.set_write_timeout(Some(t)).ok()?;
    let _ = s.set_nodelay(true);
    Some(s)
}

/// Read until `max` bytes, EOF, or the first read that times out — matching the app's `readUpTo`.
fn read_upto(s: &mut TcpStream, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < max {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max - out.len());
                out.extend_from_slice(&buf[..take]);
            }
            Err(_) => break,
        }
    }
    out
}

/// Decode bytes as ISO-8859-1 (every byte maps to the same code point), like the app does.
fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn be32(b: &[u8], o: usize) -> u32 {
    ((b[o] as u32) << 24) | ((b[o + 1] as u32) << 16) | ((b[o + 2] as u32) << 8) | b[o + 3] as u32
}
fn u16le(b: &[u8], o: usize) -> u16 {
    (b[o] as u16) | ((b[o + 1] as u16) << 8)
}
fn u32le(b: &[u8], o: usize) -> u32 {
    (b[o] as u32) | ((b[o + 1] as u32) << 8) | ((b[o + 2] as u32) << 16) | ((b[o + 3] as u32) << 24)
}
fn le16(v: u16) -> [u8; 2] {
    [(v & 0xFF) as u8, (v >> 8) as u8]
}
fn le32(v: u32) -> [u8; 4] {
    [(v & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, ((v >> 16) & 0xFF) as u8, ((v >> 24) & 0xFF) as u8]
}

/// First `[0-9.]+` run after `prefix`, if present.
fn version_after(text: &str, prefix: &str) -> Option<String> {
    let i = text.find(prefix)? + prefix.len();
    let v: String = text[i..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v = v.trim_matches('.');
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

// ---- Redis / Memcached / Elasticsearch / Docker ---------------------------

fn redis(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(mut s) = connect(ip, port, t) else { return f };
    if s.write_all(b"INFO server\r\n").is_err() {
        return f;
    }
    let r = latin1(&read_upto(&mut s, 8192));
    let k = |n: &str| format!("redis.{port}.{n}");
    if r.starts_with('$') {
        f.insert(k("auth"), "none".into());
        if let Some(v) = version_after(&r, "redis_version:") {
            f.insert(k("version"), v.clone());
            f.insert(format!("ver.{port}"), format!("redis_version:{v}"));
        }
    } else if r.starts_with("-NOAUTH") || (r.starts_with('-') && r.to_ascii_lowercase().contains("auth")) {
        f.insert(k("auth"), "required".into());
    } else if r.starts_with("-DENIED") {
        f.insert(k("auth"), "protected".into());
    }
    f
}

fn memcached(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(mut s) = connect(ip, port, t) else { return f };
    if s.write_all(b"version\r\n").is_err() {
        return f;
    }
    let r = latin1(&read_upto(&mut s, 256));
    let r = r.trim();
    if let Some(rest) = r.strip_prefix("VERSION ") {
        if let Some(v) = version_after(&format!(" {rest}"), " ") {
            f.insert(format!("memcached.{port}.version"), v.clone());
            f.insert(format!("ver.{port}"), format!("memcached {v}"));
        }
    }
    f
}

fn elasticsearch(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(resp) = request(ip, port, "GET", "/", t, 8192) else { return f };
    let k = |n: &str| format!("es.{port}.{n}");
    if resp.status == 200 && resp.body.contains("cluster_name") {
        f.insert(k("auth"), "none".into());
        if let Some(name) = between(&resp.body, "\"cluster_name\"", "\"").and_then(|_| quoted_value(&resp.body, "cluster_name")) {
            f.insert(k("cluster"), format!("cluster {name}"));
        }
        if let Some(v) = quoted_value(&resp.body, "number") {
            f.insert(format!("ver.{port}"), format!("Elasticsearch {v}"));
        }
    } else if resp.status == 401 {
        f.insert(k("auth"), "required".into());
    }
    f
}

fn docker(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(resp) = request(ip, port, "GET", "/version", t, 8192) else { return f };
    if resp.status == 200 && resp.body.contains("ApiVersion") {
        let v = quoted_value(&resp.body, "Version").unwrap_or_else(|| "?".into());
        f.insert(format!("docker.{port}.version"), v.clone());
        f.insert(format!("ver.{port}"), format!("Docker {v}"));
    }
    f
}

/// Value of a JSON string field `"<key>": "<value>"` (first match, tolerant of whitespace).
fn quoted_value(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut idx = body.find(&needle)? + needle.len();
    let bytes = body.as_bytes();
    while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b':') {
        idx += 1;
    }
    if idx >= bytes.len() || bytes[idx] != b'"' {
        return None;
    }
    idx += 1;
    let rest = &body[idx..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn between(hay: &str, a: &str, b: &str) -> Option<String> {
    let i = hay.find(a)? + a.len();
    let rest = &hay[i..];
    let j = rest.find(b)?;
    Some(rest[..j].to_string())
}

// ---- SSH (KEXINIT algorithm audit, no key exchange) -----------------------

struct Buffered {
    stream: TcpStream,
    data: Vec<u8>,
    pos: usize,
}
impl Buffered {
    fn new(stream: TcpStream) -> Self {
        Buffered { stream, data: Vec::new(), pos: 0 }
    }
    fn fill(&mut self, want: usize) -> bool {
        let mut tmp = [0u8; 4096];
        while self.data.len() - self.pos < want {
            match self.stream.read(&mut tmp) {
                Ok(0) => return false,
                Ok(n) => self.data.extend_from_slice(&tmp[..n]),
                Err(_) => return false,
            }
        }
        true
    }
    fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        if !self.fill(n) {
            return None;
        }
        let out = self.data[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Some(out)
    }
    fn read_line(&mut self, max: usize) -> Option<String> {
        loop {
            if let Some(nl) = self.data[self.pos..].iter().position(|&b| b == b'\n') {
                let line = latin1(&self.data[self.pos..self.pos + nl]);
                self.pos += nl + 1;
                return Some(line.trim_end_matches('\r').to_string());
            }
            if self.data.len() - self.pos > max {
                return None;
            }
            let mut tmp = [0u8; 1024];
            match self.stream.read(&mut tmp) {
                Ok(0) => return None,
                Ok(n) => self.data.extend_from_slice(&tmp[..n]),
                Err(_) => return None,
            }
        }
    }
}

fn ssh(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(s) = connect(ip, port, t) else { return f };
    let mut buf = Buffered::new(s);
    // Read the server identification line (first line beginning "SSH-", up to 20 lines).
    let mut ident = None;
    for _ in 0..20 {
        match buf.read_line(512) {
            Some(line) if line.starts_with("SSH-") => {
                ident = Some(line);
                break;
            }
            Some(_) => continue,
            None => break,
        }
    }
    let Some(ident) = ident else { return f };
    let k = |n: &str| format!("ssh.{port}.{n}");
    f.insert(k("ident"), ident.clone());
    // Offer our own identification, then read the server KEXINIT.
    if buf.stream.write_all(b"SSH-2.0-SherSec\r\n").is_err() {
        return f;
    }
    if let Some(lists) = ssh_kexinit(&mut buf) {
        f.insert(k("kex"), lists[0].clone());
        f.insert(k("hostkey"), lists[1].clone());
        f.insert(k("enc"), dedup_join(&lists[3], &lists[2]));
        f.insert(k("mac"), dedup_join(&lists[5], &lists[4]));
    }
    f
}

/// Returns the first six KEXINIT name-lists [kex, hostkey, enc_c2s, enc_s2c, mac_c2s, mac_s2c].
fn ssh_kexinit(buf: &mut Buffered) -> Option<[String; 6]> {
    let hdr = buf.take(4)?;
    let len = be32(&hdr, 0) as usize;
    if !(16..=65536).contains(&len) {
        return None;
    }
    let pad = buf.take(1)?[0] as usize;
    let payload = buf.take(len - 1)?;
    ssh_parse_payload(&payload, pad)
}

fn ssh_parse_payload(payload: &[u8], pad: usize) -> Option<[String; 6]> {
    let end = payload.len().saturating_sub(pad);
    let body = &payload[..end];
    if body.is_empty() || body[0] != 20 || body.len() < 17 {
        return None;
    }
    let mut p = 17usize; // 1 msg-type + 16 cookie
    let mut lists: Vec<String> = Vec::with_capacity(6);
    for _ in 0..6 {
        if p + 4 > body.len() {
            return None;
        }
        let n = be32(body, p) as usize;
        p += 4;
        if p + n > body.len() {
            return None;
        }
        lists.push(latin1(&body[p..p + n]));
        p += n;
    }
    Some([lists[0].clone(), lists[1].clone(), lists[2].clone(), lists[3].clone(), lists[4].clone(), lists[5].clone()])
}

/// Server→client list first, then client→server, de-duplicated, comma-joined (as the app does).
fn dedup_join(s2c: &str, c2s: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    for part in s2c.split(',').chain(c2s.split(',')) {
        let p = part.trim();
        if !p.is_empty() && !seen.iter().any(|x| x == p) {
            seen.push(p.to_string());
        }
    }
    seen.join(",")
}

// ---- VNC (security-type enumeration) --------------------------------------

fn vnc(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let Some(mut s) = connect(ip, port, t) else { return f };
    let mut ver = [0u8; 12];
    if s.read_exact(&mut ver).is_err() {
        return f;
    }
    let ver = latin1(&ver);
    if !ver.starts_with("RFB ") {
        return f;
    }
    let minor: u32 = ver.get(8..11).and_then(|x| x.parse().ok()).unwrap_or(3);
    let reply: &[u8] = if minor >= 8 {
        b"RFB 003.008\n"
    } else if minor == 7 {
        b"RFB 003.007\n"
    } else {
        b"RFB 003.003\n"
    };
    if s.write_all(reply).is_err() {
        return f;
    }
    let types: Vec<u8> = if minor < 7 {
        let mut four = [0u8; 4];
        if s.read_exact(&mut four).is_err() {
            return f;
        }
        vec![four[3]] // server picks one type (low byte of the u32)
    } else {
        let mut one = [0u8; 1];
        if s.read_exact(&mut one).is_err() {
            return f;
        }
        let n = one[0] as usize;
        if n == 0 {
            return f;
        }
        let mut list = vec![0u8; n];
        if s.read_exact(&mut list).is_err() {
            return f;
        }
        list
    };
    let names: Vec<String> = types.iter().map(|&x| vnc_type(x)).collect();
    let k = |n: &str| format!("vnc.{port}.{n}");
    f.insert(k("version"), ver.trim().to_string());
    f.insert(k("types"), names.join(", "));
    f.insert(k("auth"), if types.contains(&1) { "none".into() } else { "required".into() });
    f
}

fn vnc_type(t: u8) -> String {
    match t {
        0 => "failed",
        1 => "None",
        2 => "VNC auth",
        16 => "Tight",
        18 => "TLS",
        19 => "VeNCrypt",
        30 => "Apple ARD",
        _ => return format!("type {t}"),
    }
    .to_string()
}

// ---- Cleartext HTTP web checks --------------------------------------------

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}
impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
}

const UA: &str = "SherSec/1.8 (safe-check)";

fn request(ip: Ipv4Addr, port: u16, method: &str, path: &str, t: Duration, max_body: usize) -> Option<HttpResp> {
    let mut s = connect(ip, port, t)?;
    let host = if port == 80 { ip.to_string() } else { format!("{ip}:{port}") };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).ok()?;
    let raw = read_upto(&mut s, max_body + 16384);
    parse_http(&raw)
}

fn parse_http(raw: &[u8]) -> Option<HttpResp> {
    let text = latin1(raw);
    if !text.starts_with("HTTP/") {
        return None;
    }
    let split = text.find("\r\n\r\n").map(|i| (i, 4)).or_else(|| text.find("\n\n").map(|i| (i, 2)))?;
    let head = &text[..split.0];
    let body = text[split.0 + split.1..].to_string();
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok())?;
    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some(c) = line.find(':') {
            let name = line[..c].trim().to_string();
            let value = line[c + 1..].trim().to_string();
            if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.push((name, value));
        }
    }
    let body = if chunked { dechunk(&body) } else { body };
    Some(HttpResp { status, headers, body })
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut j = i;
        while j < bytes.len() && bytes[j] != b'\r' && bytes[j] != b'\n' {
            j += 1;
        }
        let size = usize::from_str_radix(body[i..j].trim(), 16).unwrap_or(0);
        // skip CRLF
        while j < bytes.len() && (bytes[j] == b'\r' || bytes[j] == b'\n') {
            j += 1;
        }
        if size == 0 {
            break;
        }
        let end = (j + size).min(bytes.len());
        out.push_str(&body[j..end]);
        i = end;
        while i < bytes.len() && (bytes[i] == b'\r' || bytes[i] == b'\n') {
            i += 1;
        }
    }
    out
}

fn web(ip: Ipv4Addr, port: u16, t: Duration, deep: bool) -> Facts {
    let mut f = Facts::new();
    let Some(root) = request(ip, port, "GET", "/", t, 65536) else { return f };
    let k = |n: &str| format!("http.{port}.{n}");
    f.insert(k("status"), root.status.to_string());
    if let Some(v) = root.header("Server") {
        f.insert(k("server"), take(v, 100));
    }
    if let Some(v) = root.header("X-Powered-By") {
        f.insert(k("powered"), take(v, 80));
    }
    if let Some(v) = root.header("Location") {
        f.insert(k("location"), take(v, 120));
    }
    if let Some(title) = html_title(&root.body) {
        f.insert(k("title"), take(&title, 80));
    }

    let html = root.header("Content-Type").map(|c| c.to_ascii_lowercase().contains("html")).unwrap_or(false)
        || root.body.trim_start().starts_with('<');
    let ok = (200..300).contains(&root.status);

    // Missing security headers (only on an HTML 2xx page).
    if ok && html {
        let mut missing = Vec::new();
        let csp = root.header("Content-Security-Policy").unwrap_or("");
        if root.header("X-Frame-Options").is_none() && !csp.to_ascii_lowercase().contains("frame-ancestors") {
            missing.push("X-Frame-Options / CSP frame-ancestors");
        }
        match root.header("X-Content-Type-Options") {
            Some(v) if v.eq_ignore_ascii_case("nosniff") => {}
            _ => missing.push("X-Content-Type-Options"),
        }
        if root.header("Content-Security-Policy").is_none() {
            missing.push("Content-Security-Policy");
        }
        if !missing.is_empty() {
            f.insert(k("missing"), missing.join(", "));
        }
    }

    // Cookies set without HttpOnly / Secure.
    let mut bad = Vec::new();
    for c in root.all("Set-Cookie") {
        let name = c.split('=').next().unwrap_or("").trim();
        let low = c.to_ascii_lowercase();
        let mut flags = Vec::new();
        if !low.contains("httponly") {
            flags.push("HttpOnly");
        }
        if !low.contains("secure") {
            flags.push("Secure");
        }
        if !flags.is_empty() {
            bad.push(format!("{name} (no {})", flags.join("/")));
        }
    }
    if !bad.is_empty() {
        f.insert(k("badCookies"), bad.into_iter().take(6).collect::<Vec<_>>().join(", "));
    }

    // Basic-auth realm.
    if root.status == 401 {
        if let Some(w) = root.header("WWW-Authenticate") {
            if w.trim_start().to_ascii_lowercase().starts_with("basic") {
                f.insert(k("basicAuth"), "true".into());
                if let Some(r) = between(&format!("{w} "), "realm=\"", "\"").or_else(|| between(&format!("{w} "), "realm=", " ")) {
                    f.insert(k("realm"), take(r.trim_matches('"'), 60));
                }
            }
        }
    }

    // Login form (cleartext).
    if lower_contains_password_input(&root.body) {
        f.insert(k("loginForm"), "true".into());
    }

    // Directory listing / default landing pages.
    if let Some(title) = html_title(&root.body) {
        let tl = title.to_ascii_lowercase();
        if tl.starts_with("index of /") || tl.starts_with("directory listing for /") {
            f.insert(k("listing"), "true".into());
        }
    }
    if let Some(d) = default_page(&root.body) {
        f.insert(k("default"), d);
    }
    if let Some(v) = version_after(&root.body, "Apache Tomcat/") {
        f.insert(format!("ver.{port}"), format!("Apache Tomcat/{v}"));
    }

    if deep {
        if let Some(opt) = request(ip, port, "OPTIONS", "/", t, 4096) {
            let mut methods: Vec<String> = Vec::new();
            for h in opt.all("Allow").into_iter().chain(opt.all("Public")) {
                for m in h.split(',') {
                    let m = m.trim().to_ascii_uppercase();
                    if !m.is_empty() && !methods.contains(&m) {
                        methods.push(m);
                    }
                }
            }
            if !methods.is_empty() {
                f.insert(k("methods"), methods.join(","));
            }
        }
        if let Some(g) = request(ip, port, "GET", "/.git/HEAD", t, 4096) {
            let bt = g.body.trim();
            if g.status == 200 && (bt.starts_with("ref: refs/") || (bt.len() == 40 && bt.bytes().all(|c| c.is_ascii_hexdigit()))) {
                f.insert(k("git"), "true".into());
            }
        }
        if let Some(st) = request(ip, port, "GET", "/server-status", t, 16384) {
            if st.status == 200 && st.body.contains("Apache Server Status") {
                f.insert(k("serverStatus"), "true".into());
            }
        }
    }
    f
}

fn take(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn html_title(body: &str) -> Option<String> {
    let low = body.to_ascii_lowercase();
    let start = low.find("<title")?;
    let gt = low[start..].find('>')? + start + 1;
    let end = low[gt..].find("</title>")? + gt;
    let raw = &body[gt..end];
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn lower_contains_password_input(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = low[from..].find("<input") {
        let s = from + i;
        let e = (s + 400).min(low.len());
        if low[s..e].contains("type=\"password\"") || low[s..e].contains("type='password'") || low[s..e].contains("type=password") {
            return true;
        }
        from = s + 6;
    }
    false
}

fn default_page(body: &str) -> Option<String> {
    let low = body.to_ascii_lowercase();
    let title = html_title(body).unwrap_or_default().to_ascii_lowercase();
    if title.contains("iis windows") || low.contains("iisstart") {
        Some("IIS default page".into())
    } else if title.contains("apache2 ubuntu default") || title.contains("apache2 debian default") {
        Some("Apache default page".into())
    } else if title.contains("welcome to nginx") {
        Some("nginx welcome page".into())
    } else if low.contains("<title>test page") && low.contains("apache") {
        Some("Apache test page".into())
    } else if title == "it works!" {
        Some("Apache 'It works!' page".into())
    } else {
        None
    }
}

// ---- RDP (X.224 negotiation; NLA / standard-security posture) --------------

fn rdp(ip: Ipv4Addr, port: u16, t: Duration) -> Facts {
    let mut f = Facts::new();
    let k = |n: &str| format!("rdp.{port}.{n}");
    if let Some((ty, val)) = rdp_negotiate(ip, port, 1, t) {
        let nla = match (ty, val) {
            (2, 1) => "optional",
            (3, 5) => "required",
            (3, 2) => "optional",
            (0, _) => "optional",
            _ => "unknown",
        };
        f.insert(k("nla"), nla.into());
    }
    if let Some((ty, val)) = rdp_negotiate(ip, port, 0, t) {
        let std = (ty == 2 && val == 0) || ty == 0;
        f.insert(k("stdsec"), std.to_string());
    }
    f
}

fn rdp_negotiate(ip: Ipv4Addr, port: u16, requested: u32, t: Duration) -> Option<(u8, u32)> {
    let mut s = connect(ip, port, t)?;
    let r = le32(requested);
    let hello: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, // TPKT v3, length 19
        0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
        0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ, flags 0, length 8
        r[0], r[1], r[2], r[3],
    ];
    s.write_all(&hello).ok()?;
    let mut tpkt = [0u8; 4];
    s.read_exact(&mut tpkt).ok()?;
    let len = (((tpkt[2] as usize) << 8) | tpkt[3] as usize).saturating_sub(4).min(512);
    let mut rest = vec![0u8; len];
    s.read_exact(&mut rest).ok()?;
    parse_rdp(&rest)
}

fn parse_rdp(d: &[u8]) -> Option<(u8, u32)> {
    if d.len() < 7 || (d[1] & 0xF0) != 0xD0 {
        return None;
    }
    if d.len() < 15 {
        return Some((0, 0)); // legacy CC, no negotiation response
    }
    Some((d[7], u32le(d, 11)))
}

// ---- SMB (SMB2 + SMB1 negotiate; all plaintext, no crypto computed) --------

fn smb(ip: Ipv4Addr, t: Duration) -> Facts {
    let mut f = Facts::new();
    smb2(ip, t, &mut f);
    smb1(ip, t, &mut f);
    f
}

fn nb(msg: &[u8]) -> Vec<u8> {
    let len = msg.len();
    let mut out = vec![0x00, ((len >> 16) & 0xFF) as u8, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8];
    out.extend_from_slice(msg);
    out
}

fn read_nb(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).ok()?;
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    if !(1..=1_048_576).contains(&len) {
        return None;
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).ok()?;
    Some(body)
}

fn smb2_header(command: u8, message_id: u64) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[0..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
    h[4] = 64;
    h[12] = command;
    h[14] = 1;
    h[24..32].copy_from_slice(&message_id.to_le_bytes());
    h[32] = 0xFF;
    h[33] = 0xFE;
    h
}

fn smb2_negotiate_request() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&le16(36)); // StructureSize
    b.extend_from_slice(&le16(5)); // DialectCount
    b.extend_from_slice(&le16(1)); // SecurityMode = signing enabled
    b.extend_from_slice(&le16(0)); // Reserved
    b.extend_from_slice(&le32(0x40)); // Capabilities = encryption
    b.extend_from_slice(&[0u8; 16]); // ClientGuid (any bytes)
    b.extend_from_slice(&le32(112)); // NegotiateContextOffset
    b.extend_from_slice(&le16(2)); // NegotiateContextCount
    b.extend_from_slice(&le16(0)); // Reserved2
    for d in [0x0202u16, 0x0210, 0x0300, 0x0302, 0x0311] {
        b.extend_from_slice(&le16(d));
    }
    b.extend_from_slice(&[0, 0]); // pad to 8-byte boundary (110 -> 112)
    // Context 1: PREAUTH_INTEGRITY_CAPABILITIES
    b.extend_from_slice(&le16(1));
    b.extend_from_slice(&le16(38));
    b.extend_from_slice(&le32(0));
    b.extend_from_slice(&le16(1)); // hash count
    b.extend_from_slice(&le16(32)); // salt length
    b.extend_from_slice(&le16(1)); // SHA-512
    b.extend_from_slice(&[0u8; 32]); // salt (any bytes)
    b.extend_from_slice(&[0, 0]); // pad
    // Context 2: ENCRYPTION_CAPABILITIES
    b.extend_from_slice(&le16(2));
    b.extend_from_slice(&le16(10));
    b.extend_from_slice(&le32(0));
    b.extend_from_slice(&le16(4)); // cipher count
    for c in [2u16, 1, 4, 3] {
        b.extend_from_slice(&le16(c));
    }
    let mut msg = smb2_header(0, 0).to_vec();
    msg.extend_from_slice(&b);
    nb(&msg)
}

/// Fixed SPNEGO NegTokenInit carrying an NTLMSSP NEGOTIATE message (no randomness).
fn ntlm_negotiate_token() -> Vec<u8> {
    let mut ntlm = Vec::new();
    ntlm.extend_from_slice(b"NTLMSSP\0");
    ntlm.extend_from_slice(&le32(1)); // NEGOTIATE
    ntlm.extend_from_slice(&le32(0xE208_8297)); // flags
    ntlm.extend_from_slice(&[0u8; 16]); // domain + workstation fields
    ntlm.extend_from_slice(&[10, 0]); // product major/minor
    ntlm.extend_from_slice(&le16(19041)); // build
    ntlm.extend_from_slice(&[0, 0, 0, 0x0F]); // reserved + NTLM revision
    let spnego_oid = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    let ntlm_oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    let mech_types = der(0xA0, &der(0x30, &der(0x06, &ntlm_oid)));
    let mech_token = der(0xA2, &der(0x04, &ntlm));
    let mut inner = mech_types.clone();
    inner.extend_from_slice(&mech_token);
    let init = der(0xA0, &der(0x30, &inner));
    let mut body = der(0x06, &spnego_oid);
    body.extend_from_slice(&init);
    der(0x60, &body)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn smb2_session_setup(token: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&le16(25)); // StructureSize
    b.push(0); // Flags
    b.push(1); // SecurityMode = signing enabled
    b.extend_from_slice(&le32(0)); // Capabilities
    b.extend_from_slice(&le32(0)); // Channel
    b.extend_from_slice(&le16(88)); // SecurityBufferOffset
    b.extend_from_slice(&le16(token.len() as u16));
    b.extend_from_slice(&[0u8; 8]); // PreviousSessionId
    b.extend_from_slice(token);
    let mut msg = smb2_header(1, 1).to_vec();
    msg.extend_from_slice(&b);
    nb(&msg)
}

fn smb2(ip: Ipv4Addr, t: Duration, f: &mut Facts) {
    let Some(mut s) = connect(ip, 445, t) else { return };
    if s.write_all(&smb2_negotiate_request()).is_err() {
        return;
    }
    let Some(r) = read_nb(&mut s) else { return };
    if !parse_negotiate(&r, f) {
        return;
    }
    if s.write_all(&smb2_session_setup(&ntlm_negotiate_token())).is_err() {
        return;
    }
    if let Some(r2) = read_nb(&mut s) {
        parse_challenge(&r2, f);
    }
}

fn parse_negotiate(r: &[u8], f: &mut Facts) -> bool {
    if r.len() < 72 || r[0] != 0xFE || r[1] != b'S' || be32_le_status(r) != 0 {
        return false;
    }
    let mode = u16le(r, 66);
    let dialect = match u16le(r, 68) {
        0x0202 => "2.0.2".to_string(),
        0x0210 => "2.1".to_string(),
        0x0300 => "3.0".to_string(),
        0x0302 => "3.0.2".to_string(),
        0x0311 => "3.1.1".to_string(),
        d => format!("0x{d:04x}"),
    };
    f.insert("smb.dialect".into(), dialect);
    let signing = if mode & 2 != 0 {
        "required"
    } else if mode & 1 != 0 {
        "enabled"
    } else {
        "disabled"
    };
    f.insert("smb.signing".into(), signing.into());
    true
}

fn be32_le_status(r: &[u8]) -> u32 {
    // SMB2 Status is at offset 8, little-endian.
    u32le(r, 8)
}

fn parse_challenge(r: &[u8], f: &mut Facts) {
    let Some(i) = find(r, b"NTLMSSP\0") else { return };
    if i + 48 > r.len() || u32le(r, i + 8) != 2 {
        return;
    }
    let flags = u32le(r, i + 20);
    if flags & 0x0200_0000 != 0 && i + 56 <= r.len() {
        let maj = r[i + 48];
        let min = r[i + 49];
        let build = u16le(r, i + 50);
        f.entry("smb.osVersion".into()).or_insert(format!("{maj}.{min}.{build}"));
    }
    let ti_len = u16le(r, i + 40) as usize;
    let ti_off = u32le(r, i + 44) as usize;
    let mut p = i + ti_off;
    let end = r.len().min(p + ti_len);
    while p + 4 <= end {
        let id = u16le(r, p);
        let len = u16le(r, p + 2) as usize;
        p += 4;
        if p + len > end {
            break;
        }
        if id == 0 {
            break;
        }
        let value = utf16le(&r[p..p + len]);
        let key = match id {
            1 => "smb.netbios",
            2 => "smb.domain",
            3 => "smb.dnsName",
            4 => "smb.dnsDomain",
            5 => "smb.forest",
            _ => "",
        };
        if !key.is_empty() {
            f.entry(key.into()).or_insert(value);
        }
        p += len;
    }
}

fn smb1(ip: Ipv4Addr, t: Duration, f: &mut Facts) {
    let Some(mut s) = connect(ip, 445, t) else {
        if !f.is_empty() {
            f.entry("smb.v1".into()).or_insert("false".into());
        }
        return;
    };
    if s.write_all(&smb1_negotiate_request(true)).is_err() {
        f.entry("smb.v1".into()).or_insert("false".into());
        return;
    }
    match read_nb(&mut s) {
        Some(r) if parse_smb1_negotiate(&r).is_some() => {
            let neg = parse_smb1_negotiate(&r).unwrap();
            f.insert("smb.v1".into(), "true".into());
            f.entry("smb.v1.dialect".into()).or_insert("NT LM 0.12 accepted".into());
            if !f.contains_key("smb.dialect") {
                f.insert("smb.dialect".into(), "NT LM 0.12 (SMBv1 only)".into());
            }
            if !f.contains_key("smb.signing") {
                let sm = neg.security_mode;
                let sig = if sm & 0x08 != 0 {
                    "required"
                } else if sm & 0x04 != 0 {
                    "enabled"
                } else {
                    "disabled"
                };
                f.insert("smb.signing".into(), sig.into());
            }
            if let Some(d) = neg.domain {
                f.entry("smb.domain".into()).or_insert(d);
            }
            if let Some(sv) = neg.server {
                f.entry("smb.netbios".into()).or_insert(sv);
            }
        }
        _ => {
            if !f.is_empty() {
                f.entry("smb.v1".into()).or_insert("false".into());
            }
        }
    }
}

fn smb1_header(command: u8, flags2: u16, mid: u16) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0..4].copy_from_slice(&[0xFF, b'S', b'M', b'B']);
    h[4] = command;
    h[9] = 0x18;
    h[10] = (flags2 & 0xFF) as u8;
    h[11] = (flags2 >> 8) as u8;
    h[26] = 0xFF;
    h[27] = 0xFE;
    h[30] = (mid & 0xFF) as u8;
    h[31] = (mid >> 8) as u8;
    h
}

fn smb1_negotiate_request(extended: bool) -> Vec<u8> {
    let flags2: u16 = 0xC001 | if extended { 0x0800 } else { 0 };
    let mut dialect_buf = vec![0x02];
    dialect_buf.extend_from_slice(b"NT LM 0.12");
    dialect_buf.push(0x00);
    let mut msg = smb1_header(0x72, flags2, 0).to_vec();
    msg.push(0); // WordCount
    msg.extend_from_slice(&le16(dialect_buf.len() as u16)); // ByteCount
    msg.extend_from_slice(&dialect_buf);
    nb(&msg)
}

struct Smb1Neg {
    security_mode: u8,
    #[allow(dead_code)]
    extended: bool,
    domain: Option<String>,
    server: Option<String>,
}

fn parse_smb1_negotiate(r: &[u8]) -> Option<Smb1Neg> {
    if r.len() < 69 || r[0] != 0xFF || r[1] != b'S' || r[4] != 0x72 || u32le(r, 5) != 0 {
        return None;
    }
    if r[32] & 0xFF != 17 || u16le(r, 33) == 0xFFFF {
        return None;
    }
    let caps = u32le(r, 52);
    let ext = caps & 0x8000_0000 != 0;
    let security_mode = r[35];
    Some(Smb1Neg { security_mode, extended: ext, domain: None, server: None })
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

// ---- SNMP (UDP 161, community "public", SNMPv1 GetRequest) ------------------

fn snmp_public(ip: Ipv4Addr, t: Duration) -> Option<(String, Option<String>)> {
    // Fixed SNMPv1 GetRequest for sysName.0 and sysDescr.0, community "public", request-id 42.
    #[rustfmt::skip]
    let pkt: [u8; 54] = [
        0x30, 0x34, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c',
        0xA0, 0x27, 0x02, 0x01, 0x2A, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x1C,
        0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00, 0x05, 0x00,
        0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
    ];
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(t)).ok()?;
    sock.set_write_timeout(Some(t)).ok()?;
    let dst = SocketAddr::from((ip, 161u16));
    for _ in 0..2 {
        if sock.send_to(&pkt, dst).is_err() {
            return None;
        }
        let mut buf = [0u8; 2048];
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if from.ip() != std::net::IpAddr::V4(ip) {
                continue;
            }
            let data = &buf[..n];
            // A GetResponse (PDU tag 0xA2) means the "public" community answered.
            if find(data, &[0xA2]).is_none() {
                continue;
            }
            let descr = snmp_sysdescr(data);
            return Some(("community 'public' answers".into(), descr));
        }
    }
    None
}

/// Pull the sysDescr.0 OCTET STRING value out of a GetResponse by locating its OID.
fn snmp_sysdescr(data: &[u8]) -> Option<String> {
    let oid = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let i = find(data, &oid)? + oid.len();
    if i >= data.len() || data[i] != 0x04 {
        return None;
    }
    let (len, start) = if data.get(i + 1)? & 0x80 == 0 {
        (data[i + 1] as usize, i + 2)
    } else if data[i + 1] == 0x81 {
        (*data.get(i + 2)? as usize, i + 3)
    } else {
        return None;
    };
    let end = (start + len).min(data.len());
    let raw = &data[start..end];
    let clean: String = raw.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { ' ' }).collect();
    let clean = clean.trim().to_string();
    if clean.is_empty() {
        None
    } else {
        Some(take(&clean, 160))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_version_parsing() {
        assert_eq!(version_after("# Server\r\nredis_version:7.0.5\r\n", "redis_version:"), Some("7.0.5".into()));
        assert_eq!(version_after("no version here", "redis_version:"), None);
    }

    #[test]
    fn ssh_kexinit_name_lists() {
        // msg(20) + 16 cookie + six length-prefixed lists + two more (we ignore) + pad.
        let lists = ["diffie-hellman", "ssh-ed25519", "aes128-ctr", "aes256-gcm", "hmac-sha1", "hmac-sha2-256"];
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[0u8; 16]);
        for l in lists {
            payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
            payload.extend_from_slice(l.as_bytes());
        }
        let got = ssh_parse_payload(&payload, 0).expect("parse");
        assert_eq!(got[0], "diffie-hellman");
        assert_eq!(got[1], "ssh-ed25519");
        // enc = s2c (aes256-gcm) first, then c2s (aes128-ctr).
        assert_eq!(dedup_join(&got[3], &got[2]), "aes256-gcm,aes128-ctr");
        assert_eq!(dedup_join(&got[5], &got[4]), "hmac-sha2-256,hmac-sha1");
    }

    #[test]
    fn http_parse_status_and_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\nContent-Type: text/html\r\n\r\n<title>Hi</title>";
        let r = parse_http(raw).expect("http");
        assert_eq!(r.status, 200);
        assert_eq!(r.header("Server"), Some("nginx/1.24"));
        assert_eq!(html_title(&r.body).as_deref(), Some("Hi"));
    }

    #[test]
    fn http_dechunk() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let r = parse_http(raw).expect("http");
        assert_eq!(r.body, "hello");
    }

    #[test]
    fn rdp_hybrid_required() {
        // CC TPDU: d0 at [1], type at [7]=3, value LE at [11..15]=5.
        let mut d = vec![0u8; 19];
        d[1] = 0xD0;
        d[7] = 3;
        d[11] = 5;
        assert_eq!(parse_rdp(&d), Some((3, 5)));
    }

    #[test]
    fn ntlm_token_is_well_formed() {
        let tok = ntlm_negotiate_token();
        assert_eq!(tok[0], 0x60); // application-tagged SPNEGO
        assert!(find(&tok, b"NTLMSSP\0").is_some());
    }

    #[test]
    fn smb2_negotiate_has_five_dialects() {
        let req = smb2_negotiate_request();
        // 4 NetBIOS + 64 header + body; dialect 0x0311 must be present.
        assert!(find(&req, &[0x11, 0x03]).is_some());
        assert_eq!(req[0], 0x00); // NetBIOS session message
    }

    #[test]
    fn redis_probe_over_loopback_detects_noauth() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            if let Ok((mut c, _)) = listener.accept() {
                let mut b = [0u8; 64];
                let _ = c.read(&mut b);
                let _ = c.write_all(b"$80\r\n# Server\r\nredis_version:7.0.5\r\nos:Linux\r\n");
            }
        });
        let f = redis("127.0.0.1".parse().unwrap(), port, Duration::from_millis(1500));
        let _ = h.join();
        assert_eq!(f.get(&format!("redis.{port}.auth")).map(String::as_str), Some("none"));
        assert_eq!(f.get(&format!("redis.{port}.version")).map(String::as_str), Some("7.0.5"));
    }

    #[test]
    fn web_probe_over_loopback_reads_headers_cookies_and_login() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            if let Ok((mut c, _)) = listener.accept() {
                let mut b = [0u8; 512];
                let _ = c.read(&mut b);
                let _ = c.write_all(
                    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc\r\n\r\n<title>Home</title><form><input type=\"password\"></form>",
                );
            }
        });
        let f = web("127.0.0.1".parse().unwrap(), port, Duration::from_millis(1500), false);
        let _ = h.join();
        assert_eq!(f.get(&format!("http.{port}.server")).map(String::as_str), Some("nginx"));
        assert_eq!(f.get(&format!("http.{port}.loginForm")).map(String::as_str), Some("true"));
        assert!(f.contains_key(&format!("http.{port}.missing")), "missing security headers flagged");
        assert!(f.contains_key(&format!("http.{port}.badCookies")), "insecure cookie flagged");
    }

    #[test]
    fn snmp_sysdescr_extraction() {
        // Minimal buffer: the sysDescr OID followed by an OCTET STRING.
        let mut d = vec![0xA2, 0x00];
        d.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
        d.extend_from_slice(&[0x04, 0x05]);
        d.extend_from_slice(b"Linux");
        assert_eq!(snmp_sysdescr(&d).as_deref(), Some("Linux"));
    }
}
