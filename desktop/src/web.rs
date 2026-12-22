//! Web panel server. Serves the Android app's own web panel (app/src/main/assets/web/*) and
//! implements the same /api it expects, so the identical UI runs on the desktop with live scanning.
//! Binds to 127.0.0.1 only and answers only to a localhost Host header (blocks DNS rebinding).
//! No login is required on the desktop (localhost, single user): /api/ping reports authed.

use crate::classify;
use crate::model::{Finding, Host, Port, Severity};
use crate::{arp, scan, subnet, vuln};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering as AtOrd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INDEX_HTML: &str = include_str!("../../app/src/main/assets/web/index.html");
const APP_JS: &str = include_str!("../../app/src/main/assets/web/app.js");
const APP_CSS: &str = include_str!("../../app/src/main/assets/web/app.css");
const FAVICON: &str = include_str!("../../app/src/main/assets/web/favicon.svg");
const META_JSON: &str = include_str!("../assets/meta.json");

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[derive(Clone, Copy)]
pub struct ScanOpts {
    pub timeout: Duration,
    pub workers: usize,
    pub use_arp: bool,
}

#[derive(Clone)]
struct Net {
    label: String,
    cidr: Option<String>,
    ip: Option<String>,
    gateway: Option<String>,
    scanned: Option<String>,
    scanned_count: usize,
}

struct Record {
    id: u64,
    started: u64,
    duration: u64,
    policy: String,
    range: Option<String>,
    hosts: Vec<Host>,
    net: Net,
}

struct Live {
    id: u64,
    running: bool,
    progress: f32,
    phase: String,
    template: String,
    range: Option<String>,
    started: u64,
    finished: Option<u64>,
    hosts: Vec<Host>,
    saved: bool,
}

impl Default for Live {
    fn default() -> Self {
        Live {
            id: 0,
            running: false,
            progress: 0.0,
            phase: "Idle".into(),
            template: "basic".into(),
            range: None,
            started: 0,
            finished: None,
            hosts: Vec::new(),
            saved: false,
        }
    }
}

struct App {
    net: Net,
    default_spec: Option<String>,
    live: Live,
    records: Vec<Record>,
    db: Arc<vuln::VulnDb>,
    opts: ScanOpts,
    stop: Arc<AtomicBool>,
}

type Shared = Arc<Mutex<App>>;

fn template_name(id: &str) -> &'static str {
    match id {
        "all" => "All-in-one scan",
        "discovery" => "Host discovery",
        "basic" => "Basic network scan",
        "advanced" => "Advanced scan",
        "full" => "Full audit",
        "x-gear" => "Firewalls, switches & access points",
        "x-kev" => "Known exploited (CISA KEV)",
        "x-regresshion" => "regreSSHion · CVE-2024-6387",
        "x-smb" => "SMBv1 / EternalBlue exposure",
        "x-remote" => "Remote access exposure",
        "x-db" => "Exposed databases",
        "x-iot" => "IoT & cameras",
        "x-tls" => "SSL / TLS audit",
        "x-web" => "Web server audit",
        _ => "Scan",
    }
}

fn known_template(id: &str) -> bool {
    template_name(id) != "Scan"
}

fn kind_word(kind: &str) -> &'static str {
    match kind {
        "ROUTER" => "router",
        "FIREWALL" => "firewall",
        "SWITCH" => "switch",
        "ACCESS_POINT" => "access point",
        "PHONE" => "device",
        "COMPUTER" => "computer",
        "SERVER" => "server",
        "PRINTER" => "printer",
        "TV" => "media device",
        "CAMERA" => "camera",
        "IOT" => "device",
        "NAS" => "storage",
        _ => "device",
    }
}

fn host_title(h: &Host) -> Option<String> {
    h.hostname.clone()
}

fn host_name(h: &Host) -> String {
    if let Some(n) = &h.hostname {
        return n.clone();
    }
    if let Some(v) = &h.vendor {
        return format!("{} {}", v, kind_word(&h.kind));
    }
    h.ip.clone()
}

fn counts(hosts: &[Host]) -> [usize; 5] {
    let mut c = [0usize; 5];
    for h in hosts {
        for f in &h.findings {
            c[f.severity as usize] += 1;
        }
    }
    c
}

fn counts_json(c: &[usize; 5]) -> Value {
    json!({
        "CRITICAL": c[Severity::Critical as usize],
        "HIGH": c[Severity::High as usize],
        "MEDIUM": c[Severity::Medium as usize],
        "LOW": c[Severity::Low as usize],
        "INFO": c[Severity::Info as usize],
    })
}

fn kev_count(hosts: &[Host]) -> usize {
    hosts.iter().flat_map(|h| &h.findings).filter(|f| f.kev).count()
}

fn port_count(hosts: &[Host]) -> usize {
    hosts.iter().map(|h| h.open_ports.len()).sum()
}

fn net_json(n: &Net) -> Value {
    json!({
        "ssid": Value::Null,
        "cidr": n.cidr,
        "ip": n.ip,
        "gateway": n.gateway,
        "mode": Value::Null,
        "security": Value::Null,
        "rssi": Value::Null,
        "band": Value::Null,
        "wifi": false,
        "label": n.label,
        "scanned": n.scanned,
        "scannedCount": n.scanned_count,
    })
}

fn live_json(l: &Live) -> Value {
    json!({
        "id": l.id,
        "running": l.running,
        "progress": l.progress,
        "phase": l.phase,
        "template": l.template,
        "templateName": template_name(&l.template),
        "startedAt": l.started,
        "finishedAt": l.finished,
        "hosts": l.hosts.len(),
        "source": "web",
        "saved": l.saved,
        "range": l.range,
    })
}

fn port_json(p: &Port) -> Value {
    let mut o = json!({ "port": p.port, "service": p.service });
    if let Some(b) = &p.banner {
        o["banner"] = json!(b);
    }
    if let Some(pr) = &p.product {
        o["product"] = json!(pr);
    }
    o
}

fn finding_json(f: &Finding) -> Value {
    let mut o = json!({
        "severity": f.severity.name(),
        "title": f.title,
        "detail": f.detail,
        "pluginId": f.plugin_id,
        "family": f.family,
        "kev": f.kev,
        "confirmed": f.confirmed,
        "active": true,
    });
    if let Some(p) = f.port {
        o["port"] = json!(p);
    }
    if let Some(c) = f.cvss {
        o["cvss"] = json!(c);
    }
    if !f.cves.is_empty() {
        o["cves"] = json!(f.cves);
    }
    if let Some(e) = f.epss {
        o["epss"] = json!(e);
    }
    if let Some(p) = f.priority {
        o["priority"] = json!(p);
    }
    if let Some(s) = &f.solution {
        o["solution"] = json!(s);
    }
    if let Some(e) = &f.evidence {
        o["evidence"] = json!(e);
    }
    if !f.cve_details.is_empty() {
        o["cveDetails"] = json!(f.cve_details);
    }
    o
}

fn map_json(m: &BTreeMap<String, String>) -> Value {
    let mut o = serde_json::Map::new();
    for (k, v) in m {
        o.insert(k.clone(), json!(v));
    }
    Value::Object(o)
}

fn host_json(h: &Host) -> Value {
    let (label, _plural) = classify::type_meta(&h.kind);
    let c = {
        let mut a = [0usize; 5];
        for f in &h.findings {
            a[f.severity as usize] += 1;
        }
        a
    };
    let mut sorted = h.findings.clone();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.priority.unwrap_or(0.0).partial_cmp(&a.priority.unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal))
    });
    json!({
        "ip": h.ip,
        "key": h.key(),
        "title": host_title(h),
        "name": host_name(h),
        "label": Value::Null,
        "hostname": h.hostname,
        "nameSource": h.name_source,
        "mac": h.mac,
        "vendor": h.vendor,
        "os": h.os,
        "osSource": h.os_source,
        "type": h.kind,
        "group": classify::group_of(&h.kind),
        "typeLabel": label,
        "gateway": h.is_gateway,
        "self": h.is_self,
        "known": h.is_self || h.is_gateway,
        "latencyMs": h.latency_ms,
        "worst": h.worst().map(|s| s.name()),
        "score": h.score(),
        "openPorts": h.open_ports.iter().map(port_json).collect::<Vec<_>>(),
        "findings": sorted.iter().map(finding_json).collect::<Vec<_>>(),
        "counts": counts_json(&c),
        "facts": map_json(&h.facts),
        "extra": map_json(&h.extra),
    })
}

/// Group findings across hosts into issues (like the app's Groups.byPlugin).
fn issues_json(hosts: &[Host]) -> Vec<Value> {
    // Preserve a stable grouping; collect per group key.
    let mut order: Vec<String> = Vec::new();
    let mut groups: BTreeMap<String, Vec<(usize, Finding)>> = BTreeMap::new();
    for (hi, h) in hosts.iter().enumerate() {
        for f in &h.findings {
            let k = f.group_key();
            groups.entry(k.clone()).or_default().push((hi, f.clone()));
            if !order.contains(&k) {
                order.push(k);
            }
        }
    }
    let mut out: Vec<Value> = Vec::new();
    for key in &order {
        let items = &groups[key];
        let rep = items
            .iter()
            .max_by(|a, b| {
                a.1.severity
                    .cmp(&b.1.severity)
                    .then(a.1.priority.unwrap_or(0.0).partial_cmp(&b.1.priority.unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal))
            })
            .map(|x| &x.1)
            .unwrap();
        let severity = items.iter().map(|x| x.1.severity).max().unwrap();
        let priority = items.iter().filter_map(|x| x.1.priority).fold(0.0_f64, f64::max);
        let cvss = items.iter().filter_map(|x| x.1.cvss).fold(0.0_f64, f64::max);
        let epss = items.iter().filter_map(|x| x.1.epss).fold(0.0_f64, f64::max);
        let kev = items.iter().any(|x| x.1.kev);
        let confirmed = items.iter().all(|x| x.1.confirmed);
        let mut cves: Vec<String> = items.iter().flat_map(|x| x.1.cves.clone()).collect();
        cves.sort();
        cves.dedup();
        let cve_details = items
            .iter()
            .map(|x| &x.1)
            .max_by(|a, b| a.cvss.unwrap_or(0.0).partial_cmp(&b.cvss.unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal))
            .map(|f| f.cve_details.clone())
            .unwrap_or_default();
        let mut host_ids = std::collections::HashSet::new();
        let item_list: Vec<Value> = items
            .iter()
            .map(|(hi, f)| {
                host_ids.insert(*hi);
                let h = &hosts[*hi];
                json!({
                    "ip": h.ip,
                    "name": host_name(h),
                    "type": h.kind,
                    "port": f.port,
                    "evidence": f.evidence,
                    "title": f.title,
                    "suppressed": Value::Null,
                })
            })
            .collect();
        out.push(json!({
            "key": key,
            "title": rep.title,
            "severity": severity.name(),
            "family": rep.family,
            "familyLabel": vuln::family_label(&rep.family),
            "priority": priority,
            "cvss": if cvss > 0.0 { json!(cvss) } else { Value::Null },
            "kev": kev,
            "epss": if epss > 0.0 { json!(epss) } else { Value::Null },
            "cves": cves,
            "cveDetails": cve_details,
            "detail": rep.detail,
            "solution": rep.solution,
            "seeAlso": Vec::<String>::new(),
            "confirmed": confirmed,
            "suppressed": false,
            "hostCount": host_ids.len(),
            "items": item_list,
        }));
    }
    out.sort_by(|a, b| {
        let sa = sev_rank(a["severity"].as_str().unwrap_or("INFO"));
        let sb = sev_rank(b["severity"].as_str().unwrap_or("INFO"));
        sb.cmp(&sa)
            .then(b["priority"].as_f64().unwrap_or(0.0).partial_cmp(&a["priority"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal))
    });
    out
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn summary_json(r: &Record) -> Value {
    let c = counts(&r.hosts);
    let finished = if r.duration > 0 { json!(r.started + r.duration) } else { Value::Null };
    json!({
        "id": r.id,
        "startedAt": r.started,
        "finishedAt": finished,
        "durationMs": r.duration,
        "network": r.net.label,
        "cidr": r.net.cidr,
        "range": r.range,
        "policy": r.policy,
        "policyName": template_name(&r.policy),
        "hosts": r.hosts.len(),
        "ports": port_count(&r.hosts),
        "counts": counts_json(&c),
        "kev": kev_count(&r.hosts),
        "stale": false,
    })
}

fn diff_json(cur: &[Host], prev: &[Host]) -> Value {
    let cur_ips: std::collections::HashSet<&str> = cur.iter().map(|h| h.ip.as_str()).collect();
    let prev_ips: std::collections::HashSet<&str> = prev.iter().map(|h| h.ip.as_str()).collect();
    let added: Vec<String> = cur.iter().filter(|h| !prev_ips.contains(h.ip.as_str())).map(|h| h.ip.clone()).collect();
    let removed: Vec<String> = prev.iter().filter(|h| !cur_ips.contains(h.ip.as_str())).map(|h| h.ip.clone()).collect();
    let mut port_changes: Vec<Value> = Vec::new();
    for h in cur {
        if let Some(p) = prev.iter().find(|x| x.ip == h.ip) {
            let now: std::collections::HashSet<u16> = h.open_ports.iter().map(|x| x.port).collect();
            let was: std::collections::HashSet<u16> = p.open_ports.iter().map(|x| x.port).collect();
            let mut opened: Vec<u16> = now.difference(&was).copied().collect();
            let mut closed: Vec<u16> = was.difference(&now).copied().collect();
            opened.sort_unstable();
            closed.sort_unstable();
            if !opened.is_empty() || !closed.is_empty() {
                let mut parts = Vec::new();
                for p in opened {
                    parts.push(format!("+{p}/tcp"));
                }
                for p in closed {
                    parts.push(format!("-{p}/tcp"));
                }
                port_changes.push(json!({ "ip": h.ip, "change": parts.join(" ") }));
            }
        }
    }
    json!({ "added": added, "removed": removed, "portChanges": port_changes })
}

fn detail_json(r: &Record, is_live: bool, prev: Option<&[Host]>) -> Value {
    let mut o = summary_json(r);
    o["live"] = json!(is_live);
    o["networkInfo"] = net_json(&r.net);
    o["evaluatedAt"] = Value::Null;
    let mut hosts = r.hosts.clone();
    hosts.sort_by_key(|h| h.ip_sort_key());
    o["hostList"] = json!(hosts.iter().map(host_json).collect::<Vec<_>>());
    o["issues"] = json!(issues_json(&r.hosts));
    if let Some(p) = prev {
        let d = diff_json(&r.hosts, p);
        let empty = d["added"].as_array().map(|a| a.is_empty()).unwrap_or(true)
            && d["removed"].as_array().map(|a| a.is_empty()).unwrap_or(true)
            && d["portChanges"].as_array().map(|a| a.is_empty()).unwrap_or(true);
        if !empty {
            o["diff"] = d;
        }
    }
    o
}

// ---------------------------------------------------------------------------------------------
// Scan runner (background thread, updates shared Live progressively).

fn live_to_record(app: &App) -> Record {
    Record {
        id: app.live.id,
        started: app.live.started,
        duration: app.live.finished.map(|f| f.saturating_sub(app.live.started)).unwrap_or(0),
        policy: app.live.template.clone(),
        range: app.live.range.clone(),
        hosts: app.live.hosts.clone(),
        net: app.net.clone(),
    }
}

fn run_scan_bg(shared: Shared, template: String, range: Option<String>) {
    let (opts, db, stop, net, targets): (ScanOpts, Arc<vuln::VulnDb>, Arc<AtomicBool>, Net, Vec<Ipv4Addr>) = {
        let mut app = shared.lock().unwrap();
        app.stop.store(false, AtOrd::SeqCst);
        let spec = range.clone().or_else(|| app.default_spec.clone());
        let targets = match &spec {
            Some(s) => subnet::parse_targets(s).unwrap_or_default(),
            None => match subnet::local_ipv4() {
                Some(ip) => subnet::hosts_of(ip, 24),
                None => Vec::new(),
            },
        };
        let id = now_ms();
        app.live = Live {
            id,
            running: true,
            progress: 0.0,
            phase: "Discovering hosts".into(),
            template: template.clone(),
            range: range.clone(),
            started: id,
            finished: None,
            hosts: Vec::new(),
            saved: false,
        };
        (app.opts, Arc::clone(&app.db), Arc::clone(&app.stop), app.net.clone(), targets)
    };

    let _ = (&net, &db);
    let discovery_only = template == "discovery";

    // Phase 1: discovery sweep + ARP.
    let found = discover(&targets, &opts, &stop);
    let mut alive: Vec<Ipv4Addr> = found.keys().copied().collect();
    alive.sort_unstable();
    let gw = arp::default_gateway();
    let local = subnet::local_ipv4();
    {
        let mut app = shared.lock().unwrap();
        app.live.progress = 0.3;
        app.live.phase = format!("{} host(s) up", alive.len());
        app.live.hosts = alive
            .iter()
            .map(|ip| {
                let mut h = Host::new(&ip.to_string());
                h.found_via = found.get(ip).cloned().unwrap_or_default();
                h.is_gateway = Some(*ip) == gw;
                h.is_self = Some(*ip) == local;
                h
            })
            .collect();
    }

    let arp_table = if opts.use_arp { arp::table() } else { Default::default() };

    // Phase 2: deep port scan (skipped for host discovery).
    let deep = if discovery_only || stop.load(AtOrd::SeqCst) {
        Default::default()
    } else {
        {
            let mut app = shared.lock().unwrap();
            app.live.phase = "Scanning ports".into();
            app.live.progress = 0.4;
        }
        scan::connect_scan(&alive, crate::TOP_PORTS, opts.timeout, opts.workers)
    };

    // Phase 3: banners + vulnerability assessment, per host (progress 0.4 -> 1.0).
    let total = alive.len().max(1);
    let mut built: Vec<Host> = Vec::new();
    for (i, ip) in alive.iter().enumerate() {
        if stop.load(AtOrd::SeqCst) {
            break;
        }
        let mut h = Host::new(&ip.to_string());
        h.found_via = found.get(ip).cloned().unwrap_or_default();
        h.mac = arp_table.get(ip).cloned();
        h.is_gateway = Some(*ip) == gw;
        h.is_self = Some(*ip) == local;
        let mut open: Vec<u16> = deep
            .get(ip)
            .map(|v| v.iter().filter(|(_, s)| *s == scan::State::Open).map(|(p, _)| *p).collect())
            .unwrap_or_default();
        open.sort_unstable();
        h.open_ports = open
            .iter()
            .map(|&p| {
                let banner = if discovery_only { None } else { scan::grab_banner(*ip, p, opts.timeout) };
                Port { port: p, service: vuln::service_name(p).to_string(), banner, product: None }
            })
            .collect();
        h.kind = classify::device_type(&h);
        h.os = guess_os(&h);
        if h.os.is_some() {
            h.os_source = Some("banner".into());
        }
        if !discovery_only {
            db.assess(&mut h);
        }
        built.push(h);

        let mut app = shared.lock().unwrap();
        if app.live.id != 0 {
            app.live.progress = 0.4 + 0.6 * ((i + 1) as f32 / total as f32);
            app.live.phase = format!("Checked {}/{}", i + 1, total);
            app.live.hosts = built.clone();
        }
    }

    // Finalise: save the record.
    let mut app = shared.lock().unwrap();
    let stopped = stop.load(AtOrd::SeqCst);
    let fin = now_ms();
    app.live.hosts = built.clone();
    app.live.running = false;
    app.live.progress = 1.0;
    app.live.phase = if stopped { "Stopped".into() } else { "Done".into() };
    app.live.finished = Some(fin);
    app.live.saved = true;
    let rec = Record {
        id: app.live.id,
        started: app.live.started,
        duration: fin.saturating_sub(app.live.started),
        policy: template.clone(),
        range: range.clone(),
        hosts: built,
        net: app.net.clone(),
    };
    app.records.insert(0, rec);
}

fn guess_os(h: &Host) -> Option<String> {
    for p in &h.open_ports {
        if let Some(b) = &p.banner {
            let low = b.to_ascii_lowercase();
            if low.contains("ubuntu") {
                return Some("Linux (Ubuntu)".into());
            }
            if low.contains("debian") {
                return Some("Linux (Debian)".into());
            }
            if low.contains("raspbian") {
                return Some("Linux (Raspberry Pi)".into());
            }
        }
    }
    None
}

/// Discovery: a TCP connect sweep (also fills the ARP table) plus the ARP table itself.
fn discover(targets: &[Ipv4Addr], o: &ScanOpts, stop: &AtomicBool) -> std::collections::HashMap<Ipv4Addr, String> {
    use std::collections::{HashMap, HashSet};
    let set: HashSet<Ipv4Addr> = targets.iter().copied().collect();
    let mut found: HashMap<Ipv4Addr, String> = HashMap::new();
    if stop.load(AtOrd::SeqCst) {
        return found;
    }
    let hits = scan::connect_scan(targets, scan::SWEEP_PORTS, o.timeout, o.workers);
    for (ip, ports) in &hits {
        if let Some((p, st)) = ports.iter().min_by_key(|(p, _)| *p) {
            let how = if *st == scan::State::Open { format!("tcp:{p}") } else { "tcp-reset".to_string() };
            found.entry(*ip).or_insert(how);
        }
    }
    if o.use_arp {
        for ip in arp::table().keys() {
            if set.contains(ip) {
                found.entry(*ip).or_insert_with(|| "arp".to_string());
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------------------------
// HTTP

struct Req {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    host: Option<String>,
    body: Vec<u8>,
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = (hexval(b[i + 1]), hexval(b[i + 2]));
                if let (Some(a), Some(c)) = h {
                    out.push(a * 16 + c);
                    i += 3;
                    continue;
                }
                out.push(b[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_req(stream: &TcpStream) -> std::io::Result<Req> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut it = line.split_whitespace();
    let method = it.next().unwrap_or("GET").to_string();
    let raw_path = it.next().unwrap_or("/").to_string();
    let (path, qs) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path, String::new()),
    };
    let mut query = BTreeMap::new();
    for kv in qs.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        query.insert(url_decode(k), url_decode(v));
    }
    let mut host = None;
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("host:") {
            host = Some(v.trim().to_string());
        } else if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length.min(1 << 20)];
    if !body.is_empty() {
        reader.read_exact(&mut body)?;
    }
    Ok(Req { method, path, query, host, body })
}

fn send(mut s: TcpStream, status: &str, ctype: &str, body: &[u8], extra: &[(&str, &str)]) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.0 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nContent-Security-Policy: {CSP}\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

fn json_resp(s: TcpStream, status: &str, v: &Value) -> std::io::Result<()> {
    send(s, status, "application/json; charset=utf-8", serde_json::to_vec(v).unwrap_or_default().as_slice(), &[])
}

fn host_ok(host: &Option<String>) -> bool {
    match host {
        None => false,
        Some(h) => {
            let name = h.split(':').next().unwrap_or("");
            name == "127.0.0.1" || name == "localhost" || name == "[::1]"
        }
    }
}

fn resolve<'a>(app: &'a App, id: &str) -> Option<(Record, bool)> {
    match id {
        "live" => {
            if app.live.id != 0 && !app.live.saved {
                Some((live_to_record(app), true))
            } else if app.live.id != 0 {
                app.records.iter().find(|r| r.id == app.live.id).map(|r| (clone_rec(r), false))
            } else {
                app.records.first().map(|r| (clone_rec(r), false))
            }
        }
        "latest" => app.records.first().map(|r| (clone_rec(r), false)),
        _ => id.parse::<u64>().ok().and_then(|n| {
            if n == app.live.id && app.live.running {
                Some((live_to_record(app), true))
            } else {
                app.records.iter().find(|r| r.id == n).map(|r| (clone_rec(r), false))
            }
        }),
    }
}

fn clone_rec(r: &Record) -> Record {
    Record {
        id: r.id,
        started: r.started,
        duration: r.duration,
        policy: r.policy.clone(),
        range: r.range.clone(),
        hosts: r.hosts.clone(),
        net: r.net.clone(),
    }
}

/// The record that precedes `id` in time, for the change diff.
fn prev_hosts(app: &App, id: u64, started: u64) -> Option<Vec<Host>> {
    app.records
        .iter()
        .filter(|r| r.id != id && r.started < started)
        .max_by_key(|r| r.started)
        .map(|r| r.hosts.clone())
}

fn handle(stream: TcpStream, shared: Shared) -> std::io::Result<()> {
    let req = match parse_req(&stream) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    if !host_ok(&req.host) {
        return send(stream, "421 Misdirected Request", "text/plain", b"Open http://127.0.0.1 on this machine.", &[]);
    }
    let p = req.path.as_str();
    let get = req.method == "GET" || req.method == "HEAD";
    let post = req.method == "POST";

    // Static assets.
    match p {
        "/" | "/index.html" if get => return send(stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes(), &[]),
        "/app.js" if get => return send(stream, "200 OK", "text/javascript; charset=utf-8", APP_JS.as_bytes(), &[]),
        "/app.css" if get => return send(stream, "200 OK", "text/css; charset=utf-8", APP_CSS.as_bytes(), &[]),
        "/favicon.svg" if get => return send(stream, "200 OK", "image/svg+xml", FAVICON.as_bytes(), &[]),
        _ => {}
    }

    // API.
    match p {
        "/api/ping" => {
            return json_resp(stream, "200 OK", &json!({ "name": "SherSec", "version": crate::VERSION, "authed": true }));
        }
        "/api/login" if post => return json_resp(stream, "200 OK", &json!({ "ok": true })),
        "/api/logout" if post => return json_resp(stream, "200 OK", &json!({ "ok": true })),
        "/api/meta" if get => return send(stream, "200 OK", "application/json; charset=utf-8", META_JSON.as_bytes(), &[]),
        "/api/state" if get => {
            let app = shared.lock().unwrap();
            let v = json!({
                "network": net_json(&app.net),
                "scan": live_json(&app.live),
                "latestId": app.records.first().map(|r| r.id),
                "scanCount": app.records.len(),
                "theme": "slate",
                "time": now_ms(),
            });
            return json_resp(stream, "200 OK", &v);
        }
        "/api/scans" if get => {
            let app = shared.lock().unwrap();
            let v: Vec<Value> = app.records.iter().map(summary_json).collect();
            return json_resp(stream, "200 OK", &json!(v));
        }
        "/api/scan" if post => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let template = body.get("template").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !known_template(&template) {
                return json_resp(stream, "400 Bad Request", &json!({ "error": "Unknown scan policy" }));
            }
            let range = body.get("range").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if let Some(r) = &range {
                if let Err(e) = subnet::parse_targets(r) {
                    return json_resp(stream, "400 Bad Request", &json!({ "error": e }));
                }
            }
            {
                let app = shared.lock().unwrap();
                if app.live.running {
                    return json_resp(stream, "409 Conflict", &json!({ "error": "A scan is already running" }));
                }
            }
            let sh = Arc::clone(&shared);
            std::thread::spawn(move || run_scan_bg(sh, template, range));
            return json_resp(stream, "200 OK", &json!({ "ok": true }));
        }
        "/api/scan/stop" if post => {
            let app = shared.lock().unwrap();
            app.stop.store(true, AtOrd::SeqCst);
            return json_resp(stream, "200 OK", &json!({ "ok": true }));
        }
        "/api/range" if get => {
            let q = req.query.get("q").cloned().unwrap_or_default();
            let v = match subnet::parse_targets(&q) {
                Ok(addrs) if !addrs.is_empty() => {
                    let count = addrs.len();
                    let first = addrs.first().unwrap();
                    let last = addrs.last().unwrap();
                    let plain = count <= 256;
                    json!({ "ok": true, "text": q, "count": count, "span": format!("{first} – {last}"), "plain": plain })
                }
                Ok(_) => json!({ "ok": false, "error": "No addresses in that range" }),
                Err(e) => json!({ "ok": false, "error": e }),
            };
            return json_resp(stream, "200 OK", &v);
        }
        _ => {}
    }

    // /api/scans/{id}, /api/scans/{id}/export, /api/scans/{id}/devices
    let parts: Vec<&str> = p.trim_start_matches('/').split('/').collect();
    if parts.len() >= 2 && parts[0] == "api" && parts[1] == "scans" && get {
        if parts.len() == 3 {
            let app = shared.lock().unwrap();
            return match resolve(&app, parts[2]) {
                Some((rec, is_live)) => {
                    let prev = prev_hosts(&app, rec.id, rec.started);
                    json_resp(stream, "200 OK", &detail_json(&rec, is_live, prev.as_deref()))
                }
                None => json_resp(stream, "404 Not Found", &json!({ "error": "Scan not found" })),
            };
        }
        if parts.len() == 4 && parts[3] == "export" {
            let app = shared.lock().unwrap();
            let rec = match resolve(&app, parts[2]) {
                Some((r, _)) => r,
                None => return json_resp(stream, "404 Not Found", &json!({ "error": "Scan not found" })),
            };
            let fmt = req.query.get("format").map(|s| s.as_str()).unwrap_or("pdf");
            return export_report(stream, &rec, fmt);
        }
        if parts.len() == 4 && parts[3] == "devices" {
            let app = shared.lock().unwrap();
            let rec = match resolve(&app, parts[2]) {
                Some((r, _)) => r,
                None => return json_resp(stream, "404 Not Found", &json!({ "error": "Scan not found" })),
            };
            let fmt = req.query.get("format").map(|s| s.as_str()).unwrap_or("csv");
            return export_devices(stream, &rec, fmt);
        }
    }

    send(stream, "404 Not Found", "text/plain", b"Not found", &[])
}

// ---------------------------------------------------------------------------------------------
// Exports

fn file_stamp(ms: u64) -> String {
    // A coarse UTC stamp from epoch millis, no chrono dependency.
    let secs = ms / 1000;
    let days = secs / 86400;
    let (y, mo, d) = civil_from_days(days as i64);
    let h = (secs % 86400) / 3600;
    let mi = (secs % 3600) / 60;
    format!("{y:04}{mo:02}{d:02}_{h:02}{mi:02}")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn csv_cell(s: &str) -> String {
    let needs = s.starts_with('=') || s.starts_with('+') || s.starts_with('-') || s.starts_with('@');
    let s = if needs { format!("'{s}") } else { s.to_string() };
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn export_devices(stream: TcpStream, r: &Record, fmt: &str) -> std::io::Result<()> {
    let mut hosts = r.hosts.clone();
    hosts.sort_by_key(|h| h.ip_sort_key());
    let name = format!("shersec_devices_{}.{}", file_stamp(r.started), fmt);
    let disp = format!("attachment; filename=\"{name}\"");
    match fmt {
        "json" => {
            let v: Vec<Value> = hosts.iter().map(host_json).collect();
            send(stream, "200 OK", "application/json; charset=utf-8", serde_json::to_vec_pretty(&v).unwrap_or_default().as_slice(), &[("Content-Disposition", &disp)])
        }
        "txt" => {
            let mut out = String::new();
            out.push_str(&format!("{:<15}  {:<22}  {:<18}  {:<16}  {}\n", "IP", "Name", "MAC", "Type", "Open ports"));
            for h in &hosts {
                let ports: Vec<String> = h.open_ports.iter().map(|p| p.port.to_string()).collect();
                out.push_str(&format!(
                    "{:<15}  {:<22}  {:<18}  {:<16}  {}\n",
                    h.ip,
                    trunc(&host_name(h), 22),
                    h.mac.as_deref().unwrap_or("-"),
                    classify::type_meta(&h.kind).0,
                    ports.join(" ")
                ));
            }
            send(stream, "200 OK", "text/plain; charset=utf-8", out.as_bytes(), &[("Content-Disposition", &disp)])
        }
        _ => {
            // CSV
            let mut out = String::from("IP,Hostname,Name,MAC,Vendor,Type,OS,Open ports,Services,Risk\n");
            for h in &hosts {
                let ports: Vec<String> = h.open_ports.iter().map(|p| p.port.to_string()).collect();
                let svcs: Vec<String> = h.open_ports.iter().map(|p| p.service.clone()).collect();
                let cells = [
                    h.ip.clone(),
                    h.hostname.clone().unwrap_or_default(),
                    host_name(h),
                    h.mac.clone().unwrap_or_default(),
                    h.vendor.clone().unwrap_or_default(),
                    classify::type_meta(&h.kind).0.to_string(),
                    h.os.clone().unwrap_or_default(),
                    ports.join(" "),
                    svcs.join(" "),
                    h.worst().map(|s| s.name()).unwrap_or("").to_string(),
                ];
                out.push_str(&cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
                out.push('\n');
            }
            send(stream, "200 OK", "text/csv; charset=utf-8", out.as_bytes(), &[("Content-Disposition", &disp)])
        }
    }
}

fn report_lines(r: &Record) -> Vec<String> {
    let c = counts(&r.hosts);
    let mut lines = vec![
        "#SherSec scan report".to_string(),
        format!("Network:   {}", r.net.label),
        format!("Scope:     {}", r.range.clone().or(r.net.cidr.clone()).unwrap_or_default()),
        format!("Policy:    {}", template_name(&r.policy)),
        format!("Devices:   {}   Open ports: {}", r.hosts.len(), port_count(&r.hosts)),
        format!(
            "Findings:  {} critical, {} high, {} medium, {} low, {} info   ({} known-exploited)",
            c[Severity::Critical as usize], c[Severity::High as usize], c[Severity::Medium as usize],
            c[Severity::Low as usize], c[Severity::Info as usize], kev_count(&r.hosts)
        ),
        String::new(),
    ];
    let issues = issues_json(&r.hosts);
    lines.push("#Findings".to_string());
    if issues.is_empty() {
        lines.push("No findings.".to_string());
    }
    for i in &issues {
        let sev = i["severity"].as_str().unwrap_or("INFO");
        let title = i["title"].as_str().unwrap_or("");
        let hc = i["hostCount"].as_u64().unwrap_or(0);
        lines.push(format!("[{sev}] {title}  ({hc} device(s))"));
        if let Some(d) = i["detail"].as_str() {
            lines.push(format!("   {d}"));
        }
        if let Some(s) = i["solution"].as_str() {
            lines.push(format!("   Fix: {s}"));
        }
        if let Some(items) = i["items"].as_array() {
            for it in items {
                let ip = it["ip"].as_str().unwrap_or("");
                let ev = it["evidence"].as_str().unwrap_or("");
                lines.push(format!("   - {ip}  {ev}"));
            }
        }
        lines.push(String::new());
    }
    lines.push("#Device inventory".to_string());
    let mut hosts = r.hosts.clone();
    hosts.sort_by_key(|h| h.ip_sort_key());
    for h in &hosts {
        let ports: Vec<String> = h.open_ports.iter().map(|p| p.port.to_string()).collect();
        lines.push(format!(
            "{:<15} {:<10} {:<20} {}",
            h.ip,
            classify::type_meta(&h.kind).0,
            trunc(&host_name(h), 20),
            if ports.is_empty() { "-".to_string() } else { ports.join(",") }
        ));
    }
    lines
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn report_html(r: &Record) -> String {
    let c = counts(&r.hosts);
    let mut h = String::new();
    h.push_str("<!doctype html><html><head><meta charset=\"utf-8\"><title>SherSec report</title><style>");
    h.push_str("body{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#111}");
    h.push_str("h1{font-size:20px}h2{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}");
    h.push_str("table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ddd;padding:5px 8px;text-align:left;font-size:13px}");
    h.push_str(".sev{font-weight:700;padding:1px 6px;border-radius:4px;color:#fff;font-size:11px}");
    h.push_str(".CRITICAL{background:#b4232a}.HIGH{background:#d33}.MEDIUM{background:#c90;color:#000}.LOW{background:#38f}.INFO{background:#777}");
    h.push_str(".ev{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#444;white-space:pre-wrap}</style></head><body>");
    h.push_str("<h1>SherSec scan report</h1>");
    h.push_str(&format!(
        "<p><b>Network:</b> {}<br><b>Scope:</b> {}<br><b>Policy:</b> {}<br><b>Devices:</b> {} · <b>Open ports:</b> {}</p>",
        html_escape(&r.net.label),
        html_escape(&r.range.clone().or(r.net.cidr.clone()).unwrap_or_default()),
        template_name(&r.policy),
        r.hosts.len(),
        port_count(&r.hosts)
    ));
    h.push_str(&format!(
        "<p>Findings: <span class=\"sev CRITICAL\">{}</span> <span class=\"sev HIGH\">{}</span> <span class=\"sev MEDIUM\">{}</span> <span class=\"sev LOW\">{}</span> <span class=\"sev INFO\">{}</span> · {} known-exploited</p>",
        c[Severity::Critical as usize], c[Severity::High as usize], c[Severity::Medium as usize], c[Severity::Low as usize], c[Severity::Info as usize], kev_count(&r.hosts)
    ));
    h.push_str("<h2>Findings</h2>");
    let issues = issues_json(&r.hosts);
    if issues.is_empty() {
        h.push_str("<p>No findings.</p>");
    }
    for i in &issues {
        let sev = i["severity"].as_str().unwrap_or("INFO");
        h.push_str(&format!(
            "<div style=\"margin:14px 0\"><span class=\"sev {}\">{}</span> <b>{}</b>",
            sev, sev, html_escape(i["title"].as_str().unwrap_or(""))
        ));
        if let Some(d) = i["detail"].as_str() {
            h.push_str(&format!("<p>{}</p>", html_escape(d)));
        }
        if let Some(s) = i["solution"].as_str() {
            h.push_str(&format!("<p><b>Fix:</b> {}</p>", html_escape(s)));
        }
        if let Some(items) = i["items"].as_array() {
            h.push_str("<table><tr><th>Device</th><th>Port</th><th>Evidence</th></tr>");
            for it in items {
                h.push_str(&format!(
                    "<tr><td>{} ({})</td><td>{}</td><td class=\"ev\">{}</td></tr>",
                    html_escape(it["ip"].as_str().unwrap_or("")),
                    html_escape(it["name"].as_str().unwrap_or("")),
                    it["port"].as_u64().map(|p| p.to_string()).unwrap_or_default(),
                    html_escape(it["evidence"].as_str().unwrap_or(""))
                ));
            }
            h.push_str("</table>");
        }
        h.push_str("</div>");
    }
    h.push_str("<h2>Device inventory</h2><table><tr><th>IP</th><th>Name</th><th>Type</th><th>MAC</th><th>Vendor</th><th>OS</th><th>Open ports</th><th>Risk</th></tr>");
    let mut hosts = r.hosts.clone();
    hosts.sort_by_key(|x| x.ip_sort_key());
    for host in &hosts {
        let ports: Vec<String> = host.open_ports.iter().map(|p| p.port.to_string()).collect();
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&host.ip),
            html_escape(&host_name(host)),
            classify::type_meta(&host.kind).0,
            html_escape(host.mac.as_deref().unwrap_or("")),
            html_escape(host.vendor.as_deref().unwrap_or("")),
            html_escape(host.os.as_deref().unwrap_or("")),
            ports.join(" "),
            host.worst().map(|s| s.name()).unwrap_or("")
        ));
    }
    h.push_str("</table><p style=\"color:#777;font-size:12px;margin-top:24px\">Non-intrusive safe checks only. Version matches may be back-ported — verify before acting.</p></body></html>");
    h
}

fn export_report(stream: TcpStream, r: &Record, fmt: &str) -> std::io::Result<()> {
    let stamp = file_stamp(r.started);
    match fmt {
        "json" => {
            let v = detail_json(r, false, None);
            let name = format!("shersec_{stamp}.json");
            send(stream, "200 OK", "application/json; charset=utf-8", serde_json::to_vec_pretty(&v).unwrap_or_default().as_slice(), &[("Content-Disposition", &format!("attachment; filename=\"{name}\""))])
        }
        "csv" => {
            let mut out = String::from("Severity,Host,Port,Title,CVSS,KEV,CVEs,Solution\n");
            for h in &r.hosts {
                for f in &h.findings {
                    let cells = [
                        f.severity.name().to_string(),
                        h.ip.clone(),
                        f.port.map(|p| p.to_string()).unwrap_or_default(),
                        f.title.clone(),
                        f.cvss.map(|c| format!("{c:.1}")).unwrap_or_default(),
                        if f.kev { "yes".into() } else { String::new() },
                        f.cves.join(" "),
                        f.solution.clone().unwrap_or_default(),
                    ];
                    out.push_str(&cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
                    out.push('\n');
                }
            }
            let name = format!("shersec_{stamp}.csv");
            send(stream, "200 OK", "text/csv; charset=utf-8", out.as_bytes(), &[("Content-Disposition", &format!("attachment; filename=\"{name}\""))])
        }
        "html" => {
            let name = format!("shersec_{stamp}.html");
            send(stream, "200 OK", "text/html; charset=utf-8", report_html(r).as_bytes(), &[("Content-Disposition", &format!("inline; filename=\"{name}\""))])
        }
        _ => {
            let bytes = crate::pdf::render(&report_lines(r));
            let name = format!("shersec_{stamp}.pdf");
            send(stream, "200 OK", "application/pdf", &bytes, &[("Content-Disposition", &format!("attachment; filename=\"{name}\""))])
        }
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        let t: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{t}…")
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------------------------------------

fn build_net(spec: &Option<String>) -> Net {
    let local = subnet::local_ipv4();
    let gw = arp::default_gateway();
    let (cidr, scanned, scanned_count, label) = match (spec, local) {
        (Some(s), _) => (None, Some(s.clone()), subnet::parse_targets(s).map(|v| v.len()).unwrap_or(0), s.clone()),
        (None, Some(ip)) => {
            let o = ip.octets();
            let c = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
            (Some(c.clone()), Some(c.clone()), 254, c)
        }
        (None, None) => (None, None, 0, "Network".to_string()),
    };
    Net {
        label,
        cidr,
        ip: local.map(|i| i.to_string()),
        gateway: gw.map(|g| g.to_string()),
        scanned,
        scanned_count,
    }
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

pub fn serve(port: u16, spec: &Option<String>, opts: ScanOpts, open: bool) -> std::io::Result<()> {
    let db = Arc::new(vuln::VulnDb::parse(crate::VULNDB).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("vulndb: {e}")))?);
    let net = build_net(spec);
    let app = App {
        net,
        default_spec: spec.clone(),
        live: Live::default(),
        records: Vec::new(),
        db,
        opts,
        stop: Arc::new(AtomicBool::new(false)),
    };
    let shared: Shared = Arc::new(Mutex::new(app));

    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| std::io::Error::new(e.kind(), format!("could not bind 127.0.0.1:{port}: {e}. Try --serve <other port>.")))?;
    let url = format!("http://127.0.0.1:{port}");
    eprintln!("SherSec desktop — dashboard at {url}");
    eprintln!("The same panel as the phone app. Press Ctrl-C to stop.");
    if open {
        let u = url.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            open_browser(&u);
        });
    }
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let sh = Arc::clone(&shared);
        std::thread::spawn(move || {
            let _ = handle(stream, sh);
        });
    }
    Ok(())
}

// Keep a reference to Instant so an unused-import warning does not appear if refactored.
#[allow(dead_code)]
fn _unused(_: Instant) {}
