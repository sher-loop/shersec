//! Web panel server. Serves the Android app's own web panel (app/src/main/assets/web/*) and
//! implements the same /api it expects, so the identical UI runs on the desktop with live scanning.
//! Binds to 127.0.0.1 only and answers only to a localhost Host header (blocks DNS rebinding).
//! No login is required on the desktop (localhost, single user): /api/ping reports authed.

use crate::classify;
use crate::model::{Finding, Host, Port, Severity};
use crate::{arp, pdf, probes, scan, subnet, vuln};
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

#[derive(Clone)]
pub struct ScanOpts {
    pub timeout: Duration,
    pub workers: usize,
    pub use_arp: bool,
    pub vulndb: Option<String>,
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
    if !f.see_also.is_empty() {
        o["seeAlso"] = json!(f.see_also);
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
            "seeAlso": rep.see_also.clone(),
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
        (app.opts.clone(), Arc::clone(&app.db), Arc::clone(&app.stop), app.net.clone(), targets)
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
        let sh = Arc::clone(&shared);
        scan::connect_scan_progress(&alive, crate::TOP_PORTS, opts.timeout, opts.workers, move |f| {
            let mut app = sh.lock().unwrap();
            if app.live.id != 0 {
                app.live.progress = 0.4 + 0.25 * f;
                app.live.phase = format!("Scanning ports… {}%", (f * 100.0) as u32);
            }
        })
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
        if !discovery_only {
            probes::probe_host(&mut h, opts.timeout, true);
        }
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
            app.live.progress = 0.65 + 0.35 * ((i + 1) as f32 / total as f32);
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn human_dt(ms: u64) -> String {
    if ms == 0 {
        return "—".into();
    }
    let secs = ms / 1000;
    let days = secs / 86400;
    let (y, mo, d) = civil_from_days(days as i64);
    let h = (secs % 86400) / 3600;
    let mi = (secs % 3600) / 60;
    let s = secs % 60;
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mon = M[(mo - 1).clamp(0, 11) as usize];
    format!("{d:02} {mon} {y:04}, {h:02}:{mi:02}:{s:02} UTC")
}

fn dur_human(ms: u64) -> String {
    if ms == 0 {
        return "—".into();
    }
    let s = ms / 1000;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    }
}

const REPORT_CSS: &str = r#"
*{box-sizing:border-box}
body{font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--fg);background:var(--bg);margin:0}
:root{
  --bg:#FFFFFF;--panel:#F3F4F6;--line:#D9DCE1;--line2:#B8BEC6;--dim:#6B7280;--mid:#374151;--fg:#1F2937;--strong:#0B0F17;
  --accent:#1F2937;--on-accent:#FFFFFF;--zebra:#FAFBFC;--r:8px;
  --crit:#B42318;--high:#DC6803;--med:#CA8A04;--low:#2563EB;--info:#6B7280;--ok:#15803D;--on:#FFFFFF;
}
.wrap{max-width:1120px;margin:0 auto;padding:0 20px}
main.wrap{padding-bottom:64px}
a{color:var(--low);text-decoration:none;word-break:break-all}
a:hover{text-decoration:underline}
.hero{background:var(--accent);color:var(--on-accent);padding:26px 0 24px;margin-bottom:8px}
.brand{font-weight:800;letter-spacing:.5px;font-size:12px;opacity:.8;text-transform:uppercase}
.hero h1{font-size:26px;margin:6px 0 4px}
.hero .tag{opacity:.82;font-size:13px}
.hero .meta{margin-top:10px;font-size:13px;opacity:.95}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:0 22px;margin-top:16px;font-size:12.5px}
.facts div{padding:5px 0;border-top:1px solid rgba(255,255,255,.16)}
.facts b{display:block;opacity:.7;font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.3px;margin-bottom:1px}
h2{font-size:17px;margin:34px 0 10px;color:var(--strong);border-bottom:1px solid var(--line);padding-bottom:5px}
h3{font-size:14.5px;margin:18px 0 6px;color:var(--strong)}
.cards{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:14px 0}
.tile{border-radius:var(--r);padding:12px 8px;text-align:center}
.tile .n{font-size:24px;font-weight:800;line-height:1}
.tile .l{font-size:10.5px;text-transform:uppercase;letter-spacing:.3px;margin-top:5px}
.tile.sev{color:var(--on);background:var(--c,var(--info))}.tile.sev .l{color:rgba(255,255,255,.85)}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid var(--line);padding:6px 9px;text-align:left;vertical-align:top}
th{background:var(--panel);font-size:11px;text-transform:uppercase;letter-spacing:.3px;color:var(--mid)}
tr:nth-child(even) td{background:var(--zebra)}
.sev,.pill{display:inline-block;font-weight:700;padding:1px 8px;border-radius:999px;font-size:11px;background:var(--c,var(--info));color:var(--o,var(--on));white-space:nowrap}
.CRITICAL{--c:var(--crit);--o:var(--on)}.HIGH{--c:var(--high);--o:var(--on)}.MEDIUM{--c:var(--med);--o:var(--on)}.LOW{--c:var(--low);--o:var(--on)}.INFO{--c:var(--info);--o:var(--on)}.KEV{--c:#7C2D12;--o:#fff}
.chips{margin:6px 0}
.chip{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 9px;font-size:11px;color:var(--mid);margin:0 5px 5px 0;background:var(--panel)}
.vuln{border:1px solid var(--line);border-left:5px solid var(--c,var(--info));border-radius:var(--r);padding:12px 16px;margin:14px 0;background:#fff}
.vuln.CRITICAL{--c:var(--crit)}.vuln.HIGH{--c:var(--high)}.vuln.MEDIUM{--c:var(--med)}.vuln.LOW{--c:var(--low)}.vuln.INFO{--c:var(--info)}
.vuln h3{display:flex;align-items:center;gap:9px;font-size:15px;margin:2px 0 4px}
.vuln .desc{color:var(--mid);margin:8px 0}
.fix{background:var(--panel);border-radius:6px;padding:8px 11px;margin:8px 0;font-size:13px}
.host{border:1px solid var(--line);border-radius:var(--r);padding:10px 14px;margin:10px 0}
.host h3{display:flex;gap:9px;align-items:center;margin:2px 0 6px}
.mut{color:var(--dim);font-size:12px;font-weight:400}
.ev{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:var(--mid);white-space:pre-wrap;word-break:break-word}
.foot{margin-top:40px;padding-top:14px;border-top:1px solid var(--line);color:var(--dim);font-size:12px}
@media print{
  .hero{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .vuln,.tile,.sev,.pill,th,tr:nth-child(even) td{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body{font-size:12px}
  .vuln,.host,section{break-inside:avoid}
  @page{margin:14mm}
}
"#;

const REPORT_METHOD: &str = "<p class=\"mut\">SherSec performs a non-intrusive assessment. Hosts are discovered with a TCP connect sweep (which also fills the local ARP table); open ports are confirmed with a full TCP connect; service banners are read passively; and a set of read-only service probes (HTTP, SSH key-exchange, SMB and RDP negotiation, SNMP, and Redis/Memcached/Elasticsearch/Docker status) collect configuration facts. Findings come from matching those banners and facts against SherSec's rule set and version database. No credentials are used, no exploit is attempted, and nothing is written to any target. TLS certificate inspection and credentialed checks are out of scope for this build. Treat version-derived findings as indicative: distributions often back-port security fixes without raising the reported version, so confirm before acting.</p>";

fn report_html(r: &Record) -> String {
    let c = counts(&r.hosts);
    let issues = issues_json(&r.hosts);
    let he = |s: &str| html_escape(s);
    let with_findings = r.hosts.iter().filter(|h| !h.findings.is_empty()).count();
    let rating = if c[Severity::Critical as usize] > 0 {
        "CRITICAL"
    } else if c[Severity::High as usize] > 0 {
        "HIGH"
    } else if c[Severity::Medium as usize] > 0 {
        "MEDIUM"
    } else if c[Severity::Low as usize] > 0 {
        "LOW"
    } else {
        "NO SIGNIFICANT FINDINGS"
    };
    let version = env!("CARGO_PKG_VERSION");

    let mut h = String::new();
    h.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    h.push_str(&format!("<title>SherSec report · {}</title>", he(&r.net.label)));
    h.push_str("<style>");
    h.push_str(REPORT_CSS);
    h.push_str("</style></head><body>");

    // Hero + facts grid
    h.push_str("<header class=\"hero\"><div class=\"wrap\">");
    h.push_str("<div class=\"brand\">SherSec</div>");
    h.push_str("<h1>Network security assessment</h1>");
    h.push_str("<div class=\"tag\">Non-intrusive discovery &amp; vulnerability review</div>");
    h.push_str(&format!("<div class=\"meta\">Overall rating: <b>{rating}</b></div>"));
    h.push_str("<div class=\"facts\">");
    let fact = |k: &str, v: &str| format!("<div><b>{k}</b>{}</div>", html_escape(v));
    h.push_str(&fact("Case", &file_stamp(r.started)));
    h.push_str(&fact("Network", &r.net.label));
    h.push_str(&fact("Subnet", r.net.cidr.as_deref().unwrap_or("—")));
    if let Some(rg) = &r.range {
        h.push_str(&fact("Range", rg));
    }
    h.push_str(&fact("Scan started", &human_dt(r.started)));
    h.push_str(&fact("Scan completed", &human_dt(if r.duration > 0 { r.started + r.duration } else { 0 })));
    h.push_str(&fact("Duration", &dur_human(r.duration)));
    h.push_str(&fact("Policy", template_name(&r.policy)));
    h.push_str(&fact("Devices", &format!("{} found · {} with findings", r.hosts.len(), with_findings)));
    h.push_str(&fact("Open ports", &port_count(&r.hosts).to_string()));
    h.push_str(&fact("Report generated", &human_dt(now_ms())));
    h.push_str("</div></div></header>");

    h.push_str("<main class=\"wrap\">");

    // Executive summary tiles
    h.push_str("<h2>Executive summary</h2><div class=\"cards\">");
    let tile = |sev: &str, n: usize, label: &str| {
        format!("<div class=\"tile sev {sev}\"><div class=\"n\">{n}</div><div class=\"l\">{label}</div></div>")
    };
    h.push_str(&tile("CRITICAL", c[Severity::Critical as usize], "Critical"));
    h.push_str(&tile("HIGH", c[Severity::High as usize], "High"));
    h.push_str(&tile("MEDIUM", c[Severity::Medium as usize], "Medium"));
    h.push_str(&tile("LOW", c[Severity::Low as usize], "Low"));
    h.push_str(&tile("INFO", c[Severity::Info as usize], "Info"));
    h.push_str(&tile("KEV", kev_count(&r.hosts), "Known-exploited"));
    h.push_str("</div>");

    // Top risks
    let top: Vec<&Value> = issues.iter().filter(|i| i["severity"].as_str() != Some("INFO")).take(10).collect();
    if !top.is_empty() {
        h.push_str("<h3>Top risks</h3><table><tr><th>Severity</th><th>Finding</th><th>Devices</th><th>CVSS</th><th>KEV</th><th>Priority</th></tr>");
        for i in &top {
            let sev = i["severity"].as_str().unwrap_or("INFO");
            h.push_str(&format!(
                "<tr><td><span class=\"sev {sev}\">{sev}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.1}</td></tr>",
                he(i["title"].as_str().unwrap_or("")),
                i["hostCount"].as_u64().unwrap_or(0),
                i["cvss"].as_f64().map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
                if i["kev"].as_bool().unwrap_or(false) { "Yes" } else { "—" },
                i["priority"].as_f64().unwrap_or(0.0),
            ));
        }
        h.push_str("</table>");
    }

    // Most exposed devices
    let mut exposed: Vec<&Host> = r.hosts.iter().filter(|h| !h.findings.is_empty()).collect();
    exposed.sort_by(|a, b| b.score().partial_cmp(&a.score()).unwrap_or(std::cmp::Ordering::Equal));
    if !exposed.is_empty() {
        h.push_str("<h3>Most exposed devices</h3><table><tr><th>Device</th><th>Type</th><th>Findings</th><th>Worst</th><th>Score</th></tr>");
        for host in exposed.iter().take(10) {
            let worst = host.worst().map(|s| s.name()).unwrap_or("—");
            let wc = if worst == "—" { "INFO" } else { worst };
            h.push_str(&format!(
                "<tr><td>{}<div class=\"mut\">{}</div></td><td>{}</td><td>{}</td><td><span class=\"sev {wc}\">{worst}</span></td><td>{:.1}</td></tr>",
                he(&host.ip),
                he(&host_name(host)),
                he(classify::type_meta(&host.kind).0),
                host.findings.len(),
                host.score(),
            ));
        }
        h.push_str("</table>");
    }

    // Remediation plan
    let fixes: Vec<&Value> = issues
        .iter()
        .filter(|i| i["solution"].as_str().map(|s| !s.is_empty()).unwrap_or(false) && i["severity"].as_str() != Some("INFO"))
        .collect();
    if !fixes.is_empty() {
        h.push_str("<h2>Remediation plan</h2><table><tr><th>#</th><th>Severity</th><th>Action</th><th>Addresses</th></tr>");
        for (n, i) in fixes.iter().enumerate() {
            let sev = i["severity"].as_str().unwrap_or("INFO");
            h.push_str(&format!(
                "<tr><td>{}</td><td><span class=\"sev {sev}\">{sev}</span></td><td>{}</td><td>{} <span class=\"mut\">({} device(s))</span></td></tr>",
                n + 1,
                he(i["solution"].as_str().unwrap_or("")),
                he(i["title"].as_str().unwrap_or("")),
                i["hostCount"].as_u64().unwrap_or(0),
            ));
        }
        h.push_str("</table>");
    }

    // Findings by vulnerability
    h.push_str("<h2>Findings by vulnerability</h2>");
    if issues.is_empty() {
        h.push_str("<p class=\"mut\">No findings.</p>");
    }
    for i in &issues {
        let sev = i["severity"].as_str().unwrap_or("INFO");
        h.push_str(&format!(
            "<section class=\"vuln {sev}\"><h3><span class=\"sev {sev}\">{sev}</span> {}</h3>",
            he(i["title"].as_str().unwrap_or(""))
        ));
        h.push_str("<div class=\"chips\">");
        if let Some(fam) = i["familyLabel"].as_str() {
            if !fam.is_empty() {
                h.push_str(&format!("<span class=\"chip\">{}</span>", he(fam)));
            }
        }
        if let Some(v) = i["cvss"].as_f64() {
            h.push_str(&format!("<span class=\"chip\">CVSS {v:.1}</span>"));
        }
        if i["kev"].as_bool().unwrap_or(false) {
            h.push_str("<span class=\"chip\">Known-exploited (KEV)</span>");
        }
        if let Some(e) = i["epss"].as_f64() {
            h.push_str(&format!("<span class=\"chip\">EPSS {:.1}%</span>", e * 100.0));
        }
        h.push_str(&format!("<span class=\"chip\">Priority {:.1}</span>", i["priority"].as_f64().unwrap_or(0.0)));
        h.push_str(&format!("<span class=\"chip\">{} device(s)</span>", i["hostCount"].as_u64().unwrap_or(0)));
        h.push_str(&format!(
            "<span class=\"chip\">{}</span>",
            if i["confirmed"].as_bool().unwrap_or(false) { "Confirmed" } else { "Needs verification" }
        ));
        h.push_str("</div>");
        if let Some(d) = i["detail"].as_str() {
            if !d.is_empty() {
                h.push_str(&format!("<div class=\"desc\">{}</div>", he(d)));
            }
        }
        if let Some(s) = i["solution"].as_str() {
            if !s.is_empty() {
                h.push_str(&format!("<div class=\"fix\"><b>Remediation:</b> {}</div>", he(s)));
            }
        }
        if let Some(cves) = i["cves"].as_array() {
            if !cves.is_empty() {
                let links: Vec<String> = cves
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|cve| format!("<a href=\"https://nvd.nist.gov/vuln/detail/{}\">{}</a>", he(cve), he(cve)))
                    .collect();
                h.push_str(&format!("<div class=\"mut\">References: {}</div>", links.join(" · ")));
            }
        }
        if let Some(sa) = i["seeAlso"].as_array() {
            if !sa.is_empty() {
                let links: Vec<String> = sa
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|u| format!("<a href=\"{}\">{}</a>", he(u), he(u)))
                    .collect();
                h.push_str(&format!("<div class=\"mut\">See also: {}</div>", links.join(" · ")));
            }
        }
        if let Some(items) = i["items"].as_array() {
            if !items.is_empty() {
                h.push_str("<table><tr><th>Device</th><th>Port</th><th>Evidence</th></tr>");
                for it in items {
                    let port = it["port"].as_u64().map(|p| p.to_string()).unwrap_or_default();
                    h.push_str(&format!(
                        "<tr><td>{} <span class=\"mut\">{}</span></td><td>{}</td><td class=\"ev\">{}</td></tr>",
                        he(it["ip"].as_str().unwrap_or("")),
                        he(it["name"].as_str().unwrap_or("")),
                        port,
                        he(it["evidence"].as_str().unwrap_or(""))
                    ));
                }
                h.push_str("</table>");
            }
        }
        h.push_str("</section>");
    }

    // Findings by device
    let mut hosts_sorted = r.hosts.clone();
    hosts_sorted.sort_by_key(|x| x.ip_sort_key());
    if hosts_sorted.iter().any(|x| !x.findings.is_empty()) {
        h.push_str("<h2>Findings by device</h2>");
        for host in &hosts_sorted {
            if host.findings.is_empty() {
                continue;
            }
            let worst = host.worst().map(|s| s.name()).unwrap_or("INFO");
            h.push_str(&format!(
                "<section class=\"host\"><h3>{} <span class=\"mut\">{}</span> <span class=\"sev {worst}\">{worst}</span></h3>",
                he(&host.ip),
                he(&host_name(host))
            ));
            let mut fs = host.findings.clone();
            fs.sort_by(|a, b| b.severity.cmp(&a.severity));
            h.push_str("<table><tr><th>Severity</th><th>Finding</th><th>Port</th><th>Evidence</th></tr>");
            for f in &fs {
                let s = f.severity.name();
                h.push_str(&format!(
                    "<tr><td><span class=\"sev {s}\">{s}</span></td><td>{}</td><td>{}</td><td class=\"ev\">{}</td></tr>",
                    he(&f.title),
                    f.port.map(|p| p.to_string()).unwrap_or_default(),
                    he(f.evidence.as_deref().unwrap_or(""))
                ));
            }
            h.push_str("</table></section>");
        }
    }

    // Device inventory
    h.push_str("<h2>Device inventory</h2><table><tr><th>IP</th><th>Name</th><th>Type</th><th>MAC</th><th>Vendor</th><th>OS</th><th>Open ports</th><th>Risk</th></tr>");
    for host in &hosts_sorted {
        let ports: Vec<String> = host.open_ports.iter().map(|p| p.port.to_string()).collect();
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            he(&host.ip),
            he(&host_name(host)),
            he(classify::type_meta(&host.kind).0),
            he(host.mac.as_deref().unwrap_or("")),
            he(host.vendor.as_deref().unwrap_or("")),
            he(host.os.as_deref().unwrap_or("")),
            ports.join(" "),
            host.worst().map(|s| s.name()).unwrap_or("—")
        ));
    }
    h.push_str("</table>");

    // Scope & method
    h.push_str("<h2>Scope &amp; method</h2>");
    h.push_str(&format!(
        "<p class=\"mut\">Policy <b>{}</b> · target {} · {} host(s) scanned over {}.</p>",
        template_name(&r.policy),
        he(&r.range.clone().or_else(|| r.net.cidr.clone()).unwrap_or_else(|| r.net.label.clone())),
        r.hosts.len(),
        dur_human(r.duration)
    ));
    h.push_str(REPORT_METHOD);

    h.push_str(&format!(
        "<div class=\"foot\">SherSec {version} · report generated {} · Non-intrusive safe checks only.</div>",
        human_dt(now_ms())
    ));

    h.push_str("</main></body></html>");
    h
}

// ----------------------------------------------------------------------------------------------
// Styled PDF report (matches the Android app's report layout). Drawn on crate::pdf::Pdf.

const PL: f32 = 54.0; // left margin
const PCW: f32 = 504.0; // content width (PAGE_W - 2*margin)
const PTOP: f32 = 752.0; // top of a fresh content page
const PBOT: f32 = 54.0; // bottom margin

const C_ACCENT: [f32; 3] = [0.122, 0.161, 0.216];
const C_FG: [f32; 3] = [0.133, 0.153, 0.212];
const C_DIM: [f32; 3] = [0.420, 0.447, 0.502];
const C_LINE: [f32; 3] = [0.851, 0.863, 0.882];
const C_PANEL: [f32; 3] = [0.949, 0.953, 0.961];
const C_ZEBRA: [f32; 3] = [0.976, 0.980, 0.988];
const C_WHITE: [f32; 3] = [1.0, 1.0, 1.0];
const C_HTXT: [f32; 3] = [0.82, 0.84, 0.88];
const C_STRONG: [f32; 3] = [0.043, 0.059, 0.090];
const C_KEV: [f32; 3] = [0.486, 0.176, 0.071];

fn sev_rgb(name: &str) -> [f32; 3] {
    match name {
        "CRITICAL" => [0.706, 0.137, 0.094],
        "HIGH" => [0.863, 0.408, 0.012],
        "MEDIUM" => [0.792, 0.541, 0.016],
        "LOW" => [0.145, 0.388, 0.922],
        _ => [0.420, 0.447, 0.502],
    }
}

fn pdf_need(pdf: &mut pdf::Pdf, y: &mut f32, space: f32) {
    if *y - space < PBOT {
        pdf.new_page();
        *y = PTOP;
    }
}

fn clip(s: &str, maxw: f32, size: f32, bold: bool) -> String {
    if pdf::width(s, size, bold) <= maxw {
        return s.to_string();
    }
    let mut out = String::new();
    for ch in s.chars() {
        if pdf::width(&format!("{out}{ch}…"), size, bold) > maxw {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

fn pdf_badge(pdf: &mut pdf::Pdf, x: f32, baseline: f32, text: &str, bg: [f32; 3]) -> f32 {
    let tw = pdf::width(text, 8.0, true);
    let w = tw + 8.0;
    pdf.rect(x, baseline - 2.5, w, 12.0, bg);
    pdf.text(x + 4.0, baseline, 8.0, true, C_WHITE, text);
    w
}

fn pdf_para(pdf: &mut pdf::Pdf, y: &mut f32, text: &str, size: f32, bold: bool, color: [f32; 3], x: f32, maxw: f32) {
    for line in pdf::wrap(text, maxw, size, bold) {
        pdf_need(pdf, y, size + 3.0);
        pdf.text(x, *y, size, bold, color, &line);
        *y -= size + 3.0;
    }
}

fn pdf_heading(pdf: &mut pdf::Pdf, y: &mut f32, text: &str) {
    pdf_need(pdf, y, 36.0);
    *y -= 10.0;
    pdf.text(PL, *y, 14.0, true, C_STRONG, text);
    *y -= 6.0;
    pdf.hline(PL, *y, PCW, C_LINE);
    *y -= 16.0;
}

fn pdf_subheading(pdf: &mut pdf::Pdf, y: &mut f32, text: &str) {
    pdf_need(pdf, y, 22.0);
    pdf.text(PL, *y, 11.5, true, C_STRONG, text);
    *y -= 15.0;
}

struct PCell {
    text: String,
    badge: Option<[f32; 3]>,
}
fn pc(s: impl Into<String>) -> PCell {
    PCell { text: s.into(), badge: None }
}
fn pbadge(s: impl Into<String>, c: [f32; 3]) -> PCell {
    PCell { text: s.into(), badge: Some(c) }
}

fn pdf_table(pdf: &mut pdf::Pdf, y: &mut f32, cols: &[(&str, f32)], rows: Vec<Vec<PCell>>) {
    let pad = 4.0;
    let lh = 11.5;
    let size = 8.5;
    let header = |pdf: &mut pdf::Pdf, y: &mut f32| {
        let hh = 15.0;
        pdf.rect(PL, *y - hh + 4.0, PCW, hh, C_PANEL);
        let mut x = PL;
        for (name, w) in cols {
            pdf.text(x + pad, *y, 8.0, true, C_DIM, &name.to_uppercase());
            x += w;
        }
        *y -= hh;
    };
    pdf_need(pdf, y, 34.0);
    header(pdf, y);
    for (ri, row) in rows.iter().enumerate() {
        let mut cell_lines: Vec<Vec<String>> = Vec::new();
        let mut maxlines = 1usize;
        for (ci, cell) in row.iter().enumerate() {
            let w = cols[ci].1 - 2.0 * pad;
            let lines = if cell.badge.is_some() {
                vec![cell.text.clone()]
            } else {
                pdf::wrap(&cell.text, w, size, false)
            };
            maxlines = maxlines.max(lines.len());
            cell_lines.push(lines);
        }
        let rowh = maxlines as f32 * lh + 6.0;
        if *y - rowh < PBOT {
            pdf.new_page();
            *y = PTOP;
            header(pdf, y);
        }
        if ri % 2 == 1 {
            pdf.rect(PL, *y - rowh + 4.0, PCW, rowh, C_ZEBRA);
        }
        let top = *y;
        let mut x = PL;
        for (ci, lines) in cell_lines.iter().enumerate() {
            let cell = &row[ci];
            if let Some(bg) = cell.badge {
                pdf_badge(pdf, x + pad, top, &cell.text, bg);
            } else {
                let mut yy = top;
                for ln in lines {
                    pdf.text(x + pad, yy, size, false, C_FG, &clip(ln, cols[ci].1 - 2.0 * pad, size, false));
                    yy -= lh;
                }
            }
            x += cols[ci].1;
        }
        *y -= rowh;
        pdf.hline(PL, *y + 2.0, PCW, C_LINE);
    }
    *y -= 10.0;
}

fn report_pdf(r: &Record) -> Vec<u8> {
    let c = counts(&r.hosts);
    let issues = issues_json(&r.hosts);
    let with_findings = r.hosts.iter().filter(|h| !h.findings.is_empty()).count();
    let rating = if c[Severity::Critical as usize] > 0 {
        "CRITICAL"
    } else if c[Severity::High as usize] > 0 {
        "HIGH"
    } else if c[Severity::Medium as usize] > 0 {
        "MEDIUM"
    } else if c[Severity::Low as usize] > 0 {
        "LOW"
    } else {
        "NO SIGNIFICANT FINDINGS"
    };

    let mut pdf = pdf::Pdf::new();

    // Hero band
    pdf.rect(0.0, pdf::PAGE_H - 118.0, pdf::PAGE_W, 118.0, C_ACCENT);
    pdf.text(PL, pdf::PAGE_H - 42.0, 10.5, true, C_HTXT, "SHERSEC");
    pdf.text(PL, pdf::PAGE_H - 66.0, 20.0, true, C_WHITE, "Network security assessment");
    pdf.text(PL, pdf::PAGE_H - 84.0, 10.0, false, C_HTXT, "Non-intrusive discovery & vulnerability review");
    pdf.text(PL, pdf::PAGE_H - 104.0, 10.5, true, C_WHITE, &format!("Overall rating: {rating}"));
    let mut y = pdf::PAGE_H - 118.0 - 26.0;

    // Facts grid (two columns)
    let completed = if r.duration > 0 { human_dt(r.started + r.duration) } else { "—".to_string() };
    let subnet = r.net.cidr.clone().unwrap_or_else(|| "—".to_string());
    let devices = format!("{} found · {} with findings", r.hosts.len(), with_findings);
    let ports = port_count(&r.hosts).to_string();
    let generated = human_dt(now_ms());
    let started = human_dt(r.started);
    let duration = dur_human(r.duration);
    let case = file_stamp(r.started);
    let policy = template_name(&r.policy).to_string();
    let mut facts: Vec<(&str, &str)> = vec![
        ("Case", &case),
        ("Network", &r.net.label),
        ("Subnet", &subnet),
        ("Policy", &policy),
        ("Scan started", &started),
        ("Scan completed", &completed),
        ("Duration", &duration),
        ("Open ports", &ports),
        ("Devices", &devices),
        ("Report generated", &generated),
    ];
    if let Some(rg) = &r.range {
        facts.insert(4, ("Range", rg));
    }
    let colw = PCW / 2.0;
    for (i, (k, v)) in facts.iter().enumerate() {
        if i % 2 == 0 && i > 0 {
            y -= 30.0;
        }
        let x = PL + (i % 2) as f32 * colw;
        pdf.text(x, y, 7.5, true, C_DIM, &k.to_uppercase());
        pdf.text(x, y - 12.0, 10.0, false, C_FG, &clip(v, colw - 14.0, 10.0, false));
    }
    y -= 44.0;

    // Executive summary tiles
    pdf_heading(&mut pdf, &mut y, "Executive summary");
    let gap = 8.0;
    let tw = (PCW - gap * 5.0) / 6.0;
    let th = 46.0;
    pdf_need(&mut pdf, &mut y, th + 8.0);
    let tiles: [(&str, usize, &str, [f32; 3]); 6] = [
        ("CRITICAL", c[Severity::Critical as usize], "Critical", sev_rgb("CRITICAL")),
        ("HIGH", c[Severity::High as usize], "High", sev_rgb("HIGH")),
        ("MEDIUM", c[Severity::Medium as usize], "Medium", sev_rgb("MEDIUM")),
        ("LOW", c[Severity::Low as usize], "Low", sev_rgb("LOW")),
        ("INFO", c[Severity::Info as usize], "Info", sev_rgb("INFO")),
        ("KEV", kev_count(&r.hosts), "Known-expl.", C_KEV),
    ];
    for (i, (_s, n, label, color)) in tiles.iter().enumerate() {
        let x = PL + i as f32 * (tw + gap);
        pdf.rect(x, y - th, tw, th, *color);
        let num = n.to_string();
        pdf.text(x + (tw - pdf::width(&num, 18.0, true)) / 2.0, y - 22.0, 18.0, true, C_WHITE, &num);
        pdf.text(x + (tw - pdf::width(label, 7.0, false)) / 2.0, y - 37.0, 7.0, false, [0.92, 0.93, 0.95], label);
    }
    y -= th + 16.0;

    // Top risks
    let top: Vec<&Value> = issues.iter().filter(|i| i["severity"].as_str() != Some("INFO")).take(8).collect();
    if !top.is_empty() {
        pdf_subheading(&mut pdf, &mut y, "Top risks");
        let rows: Vec<Vec<PCell>> = top
            .iter()
            .map(|i| {
                let sev = i["severity"].as_str().unwrap_or("INFO");
                vec![
                    pbadge(sev, sev_rgb(sev)),
                    pc(i["title"].as_str().unwrap_or("")),
                    pc(i["hostCount"].as_u64().unwrap_or(0).to_string()),
                    pc(i["cvss"].as_f64().map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into())),
                    pc(if i["kev"].as_bool().unwrap_or(false) { "Yes" } else { "—" }),
                ]
            })
            .collect();
        pdf_table(&mut pdf, &mut y, &[("Severity", 70.0), ("Finding", 300.0), ("Devices", 52.0), ("CVSS", 42.0), ("KEV", 40.0)], rows);
    }

    // Most exposed devices
    let mut exposed: Vec<&Host> = r.hosts.iter().filter(|h| !h.findings.is_empty()).collect();
    exposed.sort_by(|a, b| b.score().partial_cmp(&a.score()).unwrap_or(std::cmp::Ordering::Equal));
    if !exposed.is_empty() {
        pdf_subheading(&mut pdf, &mut y, "Most exposed devices");
        let rows: Vec<Vec<PCell>> = exposed
            .iter()
            .take(8)
            .map(|h| {
                let worst = h.worst().map(|s| s.name()).unwrap_or("INFO");
                vec![
                    pc(h.ip.clone()),
                    pc(host_name(h)),
                    pc(classify::type_meta(&h.kind).0),
                    pc(h.findings.len().to_string()),
                    pbadge(worst, sev_rgb(worst)),
                    pc(format!("{:.1}", h.score())),
                ]
            })
            .collect();
        pdf_table(
            &mut pdf,
            &mut y,
            &[("IP", 96.0), ("Name", 170.0), ("Type", 80.0), ("Findings", 52.0), ("Worst", 64.0), ("Score", 42.0)],
            rows,
        );
    }

    // Remediation plan
    let fixes: Vec<&Value> = issues
        .iter()
        .filter(|i| i["solution"].as_str().map(|s| !s.is_empty()).unwrap_or(false) && i["severity"].as_str() != Some("INFO"))
        .collect();
    if !fixes.is_empty() {
        pdf_heading(&mut pdf, &mut y, "Remediation plan");
        let rows: Vec<Vec<PCell>> = fixes
            .iter()
            .enumerate()
            .map(|(n, i)| {
                let sev = i["severity"].as_str().unwrap_or("INFO");
                vec![
                    pc((n + 1).to_string()),
                    pbadge(sev, sev_rgb(sev)),
                    pc(i["solution"].as_str().unwrap_or("")),
                    pc(i["title"].as_str().unwrap_or("")),
                ]
            })
            .collect();
        pdf_table(&mut pdf, &mut y, &[("#", 24.0), ("Severity", 68.0), ("Action", 250.0), ("Addresses", 162.0)], rows);
    }

    // Findings by vulnerability
    pdf_heading(&mut pdf, &mut y, "Findings by vulnerability");
    if issues.is_empty() {
        pdf_para(&mut pdf, &mut y, "No findings.", 10.0, false, C_DIM, PL, PCW);
    }
    for i in &issues {
        let sev = i["severity"].as_str().unwrap_or("INFO");
        let color = sev_rgb(sev);
        pdf_need(&mut pdf, &mut y, 48.0);
        // title row: severity bar + badge + title
        let title = i["title"].as_str().unwrap_or("");
        pdf.rect(PL, y - 4.0, 3.0, 16.0, color);
        let bw = pdf_badge(&mut pdf, PL + 8.0, y, sev, color);
        pdf.text(PL + 8.0 + bw + 6.0, y, 12.0, true, C_STRONG, &clip(title, PCW - bw - 24.0, 12.0, true));
        y -= 16.0;
        // chips line
        let mut chips: Vec<String> = Vec::new();
        if let Some(f) = i["familyLabel"].as_str() {
            if !f.is_empty() {
                chips.push(f.to_string());
            }
        }
        if let Some(v) = i["cvss"].as_f64() {
            chips.push(format!("CVSS {v:.1}"));
        }
        if i["kev"].as_bool().unwrap_or(false) {
            chips.push("Known-exploited (KEV)".into());
        }
        if let Some(e) = i["epss"].as_f64() {
            chips.push(format!("EPSS {:.1}%", e * 100.0));
        }
        chips.push(format!("Priority {:.1}", i["priority"].as_f64().unwrap_or(0.0)));
        chips.push(format!("{} device(s)", i["hostCount"].as_u64().unwrap_or(0)));
        chips.push(if i["confirmed"].as_bool().unwrap_or(false) { "Confirmed".into() } else { "Needs verification".into() });
        pdf_para(&mut pdf, &mut y, &chips.join("   ·   "), 8.5, false, C_DIM, PL + 8.0, PCW - 8.0);
        y -= 2.0;
        if let Some(d) = i["detail"].as_str() {
            if !d.is_empty() {
                pdf_para(&mut pdf, &mut y, d, 9.5, false, C_FG, PL + 8.0, PCW - 8.0);
            }
        }
        if let Some(s) = i["solution"].as_str() {
            if !s.is_empty() {
                pdf_para(&mut pdf, &mut y, &format!("Remediation: {s}"), 9.5, false, C_FG, PL + 8.0, PCW - 8.0);
            }
        }
        if let Some(cves) = i["cves"].as_array() {
            let list: Vec<String> = cves.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect();
            if !list.is_empty() {
                pdf_para(&mut pdf, &mut y, &format!("References: {}", list.join(", ")), 8.5, false, C_DIM, PL + 8.0, PCW - 8.0);
            }
        }
        // affected devices
        if let Some(items) = i["items"].as_array() {
            if !items.is_empty() {
                y -= 2.0;
                let rows: Vec<Vec<PCell>> = items
                    .iter()
                    .map(|it| {
                        let dev = format!("{}  {}", it["ip"].as_str().unwrap_or(""), it["name"].as_str().unwrap_or(""));
                        vec![
                            pc(dev),
                            pc(it["port"].as_u64().map(|p| p.to_string()).unwrap_or_default()),
                            pc(it["evidence"].as_str().unwrap_or("")),
                        ]
                    })
                    .collect();
                pdf_table(&mut pdf, &mut y, &[("Device", 170.0), ("Port", 44.0), ("Evidence", 290.0)], rows);
            }
        }
        y -= 6.0;
    }

    // Findings by device
    let mut hosts_sorted = r.hosts.clone();
    hosts_sorted.sort_by_key(|x| x.ip_sort_key());
    if hosts_sorted.iter().any(|x| !x.findings.is_empty()) {
        pdf_heading(&mut pdf, &mut y, "Findings by device");
        for host in &hosts_sorted {
            if host.findings.is_empty() {
                continue;
            }
            let worst = host.worst().map(|s| s.name()).unwrap_or("INFO");
            pdf_need(&mut pdf, &mut y, 30.0);
            let bw = pdf_badge(&mut pdf, PL, y, worst, sev_rgb(worst));
            pdf.text(PL + bw + 8.0, y, 11.5, true, C_STRONG, &clip(&host.ip, 140.0, 11.5, true));
            pdf.text(PL + bw + 8.0 + 150.0, y, 10.0, false, C_DIM, &clip(&host_name(host), PCW - bw - 170.0, 10.0, false));
            y -= 15.0;
            let mut fs = host.findings.clone();
            fs.sort_by(|a, b| b.severity.cmp(&a.severity));
            let rows: Vec<Vec<PCell>> = fs
                .iter()
                .map(|f| {
                    let sv = f.severity.name();
                    vec![
                        pbadge(sv, sev_rgb(sv)),
                        pc(f.title.clone()),
                        pc(f.port.map(|p| p.to_string()).unwrap_or_default()),
                        pc(f.evidence.clone().unwrap_or_default()),
                    ]
                })
                .collect();
            pdf_table(&mut pdf, &mut y, &[("Severity", 66.0), ("Finding", 220.0), ("Port", 40.0), ("Evidence", 178.0)], rows);
        }
    }

    // Device inventory
    pdf_heading(&mut pdf, &mut y, "Device inventory");
    let inv: Vec<Vec<PCell>> = hosts_sorted
        .iter()
        .map(|host| {
            let ports: Vec<String> = host.open_ports.iter().map(|p| p.port.to_string()).collect();
            let worst = host.worst().map(|s| s.name()).unwrap_or("—");
            vec![
                pc(host.ip.clone()),
                pc(host_name(host)),
                pc(classify::type_meta(&host.kind).0),
                pc(host.os.clone().unwrap_or_default()),
                pc(ports.join(" ")),
                if worst == "—" { pc("—") } else { pbadge(worst, sev_rgb(worst)) },
            ]
        })
        .collect();
    pdf_table(
        &mut pdf,
        &mut y,
        &[("IP", 90.0), ("Name", 120.0), ("Type", 74.0), ("OS", 80.0), ("Open ports", 90.0), ("Risk", 50.0)],
        inv,
    );

    // Scope & method
    pdf_heading(&mut pdf, &mut y, "Scope & method");
    let scope = format!(
        "Policy {} · target {} · {} host(s) scanned over {}.",
        template_name(&r.policy),
        r.range.clone().or_else(|| r.net.cidr.clone()).unwrap_or_else(|| r.net.label.clone()),
        r.hosts.len(),
        dur_human(r.duration)
    );
    pdf_para(&mut pdf, &mut y, &scope, 9.5, false, C_FG, PL, PCW);
    y -= 4.0;
    pdf_para(&mut pdf, &mut y, REPORT_METHOD_TEXT, 9.0, false, C_DIM, PL, PCW);
    y -= 8.0;
    pdf_para(
        &mut pdf,
        &mut y,
        &format!("SherSec {} · generated {} · Non-intrusive safe checks only.", env!("CARGO_PKG_VERSION"), human_dt(now_ms())),
        8.0,
        false,
        C_DIM,
        PL,
        PCW,
    );

    pdf.finish()
}

const REPORT_METHOD_TEXT: &str = "SherSec performs a non-intrusive assessment. Hosts are discovered with a TCP connect sweep (which also fills the local ARP table); open ports are confirmed with a full TCP connect; service banners are read passively; and read-only service probes (HTTP, SSH key-exchange, SMB and RDP negotiation, SNMP, and Redis/Memcached/Elasticsearch/Docker status) collect configuration facts. Findings come from matching those banners and facts against SherSec's rule set and version database. No credentials are used, no exploit is attempted, and nothing is written to any target. TLS certificate inspection and credentialed checks are out of scope for this build. Treat version-derived findings as indicative: distributions often back-port security fixes without raising the reported version, so confirm before acting.";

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
            let bytes = report_pdf(r);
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
    let (db0, db_src) = vuln::load_db(opts.vulndb.as_deref());
    eprintln!("Vulnerability database: {db_src}");
    let db = Arc::new(db0);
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
