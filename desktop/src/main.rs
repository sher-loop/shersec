//! SherSec desktop — a lightweight LAN scanner and vulnerability assessor for Windows and Linux.
//!
//! Non-intrusive by design: it discovers hosts, does a TCP connect scan, reads banners, reads the OS
//! ARP table, and matches banner versions against the shared vulnerability database. It never logs in,
//! guesses passwords, injects, or exploits. Only private (RFC 1918 / CGNAT / link-local) ranges scan.

mod arp;
mod classify;
mod model;
mod pdf;
mod plugins;
mod probes;
mod scan;
mod subnet;
mod vuln;
mod web;

use model::{Host, Port, ScanResult, Severity};
use scan::State;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The vulnerability database is embedded, so the binary is self-contained (no side files to ship).
pub const VULNDB: &[u8] = include_bytes!("../../app/src/main/assets/vulndb.json");
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A curated set of common TCP ports for the per-host deep scan (nmap-style top services + device ports).
pub const TOP_PORTS: &[u16] = &[
    7, 20, 21, 22, 23, 25, 53, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 161, 179, 199, 389,
    427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025,
    1026, 1080, 1194, 1433, 1521, 1723, 1883, 2000, 2049, 2082, 2083, 2179, 2375, 2376, 2483, 3000, 3128,
    3268, 3306, 3389, 3690, 4000, 4040, 4443, 4786, 5000, 5060, 5222, 5353, 5357, 5432, 5555, 5601, 5672,
    5900, 5984, 6000, 6379, 6443, 6667, 7000, 7001, 7070, 7547, 7777, 8000, 8008, 8009, 8010, 8042, 8080,
    8081, 8088, 8089, 8140, 8181, 8200, 8291, 8443, 8530, 8728, 8765, 8800, 8880, 8888, 9000, 9042, 9080,
    9090, 9100, 9200, 9300, 9418, 9999, 10000, 10250, 10443, 11211, 15672, 27017, 32400, 49152, 50000, 62078,
    // added for plugin-engine parity (databases, IoT/cameras, remote access, network gear)
    502, 512, 623, 2323, 2379, 4786, 5800, 5901, 5902, 5985, 6001, 8554, 27018, 34567, 37777,
];

pub struct Opts {
    spec: Option<String>,
    serve: Option<u16>,
    json: Option<String>,
    timeout: Duration,
    workers: usize,
    use_arp: bool,
    no_open: bool,
    cli: bool,
    vulndb: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        spec: None,
        serve: None,
        json: None,
        timeout: Duration::from_millis(900),
        workers: 400,
        use_arp: true,
        no_open: false,
        cli: false,
        vulndb: None,
    };
    let mut it = std::env::args().skip(1).peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Err(help()),
            "-V" | "--version" => return Err(format!("SherSec desktop {VERSION}")),
            "--serve" => {
                let port = it.peek().and_then(|p| p.parse::<u16>().ok());
                if port.is_some() {
                    it.next();
                }
                o.serve = Some(port.unwrap_or(8787));
            }
            "--json" => o.json = Some(it.next().ok_or("--json needs a file path")?),
            "--vulndb" => o.vulndb = Some(it.next().ok_or("--vulndb needs a file path")?),
            "--timeout" => o.timeout = Duration::from_millis(it.next().and_then(|v| v.parse().ok()).ok_or("--timeout needs milliseconds")?),
            "--workers" => o.workers = it.next().and_then(|v| v.parse().ok()).ok_or("--workers needs a number")?,
            "--no-arp" => o.use_arp = false,
            "--no-open" => o.no_open = true,
            "--cli" => o.cli = true,
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n\n{}", help())),
            s => o.spec = Some(match o.spec.take() {
                Some(prev) => format!("{prev} {s}"),
                None => s.to_string(),
            }),
        }
    }
    Ok(o)
}

fn help() -> String {
    format!(
        r"SherSec desktop {VERSION} — lightweight LAN scanner + vulnerability assessor

USAGE:
  sherscan [RANGE] [options]

With no arguments it opens the dashboard (the same panel as the phone app) in your
browser and you scan from there. Give a RANGE with --cli for a one-off text scan.

RANGE   addresses to scan: a.b.c.d, a.b.c.d/nn, a-b, a.b.c.* or a list.
        Omitted, it scans the /24 around this machine. Private ranges only.

OPTIONS:
  --serve [PORT]   open the dashboard on PORT (default 8787); this is the default action
  --no-open        serve the dashboard but do not open a browser
  --cli            run one scan and print a text report instead of the dashboard
  --json FILE      (with --cli) also write the result as JSON
  --timeout MS     per-connection timeout in ms (default 900)
  --workers N      concurrent probes (default 400)
  --no-arp         do not read the ARP table
  --vulndb FILE    use this vulnerability database instead of the built-in one
  -V, --version    print version
  -h, --help       this help

VULNERABILITY DATABASE:
  The built-in database is used unless a vulndb.json sits next to the executable or in
  the working directory, or --vulndb names one. Drop in a newer vulndb.json (for example
  one exported from the phone app) to update detection without rebuilding.

Non-intrusive: no logins, no password guessing, no exploitation."
    )
}

fn progress(msg: &str) {
    eprintln!("· {msg}");
}

/// Discover which addresses are up: a TCP connect sweep (also fills the ARP table) plus the ARP table.
fn discover(targets: &[Ipv4Addr], o: &Opts) -> HashMap<Ipv4Addr, String> {
    let set: HashSet<Ipv4Addr> = targets.iter().copied().collect();
    let mut found_via: HashMap<Ipv4Addr, String> = HashMap::new();

    progress(&format!("Sweeping {} addresses on {} ports", targets.len(), scan::SWEEP_PORTS.len()));
    let hits = scan::connect_scan(targets, scan::SWEEP_PORTS, o.timeout, o.workers);
    for (ip, ports) in &hits {
        // An open or reset (refused) port both prove the host is up.
        if let Some((p, st)) = ports.iter().min_by_key(|(p, _)| *p) {
            let how = if *st == State::Open { format!("tcp:{p}") } else { "tcp-reset".to_string() };
            found_via.entry(*ip).or_insert(how);
        }
    }

    if o.use_arp {
        let arp = arp::table();
        let mut added = 0;
        for ip in arp.keys() {
            if set.contains(ip) && !found_via.contains_key(ip) {
                found_via.insert(*ip, "arp".to_string());
                added += 1;
            }
        }
        progress(&format!("ARP table added {added} host(s) that answered only at layer 2"));
    }
    found_via
}

fn run_scan(o: &Opts) -> Result<ScanResult, String> {
    let started = now_ms();
    let clock = Instant::now();
    let local = subnet::local_ipv4();

    let targets: Vec<Ipv4Addr> = match &o.spec {
        Some(s) => subnet::parse_targets(s)?,
        None => {
            let ip = local.ok_or("could not find a local IPv4 address; pass a range, e.g. 192.168.1.0/24")?;
            subnet::hosts_of(ip, 24)
        }
    };
    if targets.is_empty() {
        return Err("no addresses to scan".into());
    }
    let subnet_label = match &o.spec {
        Some(s) => s.clone(),
        None => format!("{}/24", local.map(|ip| { let o = ip.octets(); Ipv4Addr::new(o[0], o[1], o[2], 0).to_string() }).unwrap_or_default()),
    };

    let found_via = discover(&targets, o);
    let mut alive: Vec<Ipv4Addr> = found_via.keys().copied().collect();
    alive.sort_unstable();
    progress(&format!("{} host(s) up; scanning services", alive.len()));

    let (db, db_src) = vuln::load_db(o.vulndb.as_deref());
    let arp = if o.use_arp { arp::table() } else { HashMap::new() };

    // One wide connect scan over all alive hosts and the top ports, then banners for the open ones.
    let deep = scan::connect_scan(&alive, TOP_PORTS, o.timeout, o.workers);
    let mut hosts: Vec<Host> = Vec::new();
    for ip in &alive {
        let mut h = Host::new(&ip.to_string());
        h.found_via = found_via.get(ip).cloned().unwrap_or_default();
        h.mac = arp.get(ip).cloned();
        let mut open: Vec<u16> = deep
            .get(ip)
            .map(|v| v.iter().filter(|(_, s)| *s == State::Open).map(|(p, _)| *p).collect())
            .unwrap_or_default();
        open.sort_unstable();
        h.open_ports = open
            .iter()
            .map(|&p| {
                let banner = scan::grab_banner(*ip, p, o.timeout);
                Port { port: p, service: vuln::service_name(p).to_string(), banner, product: None }
            })
            .collect();
        probes::probe_host(&mut h, o.timeout, true);
        h.kind = classify::device_type(&h);
        db.assess(&mut h);
        hosts.push(h);
    }

    Ok(ScanResult {
        subnet: subnet_label,
        local_ip: local.map(|i| i.to_string()).unwrap_or_default(),
        gateway: None,
        started,
        finished: now_ms(),
        scanned_count: targets.len(),
        hosts,
    })
    .map(|r| {
        progress(&format!("Done in {:.1}s · {} host(s) · db {}", clock.elapsed().as_secs_f32(), r.hosts.len(), db_src));
        r
    })
}

fn sev_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
        Severity::Info => "INFO",
    }
}

fn print_report(r: &ScanResult) {
    println!("\nSherSec desktop {VERSION} — scan of {}", r.subnet);
    println!(
        "local {} · {} addresses · {} host(s) up · {:.1}s\n",
        r.local_ip,
        r.scanned_count,
        r.hosts.len(),
        (r.finished.saturating_sub(r.started)) as f32 / 1000.0
    );
    let mut counts = [0usize; 5];
    for h in &r.hosts {
        let mac = h.mac.as_deref().unwrap_or("--");
        let ports: Vec<String> = h.open_ports.iter().map(|p| p.port.to_string()).collect();
        println!(
            "{:<15} {:<12} {:<18} via {:<9} ports: {}",
            h.ip,
            h.kind,
            mac,
            h.found_via,
            if ports.is_empty() { "-".to_string() } else { ports.join(",") }
        );
        for p in &h.open_ports {
            if let Some(b) = &p.banner {
                println!("      {:>5}/{:<14} {}", p.port, p.service, b);
            }
        }
        for f in &h.findings {
            counts[f.severity as usize] += 1;
            let vo = if f.confirmed { "" } else { " [version-only]" };
            println!("      [{}] {}{}", sev_tag(f.severity), f.title, vo);
        }
    }
    println!(
        "\nSummary: {} host(s) · findings: {} critical, {} high, {} medium, {} low, {} info",
        r.hosts.len(),
        counts[Severity::Critical as usize],
        counts[Severity::High as usize],
        counts[Severity::Medium as usize],
        counts[Severity::Low as usize],
        counts[Severity::Info as usize]
    );
    println!("\nResults are observations from safe checks. Verify findings before acting; version matches may be back-ported.");
}

fn main() {
    let o = match parse_args() {
        Ok(o) => o,
        Err(msg) => {
            println!("{msg}");
            return;
        }
    };

    let opts = web::ScanOpts { timeout: o.timeout, workers: o.workers, use_arp: o.use_arp, vulndb: o.vulndb.clone() };
    // Default action is the dashboard; --cli (or --json without --serve) runs a one-off text scan.
    let do_serve = !o.cli && (o.serve.is_some() || o.json.is_none());
    if do_serve {
        let port = o.serve.unwrap_or(8787);
        if let Err(e) = web::serve(port, &o.spec, opts, !o.no_open) {
            eprintln!("error: {e}");
        }
        return;
    }

    match run_scan(&o) {
        Ok(r) => {
            print_report(&r);
            if let Some(path) = &o.json {
                match serde_json::to_vec_pretty(&r) {
                    Ok(bytes) => {
                        if let Err(e) = std::fs::write(path, bytes) {
                            eprintln!("could not write {path}: {e}");
                        } else {
                            eprintln!("· wrote {path}");
                        }
                    }
                    Err(e) => eprintln!("json: {e}"),
                }
            }
        }
        Err(e) => eprintln!("error: {e}"),
    }
}
