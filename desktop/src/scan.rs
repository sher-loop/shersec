//! TCP connect scan and banner grab, driven by a bounded pool of OS threads (no async runtime).
//! A connect also makes the OS resolve the host at layer 2, which populates the ARP table that
//! `arp.rs` then reads — that is how the desktop build sees hosts the phone cannot.

use crate::model::Port;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Open,
    Closed,
    Filtered,
}

/// Ports that commonly answer, open or with a reset, so a connect finds the host (and fills the ARP table).
pub const SWEEP_PORTS: &[u16] = &[
    80, 443, 22, 445, 139, 135, 3389, 5357, 8080, 23, 3306, 5900, 9100, 631, 515, 548, 88, 62078, 7547,
];

fn classify(res: std::io::Result<TcpStream>) -> State {
    match res {
        Ok(_) => State::Open,
        Err(e) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused => State::Closed,
            _ => State::Filtered,
        },
    }
}

/// Probe every (ip, port). Returns, per ip, the list of (port, state) that was not filtered.
pub fn connect_scan(
    targets: &[Ipv4Addr],
    ports: &[u16],
    timeout: Duration,
    workers: usize,
) -> HashMap<Ipv4Addr, Vec<(u16, State)>> {
    connect_scan_progress(targets, ports, timeout, workers, |_| {})
}

/// As `connect_scan`, but reports completion as a 0.0..=1.0 fraction so a caller can drive a live
/// progress bar during this phase (it is the longest part of a scan and otherwise looks frozen).
pub fn connect_scan_progress(
    targets: &[Ipv4Addr],
    ports: &[u16],
    timeout: Duration,
    workers: usize,
    on_progress: impl Fn(f32),
) -> HashMap<Ipv4Addr, Vec<(u16, State)>> {
    let jobs: Vec<(Ipv4Addr, u16)> = targets.iter().flat_map(|ip| ports.iter().map(move |p| (*ip, *p))).collect();
    let total = jobs.len().max(1);
    let queue = Arc::new(Mutex::new(jobs.into_iter()));
    let (tx, rx) = mpsc::channel::<(Ipv4Addr, u16, State)>();
    let n = workers.clamp(1, 1024);
    let mut handles = Vec::new();
    for _ in 0..n {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || loop {
            let job = { queue.lock().unwrap().next() };
            let Some((ip, port)) = job else { break };
            let addr = SocketAddr::from((ip, port));
            let st = classify(TcpStream::connect_timeout(&addr, timeout));
            let _ = tx.send((ip, port, st));
        }));
    }
    drop(tx);
    let mut out: HashMap<Ipv4Addr, Vec<(u16, State)>> = HashMap::new();
    let mut done = 0usize;
    let step = (total / 100).max(1);
    for (ip, port, st) in rx {
        done += 1;
        if st != State::Filtered {
            out.entry(ip).or_default().push((port, st));
        }
        if done % step == 0 || done == total {
            on_progress(done as f32 / total as f32);
        }
    }
    for h in handles {
        let _ = h.join();
    }
    out
}

const HTTP_PORTS: &[u16] = &[80, 81, 591, 2080, 8000, 8008, 8080, 8081, 8088, 8181, 8880, 8888, 9080, 9090, 10000];

/// A read-only banner from an open port: the server's greeting, or the first line of its HTTP reply.
/// No payload beyond a plain HTTP GET; nothing is sent to non-HTTP ports (they speak first).
pub fn grab_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<String> {
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    if HTTP_PORTS.contains(&port) {
        let req = format!("GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: SherSec/1.8 (safe-check)\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).ok()?;
    }
    let mut buf = [0u8; 512];
    let read = stream.read(&mut buf).ok()?;
    if read == 0 {
        return None;
    }
    let text: String = buf[..read].iter().map(|&b| if (0x20..0x7f).contains(&b) || b == b'\n' { b as char } else { ' ' }).collect();
    if HTTP_PORTS.contains(&port) {
        // Keep the status line and the Server header.
        let status = text.lines().next().unwrap_or("").trim().to_string();
        let server = text.lines().find(|l| l.to_ascii_lowercase().starts_with("server:")).unwrap_or("").trim().to_string();
        let banner = [status, server].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" | ");
        Some(banner).filter(|s| !s.is_empty())
    } else {
        Some(text.lines().next().unwrap_or("").trim().to_string()).filter(|s| !s.is_empty())
    }
}

/// Deep scan of one host: ports with banners, sorted.
#[allow(dead_code)] // available helper; the CLI and web paths inline their own loop
pub fn scan_host(ip: Ipv4Addr, ports: &[u16], timeout: Duration, workers: usize) -> Vec<Port> {
    let hits = connect_scan(&[ip], ports, timeout, workers);
    let mut open: Vec<u16> = hits.get(&ip).map(|v| v.iter().filter(|(_, s)| *s == State::Open).map(|(p, _)| *p).collect()).unwrap_or_default();
    open.sort_unstable();
    open.iter()
        .map(|&p| {
            let banner = grab_banner(ip, p, timeout);
            Port { port: p, service: crate::vuln::service_name(p).to_string(), banner, product: None }
        })
        .collect()
}
