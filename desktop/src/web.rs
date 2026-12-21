//! A tiny blocking HTTP server (no async runtime, no web framework) that serves a self-contained
//! dashboard on localhost and a JSON scan endpoint. It binds to 127.0.0.1 only. The dashboard reuses
//! the same scan engine as the CLI; serving the Android app's exact web panel API is the next step.

use crate::{run_scan, Opts};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const DASHBOARD: &str = include_str!("dashboard.html");

pub fn serve(port: u16, spec: &Option<String>, timeout: Duration, workers: usize, use_arp: bool) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    eprintln!("SherSec dashboard: http://127.0.0.1:{port}   (Ctrl-C to stop)");
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let spec = spec.clone();
        std::thread::spawn(move || {
            let _ = handle(stream, spec, timeout, workers, use_arp);
        });
    }
    Ok(())
}

fn send(mut s: TcpStream, status: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.0 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

fn handle(stream: TcpStream, spec: Option<String>, timeout: Duration, workers: usize, use_arp: bool) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    // Drain the rest of the request headers.
    let mut h = String::new();
    while reader.read_line(&mut h)? > 0 {
        if h == "\r\n" || h == "\n" {
            break;
        }
        h.clear();
    }

    let path = line.split_whitespace().nth(1).unwrap_or("/");
    match path {
        "/" | "/index.html" => send(stream, "200 OK", "text/html; charset=utf-8", DASHBOARD.as_bytes()),
        "/api/version" => send(stream, "200 OK", "application/json", format!("{{\"version\":\"{}\"}}", crate::VERSION).as_bytes()),
        p if p.starts_with("/api/scan") => {
            let o = Opts {
                spec: spec.clone(),
                serve: None,
                json: None,
                timeout,
                workers,
                use_arp,
            };
            match run_scan(&o) {
                Ok(r) => match serde_json::to_vec(&r) {
                    Ok(bytes) => send(stream, "200 OK", "application/json", &bytes),
                    Err(e) => send(stream, "500 Internal Server Error", "application/json", format!("{{\"error\":{:?}}}", e.to_string()).as_bytes()),
                },
                Err(e) => send(stream, "200 OK", "application/json", format!("{{\"error\":{e:?}}}").as_bytes()),
            }
        }
        _ => send(stream, "404 Not Found", "text/plain", b"not found"),
    }
}
