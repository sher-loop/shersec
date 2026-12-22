# SherSec desktop (Rust)

A lightweight, native **Windows (`.exe`)** and **Linux (binary, no extension)** port of the SherSec
LAN scanner and vulnerability assessor. One small, self-contained binary — the vulnerability database
**and the phone app's web panel** are embedded at build time, so there are no side files to ship.
Written in Rust with only `serde` as a dependency; concurrency is a bounded pool of OS threads and the
dashboard is a tiny built-in HTTP server.

## The dashboard IS the phone app's UI

Run it with no arguments and it **opens the same dashboard as the Android app in your browser** — the
identical web panel (`app/src/main/assets/web/*`), with all seven themes, the device list, the
vulnerabilities view, the live network map, the scan log and the export buttons. The desktop binary
serves that panel on `http://127.0.0.1:8787` and implements the same `/api` it expects, so the UI you
see on the desktop is byte-for-byte the UI the phone serves — now backed by a desktop scanner that can
also read the ARP table. No password is needed (it listens on localhost only, for the person at the
machine) and it answers only to a `localhost` Host header, which blocks DNS-rebinding from a web page.

Like the Android app, it is **non-intrusive**: it discovers hosts, does a TCP connect scan, reads
banners, reads the OS ARP table, and matches banner versions against the database. It never logs in,
guesses passwords, injects, or exploits. It scans **private ranges only** (RFC 1918 / CGNAT / link-local).

## Why a desktop build finds more devices than the phone

This is the fix for the long-standing gap where a PC tool (e.g. Angry IP Scanner) listed more devices
than SherSec on the phone. Android 10+ blocks reading the ARP table without root, so the phone can only
see hosts that answer a ping, a TCP probe, or an announcement. A desktop keeps an ARP/neighbour table
that normal traffic and the connect sweep fill, and this build **reads that table** — so it also sees
hosts that stay silent to ping and TCP but still answer at layer 2. See `src/arp.rs`.

## Build

Rust 1.75+ (`rustup`, `cargo`). The repo's `app/src/main/assets/vulndb.json` is embedded, so build from
inside this `desktop/` folder.

### Windows (.exe) — native, builds on Windows

```powershell
cd desktop
cargo build --release
# -> desktop\target\release\sherscan.exe
```

### Linux (binary) — build on Linux, or in WSL from Windows

```bash
cd desktop
cargo build --release
# -> desktop/target/release/sherscan
```

From Windows there is no Linux cross-linker, so build the Linux binary inside WSL:

```bash
wsl -d kali-linux -- bash -lc 'cd /mnt/d/projectx/Infra\ Scan/desktop && ~/.cargo/bin/cargo build --release'
```

A fully static Linux binary (no libc dependency) via musl:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Run

Double-click `sherscan.exe` (Windows) or run `./sherscan` (Linux) and the dashboard opens in your
browser. From there you type a range (or leave it blank for this machine's network), pick a scan
policy and press **Start scan** — exactly like the phone app.

```
sherscan [RANGE] [options]
```

- With **no arguments** it opens the dashboard (same panel as the phone) in your browser.
- `RANGE` — `a.b.c.d`, `a.b.c.d/nn`, `a-b`, `a.b.c.*`, or a list. Omitted, it scans the `/24` around
  this machine. Private ranges only. Given with the default (dashboard) action it pre-fills the range.
- `--serve [PORT]` — open the dashboard on `PORT` (default `8787`); this is the default action.
- `--no-open` — serve the dashboard but do not open a browser (for a remote/headless box).
- `--cli` — run one scan and print a text report instead of opening the dashboard.
- `--json FILE` — with `--cli`, also write the result as JSON.
- `--timeout MS` — per-connection timeout (default 900).
- `--workers N` — concurrent probes (default 400).
- `--no-arp` — do not read the ARP table.

Examples:

```
sherscan                          # open the dashboard (the phone app's UI) in a browser
sherscan 192.168.1.0/24           # open the dashboard, pre-scoped to that range
sherscan --serve 9000             # dashboard on http://127.0.0.1:9000
sherscan --cli 192.168.1.0/24     # one-off text scan, no browser
sherscan --cli 10.0.0.0/24 --json out.json
```

## Feature parity vs the Android app

The desktop now serves the **phone's own web panel**, so every screen — dashboard, devices (with the
detail drawer), vulnerabilities (grouped issues, CVE tables, "open in browser"), live network map, scan
log and settings/themes — looks and behaves exactly as on the phone, backed by a live desktop scan.

| Area | Android app | Desktop (this build) |
|------|-------------|----------------------|
| **Web panel UI** (all screens, 7 themes, live polling) | full panel (served from phone) | **yes — the identical panel, served on localhost** |
| Host discovery (TCP connect sweep) | yes | **yes** |
| **ARP / neighbour table** | blocked without root | **yes — the key advantage** |
| TCP connect scan, open/closed/filtered | yes | **yes** |
| Banner grab (HTTP, SSH, FTP, SMTP, MySQL…) | yes | **yes** (common services) |
| Version → CVE match (shared vulndb.json) | yes (full engine) | **yes** (25 products, range + exact match, CVSS/KEV/EPSS) |
| Exposed-service notes (Telnet, Redis, VNC, RDP, DB…) | yes | **yes** |
| Device classification + icons (router, NAS, camera…) | yes | **yes** (from ports + vendor) |
| Grouped findings, priority, KEV/EPSS, CVE tables | yes | **yes** |
| Scan log, re-open saved scans, change diff | yes | **yes** (kept in memory for this run) |
| Live scan progress, Stop scan | yes | **yes** |
| Device list export (CSV / TXT / JSON) | yes | **yes** |
| Report export (HTML / CSV / JSON) | yes | **yes** |
| Report export (PDF) | yes (richly styled) | **yes** (plain text PDF for now) |
| mDNS / NetBIOS / SSDP / WS-Discovery names | yes | not yet (names come from reverse paths later) |
| Deep SSH / TLS / SMB / SNMP safe checks | yes | not yet |
| Firewall / switch / access-point gear checks | yes | not yet |
| Wi-Fi audit | yes | n/a on desktop |
| 113-plugin vuln engine, per-finding Verify/PoC | yes | version-CVE + exposure findings now; full engine + Verify later |
| Scheduled scans, monitor, rule updates | yes | not yet |

### Next steps toward full parity
- Add mDNS/NetBIOS/SSDP discovery and reverse-DNS so devices get their names on the desktop too.
- Port the deep service checks (SSH/TLS/SMB/SNMP), the gear checks and the full plugin set.
- Per-finding **Verify** (re-run the one safe check live), and the richly styled PDF report.
- Persist the scan log to disk so it survives a restart.

## Safety

Results are observations from safe checks. Version matches may be back-ported by a distribution, so they
are flagged *version-only* — verify a finding before acting on it. Use only on networks you are authorised
to assess.
