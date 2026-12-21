# SherSec desktop (Rust)

A lightweight, native **Windows (`.exe`)** and **Linux (binary, no extension)** port of the SherSec
LAN scanner and vulnerability assessor. One small, self-contained binary — the vulnerability database
is embedded at build time, so there are no side files to ship. Written in Rust with only `serde` as a
dependency; concurrency is a bounded pool of OS threads and the dashboard is a tiny built-in HTTP server.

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

```
sherscan [RANGE] [options]
```

- `RANGE` — `a.b.c.d`, `a.b.c.d/nn`, `a-b`, `a.b.c.*`, or a list. Omitted, it scans the `/24` around
  this machine. Private ranges only.
- `--serve [PORT]` — serve the web dashboard (default `http://127.0.0.1:8787`) instead of printing.
- `--json FILE` — also write the result as JSON.
- `--timeout MS` — per-connection timeout (default 900).
- `--workers N` — concurrent probes (default 400).
- `--no-arp` — do not read the ARP table.

Examples:

```
sherscan                          # scan the local /24, print a report
sherscan 192.168.1.0/24 --json out.json
sherscan --serve                  # open http://127.0.0.1:8787 in a browser
```

## Feature parity vs the Android app

This is the first desktop cut. The scan **engine core** and the ARP advantage are in place; the full
Android feature set is being ported incrementally.

| Area | Android app | Desktop (this build) |
|------|-------------|----------------------|
| Host discovery (TCP connect sweep) | yes | **yes** |
| ICMP ping sweep | yes (unprivileged) | via connect sweep + ARP (no raw ICMP yet) |
| **ARP / neighbour table** | blocked without root | **yes — the key advantage** |
| TCP connect scan, open/closed/filtered | yes | **yes** (open/closed/filtered) |
| Banner grab (HTTP, SSH, FTP, SMTP, MySQL…) | yes | **yes** (common services) |
| Version → CVE match (shared vulndb.json) | yes (full engine) | **yes** (25 products, range + exact match, CVSS/KEV/EPSS) |
| Exposed-service notes (Telnet, Redis, VNC, RDP, DB…) | yes | **yes** |
| Web dashboard | full panel (served from phone) | **yes** (self-contained; served on localhost) |
| JSON output | yes | **yes** |
| mDNS / NetBIOS / SSDP / WS-Discovery names | yes | not yet |
| Deep SSH / TLS / SMB / SNMP safe checks | yes | not yet |
| Firewall / switch / access-point gear checks | yes | not yet |
| Wi-Fi audit | yes | n/a (desktop) / not yet |
| HTML / PDF reports | yes | JSON now; HTML/PDF later |
| 113-plugin vuln engine, per-finding Verify/PoC | yes | summarised findings now; full engine + Verify later |

### Next steps toward full parity
- Serve the Android app's **exact** web panel (`app/src/main/assets/web/*`) by implementing its JSON API
  (`/api/state`, `/api/meta`, …) so the identical UI runs on the desktop.
- Add mDNS/NetBIOS/SSDP discovery and reverse-DNS for names.
- Port the deep service checks and the full plugin set, and per-finding **Verify** (re-run the safe check).
- HTML and PDF reports.

## Safety

Results are observations from safe checks. Version matches may be back-ported by a distribution, so they
are flagged *version-only* — verify a finding before acting on it. Use only on networks you are authorised
to assess.
