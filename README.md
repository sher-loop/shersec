# SherSec

**Sher**lock **Sec**urity: a lightweight Android LAN scanner and vulnerability assessor (Kotlin + Jetpack Compose, no root). It finds the devices on your network and their weaknesses, and shows the evidence behind every finding.

Current version: **1.3.1** (`SherSec-1.3.1.apk`, about 2.4 MB, Android 7.0+). SherSec was called InfraScan up to 1.2.0. It keeps the same package id (`com.infrascan`), so it installs over InfraScan and keeps saved scans, labels, rules, credentials and schedules.

## Features

### Look and layout
- **Seven themes**: Noir (the original black-and-white terminal), Baker Street (walnut and brass), A Study in Scarlet, Midnight, Terminal (green phosphor), Slate and Daylight (light). Noir and Terminal use monospace type and square corners; the others are rounded. Pick one under Settings › Appearance or from the sidebar; the font can be the theme default, sans or monospace
- **Sidebar** (☰ or swipe from the left): every section with counts, the current network, web panel on/off with its address and logged-in browsers, and theme swatches. The bottom bar keeps Scan, Map, Vulns, Tools and Log one tap away
- **Device icons** everywhere (phone, computer, server, router, printer, TV, camera, IoT, storage, unknown). Lists show the device name first and the IP under it, with vendor, OS and ports in fixed columns
- **Device-type filter** on the scan list and the map: All / Phones / Computers / IoT / Routers / Storage / Printers / TV & media / Cameras / Servers / Unknown, with counts. Sort by IP, name, risk or type

### Discovery and ports
- **Discovery**: ICMP, non-blocking TCP sweep and a NetBIOS sweep of the subnet (up to /22), plus mDNS, SSDP/UPnP and SNMP to find and name devices. Works when the phone itself is the hotspot
- **Identity**: IP, hostname (and where it came from), MAC, vendor (Wireshark OUI table), latency, device type, **OS guess** (from SSH login, SMB, SNMP, SSH/HTTP banners, vendor and TTL, with the source shown)
- **Export results** right after a scan, on the SCAN tab: the **device list** (IP, hostname, label, MAC, vendor, type, OS, open ports, services, risk) as CSV, TXT or JSON, or the full report as PDF, HTML, CSV or JSON
- **Live map**: topology with the gateway in the middle and a device icon per node, ringed in the colour of its worst finding; pinch to zoom, double-tap to reset, tap a node to open it
- **Port scan**: Top 100 / Top 1000 (the same port sets as `nmap --top-ports`) / Critical / All 65535 / Custom. NIO selector engine with hundreds of probes in flight, nmap states (open / closed / filtered), one retry for unanswered probes. Banners for HTTP, TLS, SSH, FTP and MySQL

### Tools
A toolkit of 13 tools (all read-only except Wake-on-LAN, which sends the wake packet), each with a **Pick device** button (search the last scan, then pick a port), quick targets (gateway, this phone, DNS server, gateway MAC, this network) and a console with copy, share and recent runs:

Ping, Traceroute, Port check, **Safe checks** (runs the vulnerability checks against one device and prints the evidence), Banner grab, **HTTP headers** (security headers, cookie flags and a grade), **TLS certificate** (chain, validity, SANs, key, legacy TLS), **Names** (PTR, NetBIOS, mDNS), DNS lookup, Whois, Wake-on-LAN, MAC vendor lookup and a subnet calculator. The Wi-Fi link panel shows security, band/channel, RSSI and link speed.

### Scan policies (templates)
Chosen above the SCAN button (or in the web panel):

| Policy | What it does |
|---|---|
| Host discovery | Live hosts, names, vendors. No port scan; only what devices announce (UPnP, mDNS, NetBIOS) is rated |
| Basic network scan | nmap top 100 ports, version detection, CVE matching, safe configuration and web checks |
| Advanced scan | Your own port depth, check families, web checks and credentials (set in Settings) |
| Full audit | nmap top 1000 ports, every check family, web checks, SSH credentialed checks where credentials match |
| Exposure templates | Known exploited (CISA KEV), regreSSHion CVE-2024-6387, SMBv1 / EternalBlue, remote access, exposed databases, IoT & cameras, SSL/TLS audit, web server audit. Each scans only the relevant ports and reports only that risk area |

### Vulnerability engine
- **88 built-in checks** in 13 families (remote access, Windows & SMB, SSH, SSL/TLS, web, databases & caches, IoT, containers, unsupported software, local/credentialed...)
- **Evidence for every finding**: the banner, handshake or response that proves it, shown on the device page, the finding page, the web panel and in reports
- **CVE matching** from service versions for 25 products: OpenSSH, Dropbear, Apache httpd, Tomcat, Jetty, nginx, IIS, lighttpd, PHP, OpenSSL, MySQL/MariaDB, Redis, memcached, Elasticsearch, Docker, Exim, vsftpd, ProFTPD, FileZilla, Squid, MikroTik RouterOS, MiniUPnPd, GoAhead, RomPager...
- **Offline CVE database** bundled in the app: 2,061 CVEs (known exploited, network CVSS ≥ 7.0, or EPSS ≥ 5 %), the CISA KEV catalog and EPSS scores
- **Distro backports**: Ubuntu/Debian banners are matched against fixed package revisions; matches that rely only on the version number are marked **VER-ONLY** (unconfirmed)
- **Priority score** (0.1–10) from CVSS, KEV, EPSS and exploitability, like Tenable's VPR
- **Live results**: saved scans are re-rated when the CVE data or rules change, without rescanning (the scan log marks stale scans RE-RATE)

### Safe service checks (non-intrusive)
Only handshakes and read-only requests. No exploit payloads, no injection tests, no password guessing.
- **SSH**: reads the server's KEXINIT and stops before key exchange → Terrapin (CVE-2023-48795), weak ciphers, CBC, weak MACs, weak key exchange, SSHv1
- **SSL/TLS**: certificate (expired or expiring, self-signed, untrusted, weak hash, short RSA key) and whether TLS 1.0 / 1.1 are still accepted
- **SMB**: SMB2/3 negotiate and the NTLM challenge (OS build, names, signing) with no login; SMBv1 negotiate, which also reads signing, workgroup and machine name on SMB1-only hosts
- **RDP**: NLA required? Standard RDP Security allowed?
- **VNC**: offered security types (flags "no authentication")
- **Web**: `GET /` and `OPTIONS` (security headers, cookie flags, default pages, directory listing, login over plain HTTP, TRACE/PUT allowed); deep mode also reads `/.git/HEAD`, `/server-status` and `/phpinfo.php`
- **Databases & DevOps**: Redis `INFO server`, memcached `version`, Elasticsearch `GET /`, Docker `GET /version`, to see whether they answer without a password

### Credentialed checks (SSH)
- Add SSH credentials in Settings › Credentials (password or private key), scoped to `*`, an IP, a prefix (`192.168.1.`), a CIDR or a list. Stored encrypted with an Android Keystore AES-256-GCM key
- Runs one read-only script: kernel, OS release, installed packages, pending updates, reboot flag, sshd settings → unsupported OS, security updates pending, reboot required, backdoored xz (CVE-2024-3094), root login allowed, empty passwords allowed, password authentication
- **Host keys are pinned on first use**. If a host's key changes, SherSec refuses to send the credentials and reports it. Pins can be cleared in Settings

### Findings, filters and rules
- **Vulnerabilities tab**: by issue (grouped across hosts), by host or by CVE; severity tiles, KEV only, confirmed only, family chips, search
- **Finding detail**: CVSS, priority, KEV, EPSS, affected devices with their evidence, CVEs (open in NVD), solution, references
- **Rules** (one host or all hosts): recast severity, accept the risk, or snooze for 7/30/90 days. Rules also re-rate saved scans

### Scan log
Saved scans grouped by day (Today, Yesterday, then dates), each with the **date and time it started and completed** and how long it took, the policy, device and port counts and severity counts. Search, export any scan (device list or report), compare it with the previous scan of the same network (new and gone devices, port changes, new and fixed findings), re-rate stale scans, delete with a two-tap confirm. Totals at the top: scans, networks, last scan, total scan time.

### Web panel (dashboard for your laptop)
Set a password first (Web panel › Password, 6 to 128 characters), then start it from the sidebar or the Web panel screen. The phone serves a dashboard on its Wi-Fi address, for example `http://192.168.1.10:8787`. Open that address on a laptop on the same network and log in with that password.

- **Dashboard**: start or stop scans with any policy, live progress, when the last scan started and completed, severity counts, top risks, device types, most exposed devices, recent scans and changes since the previous scan
- **Devices** with the same type filter, search and sort; a device panel with identity, open ports and banners, findings with evidence and everything the checks collected
- **Vulnerabilities** with severity and KEV filters, the fix, affected devices with evidence and a CVE table
- **Scan log**, **network map** and the same seven themes (follow the phone or pick one per browser)
- **Export and share**: view the HTML report, download the report (PDF / HTML / CSV / JSON) or the device list (CSV / TXT / JSON), copy a text summary or the device list (tab-separated, pastes into a spreadsheet)

Security: the password is never stored. The app keeps a PBKDF2-SHA256 hash (120,000 rounds, random salt), encrypted with the Android Keystore. The panel listens only on the phone's LAN address (ports 8787–8797) and answers only to that address in the Host header, which blocks DNS rebinding. Every API call needs a session, held in an HttpOnly, SameSite=Strict cookie that lasts 12 hours. POSTs need an `X-SherSec` header, so other sites cannot forge them. Five wrong passwords lock that address with a doubling delay. After 60 wrong passwords in total, logins are blocked until you allow them again in the app. Changing the password logs every browser out, and so does **Log out browsers**. The page has a strict Content-Security-Policy and never inserts network data as HTML. Traffic is plain HTTP on your LAN, so use it on networks you trust.

Running: the panel is a foreground service with a Stop action in its notification. It keeps working with the screen off: it holds a partial wake lock and Wi-Fi locks, and on first start it asks for SherSec to be exempt from battery optimisation. Some phones (OnePlus, Xiaomi, Samsung and others) also need the app's battery use set to **Unrestricted**; the **Battery settings** button opens that page. If Wi-Fi drops, the panel waits and comes back by itself. On a different network it pauses until the phone is back on its own network. **Stop** ends it at once and closes browsers' open connections. Auto stop after 1 or 8 hours without visits is optional (default: never; not during a scan). The panel is off by default.

### Automation
- **Scheduled scans**: daily or weekly at a set hour, with any policy, tied to one Wi-Fi network (BSSID/SSID). They run only on that network, on unmetered Wi-Fi with battery not low, and notify with a summary (new devices, new critical/high findings). Android hides the Wi-Fi name from background apps, so scheduled scans need location set to **Allow all the time**; otherwise the run is skipped and Settings says why
- **Monitor**: a light discovery every 15 minutes that alerts when an untrusted device joins
- **Rule updates**: EXPLOIT DATA (KEV + EPSS refresh) or FULL UPDATE (also NVD per product), plus an optional weekly auto-update that re-rates the latest scans and alerts on new critical/high findings. An optional NVD API key (stored encrypted) makes full updates faster. Updates only download public CVE data
- **History**: diff against the last scan of the same policy, trusted devices, labels

### Reports
**Device list**: CSV (opens in Excel; cells that start with `=`, `+`, `-` or `@` are kept as text), an aligned TXT table with the network and scan times on top, or JSON. Columns: IP, hostname, label, MAC, vendor, device type, OS, open ports, services, latency, role, trusted, risk, issue count, and where the name and OS came from.

**Report**: PDF, HTML, CSV and JSON through the share sheet or the web panel. Reports open with a case sheet: case ID, network, subnet, **scan started, scan completed, duration**, policy, devices and when the report was made. Then come the executive summary with an overall rating, top risks and most exposed devices; a numbered remediation plan; findings by vulnerability, each with its solution, CVE table and an **evidence table** (device, port, what was observed); findings by device; the device inventory; and scope and method.

Tables have fixed, weighted column widths, wrapped cells, numbers aligned right and zebra rows. In the PDF, table headers repeat on every page, pages are numbered "Page X of Y" with a running header, and pages are marked CONFIDENTIAL when an organisation is set. The report theme is chosen separately: Classic (white paper, best for printing) or any of the app themes.

Report options in Settings: title, organisation, author, theme, executive summary, remediation plan, by vulnerability, by host, asset inventory, minimum severity, and whether to include unconfirmed or accepted/snoozed findings. CSV uses the Nessus column layout (Plugin ID, CVE, CVSS, Risk, Host, Protocol, Port, Name, Synopsis, Solution, See Also, Plugin Output...) plus priority, KEV, EPSS, confirmed, device type and scan start/completion times.

## Build
    gradlew assembleRelease      # app/build/outputs/apk/release/app-release.apk
    gradlew testDebugUnitTest    # unit tests: engine, CVE matching, parsers, safe checks against fake servers, web panel

Live tests against a real host (skipped by default):

    gradlew testDebugUnitTest --tests "*liveTarget*" -PscanTarget=<ip> [-PexpectOpen=22,80]   # compare ports with nmap
    gradlew testDebugUnitTest --tests "*liveChecks*" -PscanTarget=<ip>                        # print facts, OS and findings

Web panel preview without a phone: serves the real API and reports over a made-up network on `http://127.0.0.2:8799` (password `sherlock221b`) for the given number of seconds, reading the page from `app/src/main/assets/web/` on every request:

    gradlew testDebugUnitTest --tests com.infrascan.web.WebPreviewTest -PwebPreview=600

In PowerShell, quote the property: `"-PscanTarget=127.0.0.2"`. To test this PC, use `127.0.0.2`, not `127.0.0.1`: the Gradle test worker talks to Gradle on 127.0.0.1, and a scan there corrupts that connection.

The baseline CVE database (`assets/vulndb.json`) is built by `tools/build_vulndb.py` from NVD, the CISA KEV catalog and FIRST EPSS. `TopPorts.kt` is generated from nmap's `nmap-services` frequency table and matches `nmap --top-ports 100/1000` exactly.

The release build is signed with the debug key so it installs directly. Use a real keystore before you distribute it.

## Why nmap on the target shows more ports
nmap run on a Windows PC against its own IP skips that PC's firewall, because Windows doesn't filter traffic a machine sends to itself. The phone sees only what the firewall lets through, so blocked ports show as **filtered**.

## Android limits
- On Android 10+ apps can't read the ARP table, so MACs come from NetBIOS replies; the gateway vendor comes from the BSSID
- Without root there are no SYN/UDP scans and no TCP/IP-stack OS fingerprinting (the OS guess uses services and TTL instead)
- SSID and BSSID need the location permission; scheduled scans need background location
- Credentialed checks cover Linux/Unix over SSH only (no Windows WMI/SMB login)
- Background work runs when Android allows it, so schedules can be a few minutes late
- The web panel needs the phone on Wi-Fi (or hotspot) and the laptop on the same network; some guest networks block devices from reaching each other
- With the screen off, Android may put Wi-Fi into power-save mode (Android 14+ ignores the high-performance Wi-Fi lock then), so web panel pages can load a little slower. A running panel uses more battery

Scan only networks you own or are authorized to test.
