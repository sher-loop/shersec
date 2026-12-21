# SherSec

**Sher**lock **Sec**urity: a lightweight Android LAN scanner and vulnerability assessor (Kotlin + Jetpack Compose, no root). It finds the devices on your network and their weaknesses, and shows the evidence behind every finding.

Current version: **1.6.0** (`SherSec-1.6.0.apk`, about 2.5 MB, Android 7.0+). SherSec was called InfraScan up to 1.2.0. It keeps the same package id (`com.infrascan`), so it installs over InfraScan and keeps saved scans, labels, rules, credentials and schedules.

## Features

### Look and layout
- **Seven themes**: Noir (the original black-and-white terminal), Baker Street (walnut and brass), A Study in Scarlet, Midnight, Terminal (green phosphor), Slate and Daylight (light). Noir and Terminal use monospace type and square corners; the others are rounded. Pick one under Settings › Appearance or from the sidebar; the font can be the theme default, sans or monospace
- **Sidebar** (☰ or swipe from the left): every section with counts, the current network, web panel on/off with its address and logged-in browsers, and theme swatches. The bottom bar keeps Scan, Map, Vulns, Tools and Log one tap away
- **Device icons** everywhere (phone, computer, server, router, firewall, switch, access point, printer, TV, camera, IoT, storage, unidentified). Lists show the device name first and the IP under it, with vendor, OS and ports in fixed columns
- **Device-type filter** on the scan list and the map: All / Phones / Computers / IoT / Routers / Firewalls / Switches / Access points / Storage / Printers / TV & media / Cameras / Servers / Other, with counts. Sort by IP, name, risk or type

### Discovery and ports
- **Discovery**: a ping sweep first (one ICMP socket, paced requests, up to three tries per address and a two-second wait for late replies, like Angry IP Scanner and fping), then a non-blocking TCP sweep and a NetBIOS sweep of the subnet (up to /22), plus mDNS, SSDP/UPnP and WS-Discovery. Laptops whose firewall drops every port are found by ping alone, and Wi-Fi devices that save power can take a second to answer. Works when the phone itself is the hotspot
- **Scan range**: by default a scan covers the network the phone is on (its subnet, or the /22 around the phone on a bigger network). Tap RANGE to type your own: `10.0.0.0-10.0.1.254`, `10.0.0.0 to 10.0.1.254`, short forms (`10.0.0.10-50`, `10.0.0.0-1.254`), CIDR (`10.0.0.0/23`), wildcards (`10.1.2.*`), single addresses, or several of these separated by commas. The address count is shown as you type. Private addresses only (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16) plus the phone's own network, up to 4,096 addresses per scan. The range is remembered per network, recent ranges are one tap away, and the web panel has the same box. Changes are compared with the last scan of the same range
- **Device names** from every source that has one, the device itself first: mDNS, LLMNR, NetBIOS, SMB, WS-Discovery (Windows 10/11, printers, ONVIF cameras), UPnP, the Remote Desktop certificate, then the router's DNS and SNMP. Every question is repeated, because Wi-Fi loses packets. A device that stays silent keeps the name from an earlier scan (always when its MAC matches, for a day when only the address does). One that never gives a name is described instead, for example "Samsung phone"
- **Identity**: IP, hostname (and where it came from), MAC, vendor (Wireshark OUI table), latency, device type, **OS guess** (from SSH login, SMB, SNMP, SSH/HTTP banners, vendor and TTL, with the source shown); for firewalls, switches and access points also the model and firmware
- **Export** button on the SCAN tab and on every saved scan. Its menu has the full report (PDF, HTML, CSV, JSON) and the **device list** (IP, hostname, label, MAC, vendor, type, OS, open ports, services, risk) as CSV, TXT or JSON
- **Live map**: topology with the gateway in the middle and a device icon per node, ringed in the colour of its worst finding; pinch to zoom, double-tap to reset, tap a node to open it
- **Port scan**: Top 100 / Top 1000 (the same port sets as `nmap --top-ports`) / Critical / All 65535 / Custom. NIO selector engine with hundreds of probes in flight, nmap states (open / closed / filtered), one retry for unanswered probes. Banners for HTTP, TLS, SSH, FTP and MySQL

### Tools
A toolkit of 13 tools (all read-only except Wake-on-LAN, which sends the wake packet), each with a **Pick device** button (search the last scan, then pick a port), quick targets (gateway, this phone, DNS server, gateway MAC, this network) and a console with copy, share and recent runs:

Ping, Traceroute, Port check, **Safe checks** (runs the vulnerability checks against one device and prints the evidence), Banner grab, **HTTP headers** (security headers, cookie flags and a grade), **TLS certificate** (chain, validity, SANs, key, legacy TLS), **Names** (mDNS, LLMNR, NetBIOS, SMB, router DNS, SNMP), DNS lookup, Whois, **Wake-on-LAN** (takes a MAC in any notation, an IP or a device name; a MAC that Android hides is asked for once and remembered), MAC vendor lookup and a subnet calculator. The Wi-Fi link panel shows security, band/channel, RSSI and link speed.

### Scan policies (templates)
Chosen above the SCAN button (or in the web panel):

| Policy | What it does |
|---|---|
| All-in-one scan | Everything below in one run: nmap top 1000 ports plus the ports of every exposure check, every check family (network gear and Wi-Fi included), web server, TLS, Windows, database, IoT and remote-access checks, and SSH credentialed checks where credentials match |
| Host discovery | Live hosts, names, vendors. No port scan; only what devices announce (UPnP, mDNS, NetBIOS) is rated. Computers with file sharing open are asked for their name |
| Basic network scan | nmap top 100 ports, version detection, CVE matching, safe configuration and web checks |
| Advanced scan | Your own port depth, check families, web checks and credentials (set in Settings) |
| Full audit | nmap top 1000 ports, every check family, web checks, SSH credentialed checks where credentials match |
| Firewalls, switches & access points | The admin ports of network gear (web, SSH, Telnet, Winbox, Smart Install, VPN portals), what each device is (maker, model, firmware), known exploited flaws in that firmware, risky management settings, and the Wi-Fi check |
| Exposure templates | Known exploited (CISA KEV), regreSSHion CVE-2024-6387, SMBv1 / EternalBlue, remote access, exposed databases, IoT & cameras, SSL/TLS audit, web server audit. Each scans only the relevant ports and reports only that risk area |

### Vulnerability engine
- **113 built-in checks** and 11 Wi-Fi checks in 15 families (remote access, firewalls/switches/access points, Wi-Fi, Windows & SMB, SSH, SSL/TLS, web, databases & caches, IoT, containers, unsupported software, local/credentialed...)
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
- **SMB**: SMB2/3 negotiate and the NTLM challenge (OS build, names, signing) with no login, also from a PC that requires encrypted file sharing; SMBv1 negotiate, which also reads signing, workgroup and machine name on SMB1-only hosts
- **RDP**: NLA required? Standard RDP Security allowed?
- **VNC**: offered security types (flags "no authentication")
- **Web**: `GET /` and `OPTIONS` (security headers, cookie flags, default pages, directory listing, login over plain HTTP, TRACE/PUT allowed); deep mode also reads `/.git/HEAD`, `/server-status` and `/phpinfo.php`
- **Databases & DevOps**: Redis `INFO server`, memcached `version`, Elasticsearch `GET /`, Docker `GET /version`, to see whether they answer without a password

### Firewalls, switches and access points
The **Firewalls, switches & access points** scan finds the network gear and checks it without logging in. All-in-one includes all of it. Full audit and Advanced run the same checks, but only on their own ports: Full audit's nmap top 1000 leaves out 12 of the 37 gear ports, such as Cisco Smart Install (4786), the FortiGate VPN port (10443) and the MikroTik API (8728).
- **What each device is**: 43 signatures for firewalls (FortiGate, Palo Alto, Sophos, SonicWall, WatchGuard, Check Point, Cisco ASA, pfSense, OPNsense, Barracuda...), switches (Cisco, Extreme, Arista, Allied Telesis, H3C, Ruijie), access points (UniFi, Aruba, Ruckus, Cisco and Meraki, Cambium, Aerohive, EnGenius, Grandstream, Juniper Mist) and routers (MikroTik, TP-Link, Netgear, D-Link, Zyxel, ASUS, DrayTek, Huawei, OpenWrt...). Type, maker, model and firmware come from the login page (its title, the page it sends you to, the certificate), SSH, Telnet and FTP banners, SNMP, UPnP and Ubiquiti discovery. The device page says where each one came from
- **Known exploited flaws** (CISA KEV) by firmware version: FortiOS SSL-VPN and admin, PAN-OS GlobalProtect and management, Cisco ASA and IOS XE web UI, Ivanti Connect Secure, Citrix NetScaler, SonicWall, Sophos Firewall, Check Point, WatchGuard, Zyxel, Juniper J-Web, MikroTik Winbox, TP-Link Archer AX21, UniFi Network (Log4Shell) and end-of-life D-Link routers. Firmware in the affected range is HIGH (CRITICAL when the attacked part, such as the VPN portal, answers). Fixed firmware gives no finding. Firmware that can't be read gives a lower note to compare it with the fixed releases. These are version matches, so they are marked unconfirmed
- **Management settings**: Cisco Smart Install open (TCP 4786, CRITICAL), the admin page over plain HTTP, management (web, SSH, Telnet, SNMP, Winbox) reachable from the user network, RouterOS API without encryption, PPTP VPN, Ubiquiti discovery answering, VPN and admin portals, and a gateway that answers ports for every address (a firewall or proxy in the path)
- **Safe**: no logins and no default passwords. SNMP reads a few values with the community `public` (never `private`), and only from devices that already answered it. Smart Install is only a TCP connect. Ubiquiti discovery sends the same small UDP packet the UniFi tools use

### Wi-Fi check
Reads the list of Wi-Fi networks the phone heard last, which Android already keeps. SherSec doesn't start Wi-Fi scans and needs no new permission. It runs with All-in-one, Full audit, the Firewalls, switches & access points scan, and Advanced when its Wi-Fi family is on.
- **Your network**: no encryption, WEP, old WPA (TKIP), TKIP still allowed, WPA3 transition mode, WPS on, management frames not protected (802.11w), and a weaker network that uses your Wi-Fi's name (an old access point or a fake one)
- **Your access points**: each one with band, signal, Wi-Fi standard and WPS
- **Around you**: open, WEP and WPS networks nearby, as information
- Shown as a one-line card on the SCAN tab (tap it for the list), on the web panel dashboard and in the HTML and PDF reports

### Credentialed checks (SSH)
- Add SSH credentials in Settings › Credentials (password or private key), scoped to `*`, an IP, a prefix (`192.168.1.`), a CIDR or a list. Stored encrypted with an Android Keystore AES-256-GCM key
- Runs one read-only script: kernel, OS release, installed packages, pending updates, reboot flag, sshd settings → unsupported OS, security updates pending, reboot required, backdoored xz (CVE-2024-3094), root login allowed, empty passwords allowed, password authentication
- **Host keys are pinned on first use**. If a host's key changes, SherSec refuses to send the credentials and reports it. Pins can be cleared in Settings

### Findings, filters and rules
- **Vulnerabilities tab**: by issue (grouped across hosts), by host or by CVE; severity tiles, KEV only, confirmed only, family chips, search
- **Finding detail**: CVSS, priority, KEV, EPSS, affected devices with their evidence, CVEs (open in NVD), solution, references
- **Verify a finding (proof)**: on the finding page, each affected device has a **Verify now** button. It re-runs that one finding's own safe check against the device, live, and reports **Confirmed**, **Version only** or **Not confirmed** (or asks you to scan the ports or add SSH credentials first), with the fresh evidence — so a false positive is easy to spot. It stays non-intrusive: the same read-only handshake or GET the scan uses, no exploit and no password. Web findings and web services also get an **Open in browser** button that opens the login or admin page (on the phone and in the web panel)
- **Rules** (one host or all hosts): recast severity, accept the risk, or snooze for 7/30/90 days. Rules also re-rate saved scans

### Scan log
Saved scans grouped by day (Today, Yesterday, then dates), each with the **type of scan** (All-in-one, Host discovery, Basic...), the **date and time it started and completed** and how long it took, device and port counts and severity counts. **Filter by network** (Wi-Fi name) and by scan type, search, export any scan (device list or report), compare it with the previous scan of the same network (new and gone devices, port changes, new and fixed findings), re-rate stale scans, delete with a two-tap confirm. Totals at the top: scans, networks, last scan, total scan time.

### Web panel (dashboard for your laptop)
Set a password first (Web panel › Password, 6 to 128 characters), then start it from the sidebar or the Web panel screen. The phone serves a dashboard on its Wi-Fi address, for example `http://192.168.1.10:8787`. Open that address on a laptop on the same network and log in with that password.

- **Dashboard**: start or stop scans with any policy, live progress, when the last scan started and completed, severity counts, top risks, device types, most exposed devices, recent scans and changes since the previous scan
- **Devices** with the same type filter, search and sort; a device panel with identity, open ports and banners, findings with evidence and everything the checks collected. Web services (in the port table) and web findings have an **Open** link that opens the page in a new browser tab
- **Vulnerabilities** with severity and KEV filters, the fix, affected devices with evidence and a CVE table
- **Scan log** with the same network and scan-type filters, **network map** and the same seven themes (follow the phone or pick one per browser)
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

## Ports the network answers
Some firewalls and antivirus gateways (Sophos, Fortinet and others, when they scan FTP) accept every connection to port 21 themselves, so a connect scan, nmap's included, sees FTP open on every device behind them. SherSec tries ports that are open on many devices on a few addresses where nothing answered: a port that opens there too is answered by the network, and a device keeps it only when its own banner differs. An FTP port that accepts a connection without an FTP greeting is dropped as well. The device page says which ports were taken off, under "Answered by the network".

## Android limits
- On Android 10+ apps can't read the ARP table, so MACs come from NetBIOS replies, from what devices announce over mDNS and from earlier scans; the gateway vendor comes from the BSSID. A tool on a computer, such as Angry IP Scanner, reads the computer's ARP table and shows a MAC for every device on the same network. NetBIOS MACs that no maker owns (Samba domain controllers send stray bytes there) are ignored
- **Why a PC tool may list more devices than the phone**: a device that blocks ping *and* every scanned port *and* announces nothing can only be confirmed alive from the ARP table, which Android blocks without root. Angry IP Scanner on a PC sees it over ARP (the host answers ARP even when its firewall drops everything else). SherSec does the most it can without root: it pings three times, re-knocks on the quiet addresses with a longer timeout, and treats a refused port (RST) as alive too. At the end of each scan it shows how the devices were found, for example `ping 40, ports 55, announced 20`, and every device page has a **Found via** line, so you can see exactly where the gap is (if `ping 0` shows on a network full of devices, this phone's kernel is blocking the unprivileged ping socket). A desktop computer on the same network, or the SherSec desktop build, reads the ARP table and closes the gap
- Phones that hide their name and use a random MAC can only be named if the router knows them; they show as "Phone" or "Unnamed device" until you label them
- Wake-on-LAN works only if it is switched on in the computer's BIOS and network card settings
- Devices in a range behind a router (another subnet) are found by ping and TCP, but show no MAC or vendor, and their mDNS/UPnP announcements don't reach the phone, so their names come from DNS, NetBIOS and SMB only. Scheduled scans and new-device alerts always cover the phone's own network
- Without root there are no SYN/UDP scans and no TCP/IP-stack OS fingerprinting (the OS guess uses services and TTL instead)
- SSID and BSSID need the location permission; scheduled scans need background location
- The Wi-Fi check uses the scan list Android already has. It can be a few minutes old and needs location on, like the Wi-Fi name. Starting a Wi-Fi scan would need another permission, and Android allows only four every two minutes, so SherSec doesn't do it
- Credentialed checks cover Linux/Unix over SSH only (no Windows WMI/SMB login)
- Background work runs when Android allows it, so schedules can be a few minutes late
- The web panel needs the phone on Wi-Fi (or hotspot) and the laptop on the same network; some guest networks block devices from reaching each other
- With the screen off, Android may put Wi-Fi into power-save mode (Android 14+ ignores the high-performance Wi-Fi lock then), so web panel pages can load a little slower. A running panel uses more battery

Scan only networks you own or are authorized to test.
