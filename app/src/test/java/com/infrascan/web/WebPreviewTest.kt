package com.infrascan.web

import com.infrascan.data.ExportFormat
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.data.Report
import com.infrascan.data.ReportOptions
import com.infrascan.data.ScanDiff
import com.infrascan.net.CveRef
import com.infrascan.net.DeviceType
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.OpenPort
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.work.LiveScan
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import kotlin.concurrent.thread

/**
 * Not a test: a preview server for working on the web panel without a phone.
 * Runs the real API and report code over a made-up home network on http://127.0.0.2:8799 (password sherlock221b),
 * reading the page files from disk on every request.
 *
 *   gradlew :app:testDebugUnitTest --tests com.infrascan.web.WebPreviewTest "-PwebPreview=300"
 */
class WebPreviewTest {
    @Test fun serve() {
        val secs = System.getProperty("webPreview")?.toLongOrNull()
        assumeTrue("set -PwebPreview=<seconds> to run the preview server", secs != null)
        val port = 8799
        val backend = DemoBackend(System.getProperty("webPreviewTheme") ?: "baker")
        val api = WebApi(backend, WebAuth(PasswordHash.create(PASSWORD)), { name -> File("src/main/assets/web/$name").takeIf { it.isFile }?.readBytes() },
            { setOf("127.0.0.2:$port") })
        val server = HttpServer(InetAddress.getByName("127.0.0.2"), port, api::handle).start()
        println("SherSec web preview on http://127.0.0.2:$port  password $PASSWORD")
        Thread.sleep(secs!! * 1000)
        server.stop()
    }

    companion object { const val PASSWORD = "sherlock221b" }
}

private class DemoBackend(private val theme: String) : WebBackend {
    override val appName = "SherSec"
    override val appVersion = "1.8.0"
    private val now = System.currentTimeMillis()
    private val net = NetworkSnapshot("HomeLab-5G", "02:00:00:aa:bb:01", "192.168.1.10", 24, "192.168.1.1", listOf("192.168.1.1"),
        -54, 866, 5220, "WPA2-PSK", true)

    private fun f(
        sev: Severity, title: String, detail: String, port: Int?, id: String, fam: String, evidence: String,
        cvss: Double? = null, prio: Double? = null, cves: List<CveRef> = emptyList(), kev: Boolean = false,
        solution: String? = null, confirmed: Boolean = true,
    ) = Finding(sev, title, detail, port, id, fam, cvss, null, cves.map { it.id }, kev, cves.firstOrNull()?.epss, prio, solution,
        emptyList(), evidence, confirmed, cves)

    private val smb1 = f(Severity.CRITICAL, "SMBv1 enabled (EternalBlue exposure)", "The host accepts the SMB1 protocol, which WannaCry and NotPetya used to spread.",
        445, "SS-SMB-001", "WINDOWS", "SMB1 NEGOTIATE accepted: dialect NT LM 0.12\nSMB2 NEGOTIATE: no response", 8.1, 9.6,
        listOf(CveRef("CVE-2017-0144", 8.1, true, 0.975, "Windows SMBv1 remote code execution (EternalBlue).", "MS17-010")), true,
        "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol, then enable SMB2/3.")
    private val rdp = f(Severity.HIGH, "RDP accepts logins without NLA", "Remote Desktop lets clients connect before authenticating, which exposes the login screen to brute force.",
        3389, "SS-RDP-002", "REMOTE_ACCESS", "RDP negotiation: PROTOCOL_RDP accepted (NLA not required)", 7.5, 7.2,
        solution = "Require Network Level Authentication in System Properties > Remote.")
    private val signing = f(Severity.MEDIUM, "SMB signing not required", "Without signing, an attacker on the network can relay SMB authentication.",
        445, "SS-SMB-004", "WINDOWS", "SMB2 NEGOTIATE: SecurityMode=0x01 (signing enabled, not required)", 5.3, 4.9,
        solution = "Set 'Microsoft network server: Digitally sign communications (always)' to Enabled.")
    private val lighttpd = f(Severity.HIGH, "Outdated lighttpd web server", "lighttpd 1.4.35 is old and affected by published vulnerabilities.",
        80, "SS-WEB-020", "SOFTWARE", "HTTP/1.1 200 OK\nServer: lighttpd/1.4.35", 7.5, 6.8,
        listOf(CveRef("CVE-2018-19052", 7.5, false, 0.04, "mod_alias path traversal in lighttpd before 1.4.50.", "1.4.50")),
        solution = "Update the router firmware.")
    private val adminHttp = f(Severity.MEDIUM, "Admin page over plain HTTP", "The login page is served without TLS, so the password crosses the network in clear text.",
        80, "SS-WEB-003", "WEB", "GET / -> 200, <form action=\"/cgi-bin/luci\" method=\"post\"> over http://", 5.9, 4.4,
        solution = "Enable HTTPS-only administration or use the vendor app.")
    private val upnp = f(Severity.LOW, "UPnP Internet Gateway Device on the LAN", "Any device on the network can open ports on the router without asking.",
        1900, "SS-UPNP-001", "IOT", "SSDP: ST urn:schemas-upnp-org:device:InternetGatewayDevice:1", 3.7, 2.6,
        solution = "Turn UPnP off in the router unless a game console needs it.")
    private val ssh = f(Severity.HIGH, "OpenSSH regreSSHion (CVE-2024-6387)", "OpenSSH 8.5p1 to 9.7p1 on glibc Linux has a signal-handler race that can allow remote code execution.",
        22, "SS-SSH-6387", "SSH", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", 8.1, 7.4,
        listOf(CveRef("CVE-2024-6387", 8.1, false, 0.62, "Race condition in sshd signal handler (regreSSHion).", "9.8p1")),
        solution = "Update OpenSSH to 9.8p1 or the distribution's patched package.", confirmed = false)
    private val selfSigned = f(Severity.MEDIUM, "TLS certificate is self-signed", "Browsers cannot verify the device, so users learn to click through warnings.",
        5001, "SS-TLS-010", "TLS", "Subject CN=synology; Issuer CN=synology; valid 2021-03-02 to 2031-02-28", 4.3, 3.1,
        solution = "Install a certificate from a trusted CA or your own internal CA.")
    private val tls10 = f(Severity.MEDIUM, "TLS 1.0 accepted", "TLS 1.0 is deprecated and allows weak cipher suites.",
        5001, "SS-TLS-002", "TLS", "ServerHello: TLSv1 accepted, cipher TLS_RSA_WITH_AES_128_CBC_SHA", 5.9, 4.6,
        solution = "Allow TLS 1.2 and 1.3 only.")
    private val hik = f(Severity.CRITICAL, "Hikvision camera command injection (CVE-2021-36260)", "The camera firmware family is affected by an unauthenticated command injection that is actively exploited.",
        80, "SS-CAM-36260", "IOT", "HTTP Server: App-webs/; /doc/page/login.asp present; firmware build 170725 in login page", 9.8, 9.9,
        listOf(CveRef("CVE-2021-36260", 9.8, true, 0.97, "Command injection in the web server of some Hikvision products.", "V5.5.800")), true,
        "Update the camera firmware and keep cameras on a separate network.")
    private val camHttp = f(Severity.MEDIUM, "Camera stream without TLS", "RTSP and the web interface run without encryption.",
        554, "SS-CAM-002", "IOT", "RTSP/1.0 200 OK; Server: Hikvision-Webs", 4.3, 3.5)
    private val tasmota = f(Severity.MEDIUM, "Smart plug web UI without a password", "Anyone on the network can switch the plug or flash new firmware.",
        80, "SS-IOT-011", "IOT", "GET / -> 200 \"Tasmota\" control page, no login form", 6.5, 5.0,
        solution = "Set a web admin password in Configuration > Other.")
    private val redis = f(Severity.CRITICAL, "Redis without authentication", "Redis answers commands without a password; data can be read and changed by anyone on the network.",
        6379, "SS-DB-001", "DATABASES", "PING -> +PONG without AUTH; INFO server: redis_version:6.0.16", 9.8, 8.7,
        solution = "Set requirepass and bind Redis to 127.0.0.1.")
    private val mysql = f(Severity.MEDIUM, "MySQL reachable from the network", "The database port is open to every device on the LAN.",
        3306, "SS-DB-004", "DATABASES", "Handshake: protocol 10, version 8.0.36-0ubuntu0.22.04.1", 5.3, 3.9,
        solution = "Bind MySQL to localhost or firewall the port.")
    private val headers = f(Severity.LOW, "Missing HTTP security headers", "The web app does not send headers that blunt clickjacking and XSS.",
        8080, "SS-WEB-030", "WEB", "Missing: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options", null, 1.8)
    private val printer = f(Severity.MEDIUM, "Printer admin page without a password", "Settings, scan-to-email credentials and firmware updates are open to anyone on the network.",
        80, "SS-PRN-003", "WEB", "GET /hp/device/DeviceInformation/View -> 200 without login", 6.5, 4.8,
        solution = "Set an administrator password in the printer's web interface.")
    private val raw9100 = f(Severity.LOW, "Raw printing port open", "Port 9100 accepts print jobs from anyone on the network.", 9100, "SS-PRN-001", "SERVICES",
        "TCP 9100 open (JetDirect)", null, 1.5)
    private val sshInfo = f(Severity.INFO, "SSH server detected", "An SSH server answers on this host.", 22, "SS-INFO-SSH", "GENERAL", "SSH-2.0-OpenSSH_9.6")

    private fun port(p: Int, s: String, banner: String? = null, product: String? = null) = OpenPort(p, s, banner, product)

    private val hosts = listOf(
        Host("192.168.1.1", "50:c7:bf:11:22:33", "TP-Link", null, null, 3, DeviceType.ROUTER, isGateway = true,
            openPorts = listOf(port(53, "domain"), port(80, "http", "Server: lighttpd/1.4.35", "lighttpd 1.4.35"), port(443, "https"), port(1900, "upnp")),
            findings = listOf(lighttpd, adminHttp, upnp), os = "Linux (OpenWrt)", osSource = "TTL 64 + banner"),
        Host("192.168.1.10", null, "Xiaomi", "redmi-note", "self", 0, DeviceType.SELF, isSelf = true),
        Host("192.168.1.23", "a4:30:7a:10:20:30", "Samsung", "Galaxy-S23", "mDNS", 18, DeviceType.PHONE),
        Host("192.168.1.24", "f0:18:98:44:55:66", "Apple", "iPad", "mDNS", 22, DeviceType.PHONE, os = "iPadOS", osSource = "mDNS"),
        Host("192.168.1.31", "9a:1e:2f:3c:4d:5e", null, null, null, 41, DeviceType.PHONE),
        Host("192.168.1.40", "d4:81:d7:aa:bb:cc", "Dell", "DESKTOP-OFFICE", "NetBIOS", 2, DeviceType.COMPUTER,
            openPorts = listOf(port(135, "msrpc"), port(139, "netbios-ssn"), port(445, "microsoft-ds", "SMB1 dialect NT LM 0.12"), port(3389, "ms-wbt-server"), port(5357, "wsdapi")),
            findings = listOf(smb1, rdp, signing), os = "Windows 10/11", osSource = "SMB", portsScanned = true),
        Host("192.168.1.41", "3c:22:fb:12:34:56", "Apple", "macbook-air", "mDNS", 6, DeviceType.COMPUTER,
            openPorts = listOf(port(22, "ssh", "SSH-2.0-OpenSSH_9.6", "OpenSSH 9.6"), port(5000, "airplay")), findings = listOf(sshInfo), os = "macOS", osSource = "mDNS"),
        Host("192.168.1.50", "00:11:32:ab:cd:ef", "Synology", "nas", "mDNS", 3, DeviceType.NAS,
            openPorts = listOf(port(22, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", "OpenSSH 8.9p1"), port(80, "http"), port(445, "microsoft-ds"), port(5000, "http"), port(5001, "https")),
            findings = listOf(ssh, selfSigned, tls10), os = "Linux (DSM 7)", osSource = "banner",
            facts = mapOf("ssh.22.banner" to "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", "tls.5001.proto" to "TLSv1.2", "tls.5001.legacy" to "TLSv1", "tls.5001.subject" to "CN=synology")),
        Host("192.168.1.60", "a0:d3:c1:65:43:21", "HP", "HP-LaserJet-M227", "mDNS", 9, DeviceType.PRINTER,
            openPorts = listOf(port(80, "http"), port(443, "https"), port(631, "ipp"), port(9100, "jetdirect")), findings = listOf(printer, raw9100)),
        Host("192.168.1.70", "64:95:6c:77:88:99", "LG Electronics", "LG-webOS-TV", "SSDP", 12, DeviceType.TV,
            openPorts = listOf(port(3000, "http"), port(3001, "https"))),
        Host("192.168.1.80", "c0:56:e3:9a:8b:7c", "Hikvision", null, null, 5, DeviceType.CAMERA,
            openPorts = listOf(port(80, "http", "Server: App-webs/"), port(554, "rtsp"), port(8000, "http-alt")), findings = listOf(hik, camHttp)),
        Host("192.168.1.81", "24:6f:28:01:02:03", "Espressif", "tasmota-plug", "DHCP", 31, DeviceType.IOT,
            openPorts = listOf(port(80, "http", "Tasmota 12.1.1")), findings = listOf(tasmota)),
        Host("192.168.1.82", "d8:1f:12:04:05:06", "Tuya", null, null, 48, DeviceType.IOT),
        Host("192.168.1.90", "8c:16:45:07:08:09", "Intel Corporate", "homelab", "PTR", 1, DeviceType.SERVER,
            openPorts = listOf(port(22, "ssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"), port(80, "http"), port(3306, "mysql"), port(6379, "redis"), port(8080, "http-proxy")),
            findings = listOf(redis, mysql, headers), os = "Ubuntu 24.04", osSource = "SSH banner"),
        Host("192.168.1.120", "7e:aa:bb:cc:dd:ee", null, null, null, 64, DeviceType.UNKNOWN),
    )
    private val labels = mapOf(hosts[0].key to "Main router", hosts[3].key to "Kitchen tablet", hosts[10].key to "Garage camera")

    private val day = 86_400_000L
    @Volatile private var records = listOf(
        ScanRecord(now - 3_600_000, now - 3_600_000, 161_000, net, hosts, "all"),
        ScanRecord(now - day - 4_000_000, now - day - 4_000_000, 112_000, net, hosts.take(11).map { if (it.ip == "192.168.1.40") it.copy(findings = listOf(smb1)) else it }, "basic"),
        ScanRecord(now - 2 * day, now - 2 * day, 14_000, net.copy(ssid = "Guest-WiFi", bssid = "02:00:00:aa:bb:02", localIp = "10.20.0.7", gateway = "10.20.0.1"), listOf(
            Host("10.20.0.1", vendor = "TP-LINK TECHNOLOGIES CO.,LTD.", type = DeviceType.ROUTER, isGateway = true), Host("10.20.0.7", hostname = "redmi-note", type = DeviceType.SELF, isSelf = true),
            Host("10.20.0.21", vendor = "Samsung Electronics Co.,Ltd", type = DeviceType.PHONE), Host("10.20.0.34")), "discovery", range = "10.20.0.0/23"),
        ScanRecord(now - 3 * day, now - 3 * day, 364_000, net, hosts.take(9).map { it.copy(findings = it.findings.filter { f -> f.family in setOf("WINDOWS", "REMOTE_ACCESS") }) }, "x-smb"),
    )
    private val diff = ScanDiff(listOf(hosts[14]), listOf(Host("192.168.1.33", vendor = "Amazon", type = DeviceType.IOT)),
        listOf(hosts[5] to "+3389/tcp"))
    @Volatile private var liveScan = LiveScan(id = records[0].id, finishedAt = records[0].finishedAt, saved = true, templateId = "all", network = net, diff = diff)

    override fun network() = net
    override fun live() = liveScan
    override fun records() = records
    override fun record(id: Long) = records.firstOrNull { it.id == id }
    override fun labels(net: NetworkSnapshot?) = labels
    override fun known(networkKey: String) = setOf(hosts[0].key, hosts[5].key, hosts[7].key)
    override fun palette(): Palette = Palettes.app(theme)
    override fun stopScan() { liveScan = liveScan.copy(running = false, phase = "Stopped") }
    override fun export(r: ScanRecord, f: ExportFormat): ByteArray =
        if (f == ExportFormat.PDF) "PDF needs Android".toByteArray()
        else Report.render(r, f, labels, ReportOptions(org = "Home lab", author = "SherSec preview", theme = "classic"))

    override fun startScan(templateId: String, range: String?): String? {
        if (liveScan.running) return "A scan is already running"
        val start = System.currentTimeMillis()
        liveScan = LiveScan(id = start, running = true, progress = 0f, phase = "Discovering hosts", templateId = templateId, network = net, source = "web", range = range)
        thread(isDaemon = true) {
            val steps = 40
            for (i in 1..steps) {
                Thread.sleep(1000)
                if (!liveScan.running || liveScan.id != start) return@thread
                val found = hosts.take((hosts.size * i) / steps)
                val phase = when {
                    i < 12 -> "Discovering hosts (ARP, ping, mDNS)"
                    i < 28 -> "Scanning ports on ${found.last().ip}"
                    else -> "Safe checks: TLS, SSH, SMB, HTTP"
                }
                liveScan = liveScan.copy(progress = i / steps.toFloat(), phase = phase, hosts = found.associateBy { it.ip })
            }
            val rec = ScanRecord(start, start, System.currentTimeMillis() - start, net, hosts, templateId, range = range)
            records = listOf(rec) + records
            liveScan = liveScan.copy(running = false, progress = 1f, phase = "Done", finishedAt = rec.finishedAt, saved = true)
        }
        return null
    }
}
