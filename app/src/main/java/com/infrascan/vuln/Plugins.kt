package com.infrascan.vuln

import com.infrascan.net.DeviceType
import com.infrascan.net.Gear
import com.infrascan.net.Host
import com.infrascan.net.OpenPort
import com.infrascan.net.Severity

/** A product seen on a host: the port it answered on (null = UPnP/SSDP) and the text it came from. */
data class Seen(val port: Int?, val product: Product, val source: String)

/** What a plugin can look at. Everything here was collected by the safe checks or stored in a saved scan. */
class Ctx(val host: Host, val products: List<Seen>, val now: Long) {
    val open: Map<Int, OpenPort> = host.openPorts.associateBy { it.port }
    val f: Map<String, String> = host.facts

    fun has(port: Int) = port in open
    fun banner(port: Int) = open[port]?.banner
    fun fact(ns: String, port: Int, name: String): String? = f["$ns.$port.$name"]

    /** Ports that have facts in a namespace, e.g. "tls" -> ports with tls.<port>.* facts. */
    fun ports(ns: String): List<Int> = f.keys.asSequence()
        .filter { it.startsWith("$ns.") }
        .mapNotNull { it.split('.').getOrNull(1)?.toIntOrNull() }
        .distinct().sorted().toList()

    fun isHttp(p: OpenPort) = "http" in p.service || f.containsKey("http.${p.port}.status")
    fun isTls(port: Int) = f.containsKey("tls.$port.proto") || open[port]?.banner?.startsWith("TLS:") == true
}

data class Hit(
    val port: Int? = null,
    val evidence: String? = null,
    val detail: String? = null,
    val severity: Severity? = null,
    val confirmed: Boolean = true,
    val title: String? = null,
    val idSuffix: String? = null,
    val cvss: Double? = null,
    val solution: String? = null,
)

class Plugin(
    val id: String,
    val family: Family,
    val severity: Severity,
    val title: String,
    val synopsis: String,
    val solution: String,
    val seeAlso: List<String> = emptyList(),
    val cves: List<String> = emptyList(),
    val cvss: Double? = null,
    /** 0..1, how easy this is to abuse once found (used like EPSS in the priority score). */
    val exploitability: Double = 0.0,
    val check: (Ctx) -> List<Hit>,
)

object Plugins {
    /** Bump when checks change, so saved scans are re-evaluated ("live results"). */
    const val VERSION = 2

    private const val NVD = "https://nvd.nist.gov/vuln/detail/"

    private fun portRule(
        id: String, family: Family, sev: Severity, ports: List<Int>, title: String, synopsis: String, solution: String,
        cvss: Double? = null, exploit: Double = 0.0, seeAlso: List<String> = emptyList(),
        skip: (Ctx, Int) -> Boolean = { _, _ -> false },
    ) = Plugin(id, family, sev, title, synopsis, solution, seeAlso, cvss = cvss, exploitability = exploit) { c ->
        ports.filter { c.has(it) && !skip(c, it) }.map { p -> Hit(p, evidence = c.banner(p)?.take(140)) }
    }

    private fun hasFact(c: Ctx, ns: String, port: Int, name: String, value: String) = c.fact(ns, port, name) == value

    val ALL: List<Plugin> by lazy { remote + windows + ssh + tls + web + databases + containers + iot + services + unsupported + local + GearPlugins.ALL }

    private val GEAR_TYPES = setOf(DeviceType.ROUTER, DeviceType.FIREWALL, DeviceType.SWITCH, DeviceType.ACCESS_POINT)

    fun byId(id: String): Plugin? = ALL.firstOrNull { it.id == id || id.startsWith(it.id + "-") }

    // ================================================================== remote access
    private val remote = listOf(
        portRule("IS-TELNET", Family.REMOTE_ACCESS, Severity.HIGH, listOf(23, 2323), "Telnet server exposed",
            "Telnet sends logins and commands in cleartext. Devices with Telnet open are a common botnet target (Mirai).",
            "Disable Telnet and use SSH. On IoT devices, update the firmware or block port 23.", cvss = 7.5, exploit = 0.5),
        portRule("IS-RDP", Family.REMOTE_ACCESS, Severity.MEDIUM, listOf(3389), "Remote Desktop (RDP) exposed",
            "Remote Desktop is reachable from the network and is a frequent brute-force and exploit target.",
            "Limit RDP to admin hosts with the firewall or a VPN, require Network Level Authentication and keep Windows patched.",
            cvss = 5.0, seeAlso = listOf(NVD + "CVE-2019-0708")),
        Plugin("IS-RDP-NLA", Family.REMOTE_ACCESS, Severity.MEDIUM, "RDP does not require Network Level Authentication",
            "The server accepts RDP sessions without NLA, so anyone can reach the Windows login screen and pre-authentication bugs are exposed.",
            "Enable 'Require user authentication for remote connections by using Network Level Authentication' in System Properties or Group Policy.",
            cvss = 5.1) { c -> c.ports("rdp").filter { c.fact("rdp", it, "nla") == "optional" }.map { Hit(it) } },
        Plugin("IS-RDP-STDSEC", Family.REMOTE_ACCESS, Severity.MEDIUM, "RDP allows Standard RDP Security",
            "The server accepts the legacy RDP encryption layer instead of TLS, which can be intercepted by a man in the middle.",
            "Set the RDP security layer to SSL/TLS (or Negotiate with NLA) in Group Policy.",
            cvss = 5.1) { c -> c.ports("rdp").filter { c.fact("rdp", it, "stdsec") == "true" }.map { Hit(it) } },
        Plugin("IS-VNC-NOAUTH", Family.REMOTE_ACCESS, Severity.CRITICAL, "VNC server without authentication",
            "The VNC server offers the 'None' security type: anyone on the network can view and control the screen.",
            "Set a VNC password or disable the VNC server.", cvss = 10.0, exploitability = 1.0,
        ) { c -> c.ports("vnc").filter { c.fact("vnc", it, "auth") == "none" }.map { Hit(it, evidence = c.fact("vnc", it, "types")) } },
        portRule("IS-VNC", Family.REMOTE_ACCESS, Severity.HIGH, listOf(5800, 5900, 5901, 5902), "VNC server exposed",
            "VNC gives full remote control and its password scheme is weak (8 characters, DES); traffic is usually unencrypted.",
            "Restrict VNC to trusted hosts, tunnel it over SSH or a VPN, and use a strong password.",
            cvss = 7.5, skip = { c, p -> c.fact("vnc", p, "auth") == "none" }),
        portRule("IS-ADB", Family.REMOTE_ACCESS, Severity.CRITICAL, listOf(5555), "Android Debug Bridge over network",
            "ADB over TCP lets any host that is allowed to connect run shell commands and install apps on the device.",
            "Turn off 'Wireless debugging' / ADB over network in Developer options, or block port 5555.",
            cvss = 9.8, exploit = 0.9, seeAlso = listOf("https://developer.android.com/tools/adb")),
        portRule("IS-RSH", Family.REMOTE_ACCESS, Severity.HIGH, listOf(512, 513, 514), "Legacy r-services (rexec / rlogin / rsh)",
            "These services trust host names and send credentials in cleartext.",
            "Disable the r-services and use SSH.", cvss = 7.5, exploit = 0.5),
        portRule("IS-WINRM", Family.REMOTE_ACCESS, Severity.MEDIUM, listOf(5985), "WinRM over HTTP reachable",
            "Windows Remote Management (remote PowerShell) is reachable; it is a common lateral-movement path.",
            "Limit WinRM to management hosts with the firewall, or disable it when unused.", cvss = 5.0),
        portRule("IS-ANYDESK", Family.REMOTE_ACCESS, Severity.LOW, listOf(7070), "Remote-access port 7070 (often AnyDesk)",
            "AnyDesk direct connections are reachable from the network.",
            "Disable direct connections or protect unattended access with a strong password and 2FA."),
        portRule("IS-TEAMVIEWER", Family.REMOTE_ACCESS, Severity.LOW, listOf(5938), "TeamViewer service reachable",
            "TeamViewer accepts LAN connections on this host.",
            "Disable incoming LAN connections in TeamViewer if not needed and enable two-factor authentication."),
        portRule("IS-X11", Family.REMOTE_ACCESS, Severity.MEDIUM, listOf(6000, 6001), "X11 display server reachable",
            "An open X11 server may allow screen capture and keystroke injection if access control is off.",
            "Start the X server with -nolisten tcp or block ports 6000-6063.", cvss = 6.5),
    )

    // ================================================================== Windows & SMB
    private val windows = listOf(
        portRule("IS-SMB-EXPOSED", Family.WINDOWS, Severity.MEDIUM, listOf(445), "SMB file sharing exposed",
            "SMB is the most attacked service on internal networks (worms such as WannaCry spread over it).",
            "Allow SMB only from hosts that need it, disable SMBv1 and keep Windows patched.", cvss = 5.0,
            seeAlso = listOf("https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010")),
        Plugin("IS-SMB-V1", Family.WINDOWS, Severity.MEDIUM, "SMBv1 enabled",
            "The server accepts the SMB version 1 protocol, the attack surface of EternalBlue (MS17-010) and WannaCry. SMBv1 is deprecated.",
            "Disable SMBv1: on Windows run 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'; on Samba set 'server min protocol = SMB2'.",
            seeAlso = listOf("https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"),
            cvss = 5.9, exploitability = 0.3,
        ) { c -> if (c.f["smb.v1"] == "true") listOf(Hit(445, evidence = c.f["smb.v1.dialect"])) else emptyList() },
        Plugin("IS-SMB-SIGNING", Family.WINDOWS, Severity.MEDIUM, "SMB signing not required",
            "The server does not require message signing, which allows NTLM relay and man-in-the-middle attacks against SMB.",
            "Require SMB signing: Group Policy 'Microsoft network server: Digitally sign communications (always)'; on Samba 'server signing = mandatory'.",
            seeAlso = listOf("https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview"), cvss = 5.3,
        ) { c ->
            val s = c.f["smb.signing"] ?: return@Plugin emptyList()
            if (s != "required") listOf(Hit(445, evidence = "Signing $s, dialect ${c.f["smb.dialect"] ?: "?"}")) else emptyList()
        },
        portRule("IS-NETBIOS", Family.WINDOWS, Severity.LOW, listOf(139), "NetBIOS session service",
            "Legacy SMB transport; it reveals host and share names to the network.",
            "Disable NetBIOS over TCP/IP in the adapter's WINS settings if no legacy clients need it."),
        portRule("IS-MSRPC", Family.WINDOWS, Severity.LOW, listOf(135), "MS-RPC endpoint mapper reachable",
            "Windows RPC is reachable from the network; it is used for remote management and lateral movement.",
            "Limit RPC to management hosts with Windows Firewall."),
        portRule("IS-WSD", Family.WINDOWS, Severity.LOW, listOf(5357), "WSDAPI (network discovery) exposed",
            "Windows Web Services for Devices answers on the network.",
            "Turn off network discovery on networks you don't trust (set the network to Public)."),
        portRule("IS-HYPERV", Family.WINDOWS, Severity.MEDIUM, listOf(2179), "Hyper-V VM console (vmrdp) reachable",
            "VMConnect access to virtual machine consoles is reachable from the network.",
            "Restrict port 2179 to admin hosts with the firewall.", cvss = 5.0),
    )

    // ================================================================== SSH
    private val WEAK_CIPHERS = setOf("arcfour", "arcfour128", "arcfour256", "none", "des-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc")
    private val WEAK_MACS = setOf("hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
        "hmac-sha1-96-etm@openssh.com", "umac-32@openssh.com", "hmac-ripemd160", "hmac-ripemd160@openssh.com")
    private val WEAK_KEX = setOf("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1",
        "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==", "rsa1024-sha1")

    private fun list(c: Ctx, p: Int, name: String) = c.fact("ssh", p, name)?.split(',')?.filter { it.isNotBlank() }.orEmpty()

    private val ssh = listOf(
        Plugin("IS-SSH-TERRAPIN", Family.SSH, Severity.MEDIUM, "SSH Terrapin prefix truncation (CVE-2023-48795)",
            "The server supports ChaCha20-Poly1305 or CBC with encrypt-then-MAC and does not offer strict key exchange, so an attacker in the middle can silently drop messages at the start of the session.",
            "Update the SSH server (OpenSSH 9.6+ adds strict key exchange) or disable chacha20-poly1305@openssh.com and *-etm MACs.",
            seeAlso = listOf("https://terrapin-attack.com", NVD + "CVE-2023-48795"), cves = listOf("CVE-2023-48795"), cvss = 5.9,
        ) { c ->
            c.ports("ssh").mapNotNull { p ->
                val kex = list(c, p, "kex"); if (kex.isEmpty()) return@mapNotNull null
                val enc = list(c, p, "enc"); val mac = list(c, p, "mac")
                val chacha = "chacha20-poly1305@openssh.com" in enc
                val cbcEtm = enc.any { it.endsWith("-cbc") } && mac.any { it.endsWith("-etm@openssh.com") }
                if ((chacha || cbcEtm) && "kex-strict-s-v00@openssh.com" !in kex)
                    Hit(p, evidence = if (chacha) "chacha20-poly1305@openssh.com without kex-strict" else "CBC + EtM without kex-strict")
                else null
            }
        },
        Plugin("IS-SSH-WEAKCIPHER", Family.SSH, Severity.MEDIUM, "SSH weak ciphers enabled",
            "The server offers RC4, DES, 3DES, Blowfish, CAST or no encryption.",
            "Remove weak ciphers from the server's Ciphers setting; keep aes*-gcm, aes*-ctr and chacha20-poly1305.",
            seeAlso = listOf("https://datatracker.ietf.org/doc/html/rfc8758"), cvss = 4.3,
        ) { c -> c.ports("ssh").mapNotNull { p -> list(c, p, "enc").filter { it in WEAK_CIPHERS }.takeIf { it.isNotEmpty() }?.let { Hit(p, evidence = it.joinToString(", ")) } } },
        Plugin("IS-SSH-CBC", Family.SSH, Severity.LOW, "SSH CBC-mode ciphers enabled",
            "CBC ciphers in SSH are vulnerable to plaintext-recovery attacks.",
            "Disable *-cbc ciphers and use CTR or GCM modes.", cvss = 2.6,
        ) { c -> c.ports("ssh").mapNotNull { p -> list(c, p, "enc").filter { it.endsWith("-cbc") || it.endsWith("-cbc@lysator.liu.se") }.takeIf { it.isNotEmpty() }?.let { Hit(p, evidence = it.joinToString(", ")) } } },
        Plugin("IS-SSH-WEAKMAC", Family.SSH, Severity.LOW, "SSH weak MAC algorithms enabled",
            "The server offers MD5-based or truncated 96-bit MACs.",
            "Remove weak MACs; use hmac-sha2-256/512 (preferably the -etm@openssh.com variants).", cvss = 2.6,
        ) { c -> c.ports("ssh").mapNotNull { p -> list(c, p, "mac").filter { it in WEAK_MACS }.takeIf { it.isNotEmpty() }?.let { Hit(p, evidence = it.joinToString(", ")) } } },
        Plugin("IS-SSH-WEAKKEX", Family.SSH, Severity.LOW, "SSH weak key exchange algorithms enabled",
            "The server offers SHA-1 or 1024-bit Diffie-Hellman key exchange.",
            "Remove the listed algorithms from KexAlgorithms; prefer curve25519-sha256 and diffie-hellman-group16/18-sha512.",
            seeAlso = listOf("https://datatracker.ietf.org/doc/html/rfc9142"), cvss = 3.7,
        ) { c -> c.ports("ssh").mapNotNull { p -> list(c, p, "kex").filter { it in WEAK_KEX }.takeIf { it.isNotEmpty() }?.let { Hit(p, evidence = it.joinToString(", ")) } } },
        Plugin("IS-SSH-V1", Family.SSH, Severity.MEDIUM, "SSH protocol version 1 supported",
            "The server still speaks SSH-1, which has known cryptographic weaknesses.",
            "Disable protocol 1 (Protocol 2 in sshd_config) or upgrade the SSH server.", cvss = 5.9,
        ) { c -> c.host.openPorts.filter { it.banner?.let { b -> b.startsWith("SSH-1.") } == true }.map { Hit(it.port, evidence = it.banner?.take(60)) } },
    )

    // ================================================================== TLS
    private val tls = listOf(
        Plugin("IS-TLS-EXPIRED", Family.TLS, Severity.MEDIUM, "TLS certificate expired",
            "The server's certificate has expired, so clients cannot trust it and users learn to click through warnings.",
            "Renew the certificate.", cvss = 5.3,
        ) { c -> c.ports("tls").mapNotNull { p -> c.fact("tls", p, "notAfter")?.toLongOrNull()?.takeIf { it < c.now }?.let { Hit(p, evidence = "Expired ${day(it)}") } } },
        Plugin("IS-TLS-EXPIRING", Family.TLS, Severity.INFO, "TLS certificate expires within 30 days",
            "The certificate will expire soon.", "Renew the certificate before it expires.",
        ) { c -> c.ports("tls").mapNotNull { p -> c.fact("tls", p, "notAfter")?.toLongOrNull()?.takeIf { it >= c.now && it < c.now + 30L * 86_400_000 }?.let { Hit(p, evidence = "Expires ${day(it)}") } } },
        Plugin("IS-TLS-SELFSIGNED", Family.TLS, Severity.MEDIUM, "Self-signed TLS certificate",
            "Clients can't verify the server, so an attacker on the network can impersonate it.",
            "Use a certificate from a trusted or internal CA and distribute the CA to clients.", cvss = 6.5,
        ) { c -> c.ports("tls").filter { c.fact("tls", it, "selfSigned") == "true" }.map { Hit(it, evidence = c.fact("tls", it, "subject")) } },
        Plugin("IS-TLS-UNTRUSTED", Family.TLS, Severity.MEDIUM, "TLS certificate cannot be trusted",
            "The certificate chain does not lead to a CA trusted by this phone.",
            "Use a certificate issued by a trusted CA, or install your internal CA on clients.", cvss = 6.5,
        ) { c -> c.ports("tls").filter { c.fact("tls", it, "trusted") == "false" && c.fact("tls", it, "selfSigned") != "true" }.map { Hit(it, evidence = c.fact("tls", it, "issuer")) } },
        Plugin("IS-TLS-SHA1", Family.TLS, Severity.MEDIUM, "TLS certificate signed with a weak hash",
            "The certificate uses an MD5 or SHA-1 signature, which can be forged.",
            "Reissue the certificate with SHA-256 or better.", cvss = 5.3,
        ) { c -> c.ports("tls").mapNotNull { p -> c.fact("tls", p, "sigAlg")?.takeIf { Regex("(?i)md5|sha1(?!\\d)").containsMatchIn(it) && c.fact("tls", p, "selfSigned") != "true" }?.let { Hit(p, evidence = it) } } },
        Plugin("IS-TLS-WEAKKEY", Family.TLS, Severity.LOW, "TLS certificate uses a short RSA key",
            "The RSA key is shorter than 2048 bits.", "Reissue the certificate with an RSA key of at least 2048 bits or an EC key.", cvss = 3.7,
        ) { c -> c.ports("tls").mapNotNull { p -> c.fact("tls", p, "keyBits")?.toIntOrNull()?.takeIf { c.fact("tls", p, "keyAlg") == "RSA" && it < 2048 }?.let { Hit(p, evidence = "RSA $it bits") } } },
        Plugin("IS-TLS-V10", Family.TLS, Severity.MEDIUM, "TLS 1.0 supported",
            "TLS 1.0 is deprecated (RFC 8996) and lacks modern cipher suites.",
            "Disable TLS 1.0 and keep TLS 1.2 and 1.3.", seeAlso = listOf("https://datatracker.ietf.org/doc/html/rfc8996"), cvss = 6.5,
        ) { c -> c.ports("tls").filter { c.fact("tls", it, "TLSv1") == "yes" }.map { Hit(it) } },
        Plugin("IS-TLS-V11", Family.TLS, Severity.MEDIUM, "TLS 1.1 supported",
            "TLS 1.1 is deprecated (RFC 8996).",
            "Disable TLS 1.1 and keep TLS 1.2 and 1.3.", seeAlso = listOf("https://datatracker.ietf.org/doc/html/rfc8996"), cvss = 6.5,
        ) { c -> c.ports("tls").filter { c.fact("tls", it, "TLSv1.1") == "yes" }.map { Hit(it) } },
        Plugin("IS-TLS-LEGACY", Family.TLS, Severity.MEDIUM, "Legacy TLS version negotiated",
            "The server picked TLS 1.0 or 1.1 even though the phone offered TLS 1.2+.",
            "Enable TLS 1.2 and 1.3 on the server.", cvss = 6.5,
        ) { c ->
            c.host.openPorts.mapNotNull { p ->
                val proto = c.fact("tls", p.port, "proto") ?: p.banner?.takeIf { it.startsWith("TLS:") }?.substringAfter("TLS: ")?.substringBefore(' ')
                if (proto == "TLSv1" || proto == "TLSv1.1") Hit(p.port, evidence = proto) else null
            }
        },
    )

    // ================================================================== web
    private fun loginOverHttp(c: Ctx, p: OpenPort): Boolean {
        if (c.isTls(p.port) || "https" in p.service) return false
        if (c.fact("http", p.port, "loginForm") == "true") return true
        val b = p.banner ?: return false
        return ("http" in p.service) && Regex("(?i)title:.*(login|log in|sign in|admin|router|password)").containsMatchIn(b)
    }

    private val web = listOf(
        Plugin("IS-WEB-LOGIN-HTTP", Family.WEB, Severity.LOW, "Login page served over plain HTTP",
            "Credentials typed into this page cross the network unencrypted.",
            "Serve the login over HTTPS and redirect HTTP to HTTPS.", cvss = 2.6,
        ) { c -> c.host.openPorts.filter { loginOverHttp(c, it) }.map { Hit(it.port, evidence = it.banner?.substringAfter("Title: ", "")?.take(60)?.ifEmpty { null }) } },
        Plugin("IS-WEB-BASIC", Family.WEB, Severity.LOW, "HTTP Basic authentication without TLS",
            "The server asks for a password with Basic authentication over cleartext HTTP; the password is only Base64-encoded.",
            "Use HTTPS for any page that asks for credentials.", cvss = 2.6,
        ) { c -> c.ports("http").filter { c.fact("http", it, "basicAuth") == "true" }.map { Hit(it, evidence = c.fact("http", it, "realm")) } },
        Plugin("IS-WEB-HEADERS", Family.WEB, Severity.LOW, "Missing HTTP security headers",
            "The web server does not send recommended security headers (clickjacking, MIME sniffing and HTTPS enforcement protections).",
            "Add the listed headers, e.g. Strict-Transport-Security (HTTPS only), Content-Security-Policy with frame-ancestors, X-Frame-Options and X-Content-Type-Options: nosniff.",
            seeAlso = listOf("https://owasp.org/www-project-secure-headers/"), cvss = 2.6,
        ) { c -> c.ports("http").mapNotNull { p -> c.fact("http", p, "missing")?.takeIf { it.isNotBlank() }?.let { Hit(p, evidence = it) } } },
        Plugin("IS-WEB-COOKIES", Family.WEB, Severity.LOW, "Cookies without Secure / HttpOnly flags",
            "Session cookies missing HttpOnly can be read by scripts; on HTTPS, cookies missing Secure can leak over HTTP.",
            "Set the HttpOnly flag, the Secure flag on HTTPS, and SameSite on session cookies.", cvss = 3.1,
        ) { c -> c.ports("http").mapNotNull { p -> c.fact("http", p, "badCookies")?.takeIf { it.isNotBlank() }?.let { Hit(p, evidence = it) } } },
        Plugin("IS-WEB-VERSION", Family.WEB, Severity.INFO, "Web server discloses its version",
            "The Server or X-Powered-By header names exact software versions, which helps attackers pick exploits.",
            "Hide version details (ServerTokens Prod, server_tokens off, expose_php Off).",
        ) { c -> c.ports("http").mapNotNull { p -> listOfNotNull(c.fact("http", p, "server"), c.fact("http", p, "powered")).filter { Regex("\\d+\\.\\d+").containsMatchIn(it) }.takeIf { it.isNotEmpty() }?.let { Hit(p, evidence = it.joinToString(" · ")) } } },
        Plugin("IS-WEB-LISTING", Family.WEB, Severity.MEDIUM, "Directory listing enabled",
            "The web server lists the files in a directory, exposing content that was never meant to be linked.",
            "Disable directory indexes (Options -Indexes, autoindex off) or add an index page.", cvss = 5.3,
        ) { c -> c.ports("http").filter { c.fact("http", it, "listing") == "true" }.map { Hit(it, evidence = "GET / returned a directory index") } },
        Plugin("IS-WEB-GIT", Family.WEB, Severity.HIGH, "Git repository exposed by the web server",
            "/.git/ is downloadable, so the site's source code and history (often with passwords or keys) can be reconstructed.",
            "Remove the .git directory from the web root or deny access to /.git.", cvss = 7.5, exploitability = 0.7,
        ) { c -> c.ports("http").filter { c.fact("http", it, "git") == "true" }.map { Hit(it, evidence = "GET /.git/HEAD returned a git ref") } },
        Plugin("IS-WEB-STATUS", Family.WEB, Severity.MEDIUM, "Apache server-status page exposed",
            "/server-status shows client addresses, requested URLs and server load to anyone.",
            "Restrict mod_status to localhost or admin addresses.", cvss = 5.3,
        ) { c -> c.ports("http").filter { c.fact("http", it, "serverStatus") == "true" }.map { Hit(it, evidence = "GET /server-status") } },
        Plugin("IS-WEB-PHPINFO", Family.WEB, Severity.MEDIUM, "phpinfo() page exposed",
            "A phpinfo page reveals PHP configuration, paths, modules and environment variables.",
            "Delete the phpinfo file from the web server.", cvss = 5.3,
        ) { c -> c.ports("http").filter { c.fact("http", it, "phpinfo") == "true" }.map { Hit(it, evidence = "GET /phpinfo.php") } },
        Plugin("IS-WEB-TRACE", Family.WEB, Severity.MEDIUM, "HTTP TRACE method allowed",
            "TRACE echoes requests back, which can expose cookies and auth headers (cross-site tracing).",
            "Disable TRACE (TraceEnable off in Apache).", seeAlso = listOf("https://owasp.org/www-community/attacks/Cross_Site_Tracing"), cvss = 5.3,
        ) { c -> c.ports("http").filter { c.fact("http", it, "methods")?.split(',')?.contains("TRACE") == true }.map { Hit(it, evidence = c.fact("http", it, "methods")) } },
        Plugin("IS-WEB-METHODS", Family.WEB, Severity.LOW, "Write methods advertised (PUT / DELETE / WebDAV)",
            "The server advertises methods that can change files on the server.",
            "Disable methods that are not needed, or require authentication for them.",
        ) { c ->
            c.ports("http").mapNotNull { p ->
                val m = c.fact("http", p, "methods")?.split(',').orEmpty().filter { it in setOf("PUT", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "MOVE", "COPY") }
                if (m.isNotEmpty()) Hit(p, evidence = m.joinToString(", ")) else null
            }
        },
        Plugin("IS-WEB-DEFAULT", Family.WEB, Severity.INFO, "Default web server page",
            "The server shows its out-of-the-box welcome page, which suggests an unused or unmanaged install.",
            "Remove the default site or the web server if it is not used.",
        ) { c -> c.ports("http").mapNotNull { p -> c.fact("http", p, "default")?.let { Hit(p, evidence = it) } } },
        Plugin("IS-ROUTER-HTTP", Family.WEB, Severity.LOW, "Admin page over HTTP only",
            "The web interface of this router, firewall, switch or access point has no HTTPS, so the admin password crosses the network in cleartext.",
            "Turn on HTTPS management and turn plain HTTP off, or manage the device only from a wired admin network.", cvss = 2.6,
        ) { c ->
            val gear = c.host.isGateway || c.host.type in GEAR_TYPES || Gear.identify(c.host)?.kind in GEAR_TYPES
            if (gear && listOf(80, 8080, 8000).any { c.has(it) } && listOf(443, 8443, 4443, 4444, 9443, 10443).none { c.has(it) })
                listOf(Hit(listOf(80, 8080, 8000).first { c.has(it) }))
            else emptyList()
        },
    )

    // ================================================================== databases & caches
    private val databases = listOf(
        Plugin("IS-REDIS-NOAUTH", Family.DATABASES, Severity.CRITICAL, "Redis without authentication",
            "Redis answered commands without a password. Anyone on the network can read and change all data, and often run code on the host.",
            "Set requirepass (or ACL users), bind Redis to localhost and enable protected-mode.",
            seeAlso = listOf("https://redis.io/docs/latest/operate/oss_and_stack/management/security/"), cvss = 9.8, exploitability = 1.0,
        ) { c -> c.ports("redis").filter { c.fact("redis", it, "auth") == "none" }.map { Hit(it, evidence = c.fact("redis", it, "version")?.let { v -> "redis_version:$v" }) } },
        portRule("IS-REDIS", Family.DATABASES, Severity.HIGH, listOf(6379), "Redis reachable",
            "Redis is reachable from the network; authentication could not be confirmed.",
            "Bind Redis to localhost or require a password.", cvss = 7.5,
            skip = { c, p -> c.fact("redis", p, "auth") in setOf("none", "required", "protected") }),
        Plugin("IS-REDIS-AUTH", Family.DATABASES, Severity.LOW, "Redis reachable (password required)",
            "Redis requires a password but is reachable from the whole network, so it can be brute-forced.",
            "Bind Redis to localhost or limit it with the firewall.",
        ) { c -> c.ports("redis").filter { c.fact("redis", it, "auth") == "required" }.map { Hit(it) } },
        Plugin("IS-ES-NOAUTH", Family.DATABASES, Severity.HIGH, "Elasticsearch without authentication",
            "The Elasticsearch REST API answered without credentials; all indexed data can be read or deleted.",
            "Enable Elasticsearch security (xpack.security.enabled) and do not expose port 9200.",
            seeAlso = listOf("https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"), cvss = 7.5, exploitability = 1.0,
        ) { c -> c.ports("es").filter { c.fact("es", it, "auth") == "none" }.map { Hit(it, evidence = c.fact("es", it, "cluster")) } },
        portRule("IS-ES", Family.DATABASES, Severity.MEDIUM, listOf(9200), "Elasticsearch reachable",
            "The Elasticsearch REST port is reachable.", "Enable authentication and restrict port 9200.", cvss = 5.3,
            skip = { c, p -> c.fact("es", p, "auth") == "none" }),
        Plugin("IS-MEMCACHED", Family.DATABASES, Severity.HIGH, "Memcached without authentication",
            "Memcached answered without authentication: cached data can be read or changed, and UDP can be abused for DDoS amplification.",
            "Bind memcached to localhost (-l 127.0.0.1), disable UDP (-U 0) and restrict port 11211.",
            seeAlso = listOf(NVD + "CVE-2018-1000115"), cvss = 7.5, exploitability = 0.8,
        ) { c ->
            listOf(11211).filter { c.has(it) }.map { p -> Hit(p, evidence = c.fact("memcached", p, "version")?.let { "memcached $it" }, confirmed = c.fact("memcached", p, "version") != null) }
        },
        portRule("IS-MONGODB", Family.DATABASES, Severity.HIGH, listOf(27017, 27018), "MongoDB reachable",
            "MongoDB is reachable from the network; older or misconfigured installs allow access without a password.",
            "Enable authorization in mongod.conf, bind to localhost or a private interface, and restrict the port.",
            seeAlso = listOf("https://www.mongodb.com/docs/manual/administration/security-checklist/"), cvss = 7.5),
        portRule("IS-MYSQL", Family.DATABASES, Severity.MEDIUM, listOf(3306), "MySQL / MariaDB reachable",
            "The database accepts connections from the network.", "Bind the database to localhost or restrict port 3306 with the firewall.", cvss = 5.3),
        portRule("IS-POSTGRES", Family.DATABASES, Severity.MEDIUM, listOf(5432), "PostgreSQL reachable",
            "The database accepts connections from the network.", "Restrict listen_addresses and pg_hba.conf, or block port 5432.", cvss = 5.3),
        portRule("IS-MSSQL", Family.DATABASES, Severity.MEDIUM, listOf(1433), "Microsoft SQL Server reachable",
            "SQL Server is reachable; the 'sa' account is a common brute-force target.", "Restrict port 1433 and use Windows authentication.", cvss = 5.3),
        portRule("IS-ORACLE", Family.DATABASES, Severity.MEDIUM, listOf(1521), "Oracle TNS listener reachable",
            "The Oracle listener is reachable from the network.", "Restrict port 1521 and set a listener password / valid node checking.", cvss = 5.3),
        portRule("IS-COUCHDB", Family.DATABASES, Severity.MEDIUM, listOf(5984), "CouchDB reachable",
            "The CouchDB HTTP API is reachable.", "Require authentication and restrict port 5984.", cvss = 5.3),
    )

    // ================================================================== containers
    private val containers = listOf(
        Plugin("IS-DOCKER", Family.CONTAINERS, Severity.CRITICAL, "Docker API without TLS",
            "The Docker Engine API is reachable without TLS or authentication. Anyone on the network can start a privileged container and take over the host.",
            "Do not expose the Docker socket over TCP; if remote access is needed use TLS client certificates (port 2376) or SSH.",
            seeAlso = listOf("https://docs.docker.com/engine/security/protect-access/"), cvss = 10.0, exploitability = 1.0,
        ) { c -> listOf(2375).filter { c.has(it) }.map { p -> Hit(p, evidence = c.fact("docker", p, "version")?.let { "Docker $it, API answered /version" }, confirmed = c.fact("docker", p, "version") != null) } },
        portRule("IS-KUBELET", Family.CONTAINERS, Severity.MEDIUM, listOf(10250), "Kubernetes kubelet API reachable",
            "The kubelet API is reachable; with anonymous auth enabled it allows running commands in pods.",
            "Set --anonymous-auth=false and --authorization-mode=Webhook, and restrict port 10250.", cvss = 6.5),
        portRule("IS-ETCD", Family.CONTAINERS, Severity.HIGH, listOf(2379), "etcd client API reachable",
            "etcd stores cluster secrets; without client certificate auth it can be read by anyone.",
            "Require client TLS certificates and restrict port 2379.", cvss = 7.5),
    )

    // ================================================================== IoT & embedded
    private val iot = listOf(
        portRule("IS-TR069", Family.IOT, Severity.HIGH, listOf(7547), "TR-069 (CWMP) management port exposed",
            "ISP remote-management service; exposed TR-069 stacks were mass-exploited (Mirai, 2016).",
            "Ask the ISP to restrict TR-069, or update the router firmware.", cvss = 7.5),
        Plugin("IS-UPNP", Family.IOT, Severity.LOW, "UPnP enabled",
            "UPnP lets devices on the network open ports on the router automatically, and old UPnP stacks have remote bugs.",
            "Disable UPnP on the router if you don't need it.",
        ) { c -> if (c.host.extra["UPnP"] != null || c.host.extra["UPnP server"] != null) listOf(Hit(null, evidence = c.host.extra["UPnP server"] ?: c.host.extra["UPnP"])) else emptyList() },
        portRule("IS-DAHUA", Family.IOT, Severity.HIGH, listOf(37777), "Dahua DVR / camera service",
            "Dahua's proprietary service has a history of authentication-bypass CVEs.", "Update the firmware and do not expose port 37777.", cvss = 7.5),
        portRule("IS-XMEYE", Family.IOT, Severity.HIGH, listOf(34567), "XMEye / Xiongmai DVR service",
            "Xiongmai NetSurveillance devices on port 34567 have hard-coded accounts and were used by Mirai.",
            "Update or replace the device and block port 34567.", cvss = 7.5),
        portRule("IS-RTSP", Family.IOT, Severity.LOW, listOf(554, 8554), "RTSP video stream",
            "A camera stream is available on the network.", "Make sure the stream requires a password."),
        portRule("IS-JETDIRECT", Family.IOT, Severity.LOW, listOf(9100), "Raw printing (JetDirect) open",
            "The printer accepts print jobs and PJL commands without authentication.", "Restrict port 9100 to print servers."),
        portRule("IS-MQTT", Family.IOT, Severity.MEDIUM, listOf(1883), "MQTT without TLS",
            "IoT message broker without encryption; anonymous access exposes device data and control.",
            "Disable anonymous access and use MQTT over TLS (port 8883).", cvss = 5.3),
        portRule("IS-MODBUS", Family.IOT, Severity.HIGH, listOf(502), "Modbus/TCP exposed",
            "Industrial control protocol with no authentication; any host can read and write registers.",
            "Isolate Modbus devices on a separate network.", cvss = 7.5),
        portRule("IS-IPMI", Family.IOT, Severity.HIGH, listOf(623), "IPMI exposed",
            "IPMI 2.0 leaks password hashes to unauthenticated clients (RAKP).",
            "Put BMC interfaces on an isolated management network.",
            seeAlso = listOf("https://www.cisa.gov/news-events/alerts/2013/07/26/risks-using-intelligent-platform-management-interface-ipmi"), cvss = 7.5),
        Plugin("IS-BOA", Family.IOT, Severity.HIGH, "Boa web server (abandoned)",
            "Boa has been unmaintained since 2005 and is common in cameras and routers with known remote bugs.",
            "Update the device firmware or replace the device.", cvss = 7.5,
        ) { c -> c.host.openPorts.filter { it.banner?.contains("Boa/0.9") == true }.map { Hit(it.port, evidence = it.banner?.take(80)) } },
    )

    // ================================================================== network services
    private val services = listOf(
        portRule("IS-FTP", Family.SERVICES, Severity.MEDIUM, listOf(21), "FTP server exposed",
            "FTP sends credentials and files in cleartext.", "Use SFTP or FTPS instead.", cvss = 5.3),
        Plugin("IS-FTP-ANON", Family.SERVICES, Severity.HIGH, "FTP may allow anonymous login",
            "The FTP banner mentions anonymous access.", "Disable anonymous FTP unless it is intended for public files.", cvss = 7.5,
        ) { c -> c.host.openPorts.filter { Regex("(?i)^220.*(anonymous|anon)").containsMatchIn(it.banner ?: "") }.map { Hit(it.port, evidence = it.banner?.take(80), confirmed = false) } },
        Plugin("IS-SNMP-PUBLIC", Family.SERVICES, Severity.HIGH, "SNMP community 'public' readable",
            "Device details (interfaces, routes, sometimes ARP tables and config) can be read with the default community string.",
            "Change the community string, use SNMPv3 with authentication, or disable SNMP.",
            seeAlso = listOf("https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse"), cvss = 7.5, exploitability = 0.6,
        ) { c -> if (c.host.extra["SNMP"] != null) listOf(Hit(161, evidence = c.host.extra["sysDescr"]?.take(100))) else emptyList() },
        portRule("IS-NFS", Family.SERVICES, Severity.MEDIUM, listOf(2049), "NFS reachable",
            "NFS exports may be mountable by any host.", "Restrict exports to specific hosts and use root_squash.", cvss = 5.3),
        portRule("IS-RSYNC", Family.SERVICES, Severity.MEDIUM, listOf(873), "rsync daemon reachable",
            "rsync modules may be readable or writable without authentication.", "Require auth users / secrets for every module or restrict port 873.", cvss = 5.3),
        portRule("IS-TFTP", Family.SERVICES, Severity.MEDIUM, listOf(69), "TFTP reachable",
            "TFTP has no authentication and often serves device configurations.", "Disable TFTP when not provisioning devices.", cvss = 5.3),
    )

    // ================================================================== unsupported software
    private val unsupported = listOf(
        Plugin("IS-EOL", Family.UNSUPPORTED, Severity.CRITICAL, "Unsupported software version",
            "This release no longer receives security fixes from its vendor, so new vulnerabilities will stay unpatched.",
            "Upgrade to a supported release.", cvss = 10.0,
        ) { c ->
            c.products.mapNotNull { s ->
                val eol = Lifecycle.softwareEol(s.product.id, s.product.version, c.now) ?: return@mapNotNull null
                Hit(s.port, evidence = s.source.take(100), title = "Unsupported ${s.product.name} ${s.product.version}",
                    detail = "${s.product.name} ${s.product.version} reached end of support on $eol." +
                        if (s.product.distro) " A Linux distribution may still ship backported fixes for its own package." else "",
                    idSuffix = s.product.id, confirmed = !s.product.distro)
            }.distinctBy { it.idSuffix + it.port }
        },
        Plugin("IS-WIN-EOL", Family.UNSUPPORTED, Severity.CRITICAL, "Unsupported Windows version",
            "This Windows build no longer receives security updates.",
            "Upgrade to a supported Windows release.",
            seeAlso = listOf("https://learn.microsoft.com/en-us/lifecycle/products/"), cvss = 10.0,
        ) { c ->
            val v = c.f["smb.osVersion"]?.split('.')?.mapNotNull { it.toIntOrNull() } ?: return@Plugin emptyList()
            if (v.size < 3) return@Plugin emptyList()
            val eol = Lifecycle.windowsEol(v[0], v[1], v[2], c.now) ?: return@Plugin emptyList()
            listOf(Hit(445, evidence = "SMB reports ${c.f["smb.osVersion"]}", title = "Unsupported Windows: ${eol.name}",
                detail = "End of support: ${eol.date}." + (eol.note?.let { " $it" } ?: ""), severity = eol.severity))
        },
    )

    // ================================================================== local (credentialed)
    private val local = listOf(
        Plugin("IS-LOCAL-EOL", Family.LOCAL, Severity.CRITICAL, "Unsupported operating system",
            "The installed OS release no longer receives security updates.", "Upgrade to a supported release.", cvss = 10.0,
        ) { c ->
            val id = c.f["cred.os.id"] ?: return@Plugin emptyList()
            val ver = c.f["cred.os.version"] ?: return@Plugin emptyList()
            val e = Lifecycle.linuxEol(id, ver, c.now) ?: return@Plugin emptyList()
            listOf(Hit(null, evidence = c.f["cred.os.pretty"], title = "Unsupported OS: ${e.name}", severity = e.severity,
                detail = "End of support: ${e.date}." + (e.note?.let { " $it" } ?: "")))
        },
        Plugin("IS-LOCAL-UPDATES", Family.LOCAL, Severity.HIGH, "Security updates pending",
            "The package manager lists security updates that are not installed.",
            "Install updates: 'sudo apt-get update && sudo apt-get upgrade' (Debian/Ubuntu) or 'sudo dnf upgrade --security' (RHEL/Fedora).",
            cvss = 7.5,
        ) { c ->
            val n = c.f["cred.updates.security"]?.toIntOrNull() ?: return@Plugin emptyList()
            if (n <= 0) emptyList()
            else listOf(Hit(null, evidence = c.f["cred.updates.list"], title = "$n security update${if (n > 1) "s" else ""} pending"))
        },
        Plugin("IS-LOCAL-ALLUPDATES", Family.LOCAL, Severity.LOW, "Package updates pending",
            "Non-security package updates are waiting to be installed.", "Install pending updates during maintenance.",
        ) { c ->
            val all = c.f["cred.updates.total"]?.toIntOrNull() ?: return@Plugin emptyList()
            val sec = c.f["cred.updates.security"]?.toIntOrNull() ?: 0
            if (all - sec > 0) listOf(Hit(null, evidence = "${all - sec} non-security updates")) else emptyList()
        },
        Plugin("IS-LOCAL-REBOOT", Family.LOCAL, Severity.LOW, "Reboot required",
            "Installed updates (often the kernel or libc) are not active until the system restarts.", "Reboot the system.",
        ) { c -> if (c.f["cred.rebootRequired"] == "true") listOf(Hit(null, evidence = c.f["cred.rebootPkgs"])) else emptyList() },
        Plugin("IS-LOCAL-XZ", Family.LOCAL, Severity.CRITICAL, "Backdoored xz / liblzma (CVE-2024-3094)",
            "xz-utils 5.6.0 and 5.6.1 contain a backdoor that can compromise sshd.",
            "Downgrade xz to 5.4.x (or the distro's '+really5.4' package) immediately and treat the host as possibly compromised.",
            seeAlso = listOf(NVD + "CVE-2024-3094"), cves = listOf("CVE-2024-3094"), cvss = 10.0, exploitability = 1.0,
        ) { c ->
            c.f.filterKeys { it in setOf("pkg.xz-utils", "pkg.xz", "pkg.liblzma5", "pkg.xz-libs") }.mapNotNull { (k, v) ->
                val real = v.substringAfter("really", v)
                if (Regex("(^|:)5\\.6\\.[01]([^0-9]|$)").containsMatchIn(real)) Hit(null, evidence = "${k.removePrefix("pkg.")} $v") else null
            }.take(1)
        },
        Plugin("IS-LOCAL-ROOTLOGIN", Family.LOCAL, Severity.MEDIUM, "SSH allows direct root login",
            "sshd_config sets PermitRootLogin yes, so the root password can be attacked directly.",
            "Set 'PermitRootLogin no' (or prohibit-password) and log in as a normal user.", cvss = 5.3,
        ) { c -> if (c.f["cred.sshd.permitrootlogin"]?.lowercase() == "yes") listOf(Hit(22, evidence = "PermitRootLogin yes")) else emptyList() },
        Plugin("IS-LOCAL-EMPTYPW", Family.LOCAL, Severity.HIGH, "SSH permits empty passwords",
            "sshd_config sets PermitEmptyPasswords yes.", "Set 'PermitEmptyPasswords no'.", cvss = 8.1,
        ) { c -> if (c.f["cred.sshd.permitemptypasswords"]?.lowercase() == "yes") listOf(Hit(22, evidence = "PermitEmptyPasswords yes")) else emptyList() },
        Plugin("IS-LOCAL-PASSAUTH", Family.LOCAL, Severity.INFO, "SSH password authentication enabled",
            "Password logins are allowed, so accounts can be brute-forced.",
            "Prefer key-based logins: set 'PasswordAuthentication no' once keys are in place.",
        ) { c -> if (c.f["cred.sshd.passwordauthentication"]?.lowercase() == "yes") listOf(Hit(22, evidence = "PasswordAuthentication yes")) else emptyList() },
    )

    private fun day(ms: Long) = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(java.util.Date(ms))
}
