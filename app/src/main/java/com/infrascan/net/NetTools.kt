package com.infrascan.net

import com.infrascan.vuln.ScanTemplate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** More console tools. Everything here is read-only: one connection, one request, or local maths. */
object NetTools {

    data class Target(val host: String, val port: Int, val tls: Boolean, val path: String)

    /** host, host:port, host/path, http(s)://host[:port]/path. */
    fun parseTarget(s0: String, defPort: Int, defTls: Boolean): Target? {
        var s = s0.trim()
        if (s.isEmpty()) return null
        var tls = defTls
        var port = defPort
        when {
            s.startsWith("https://", true) -> { tls = true; port = 443; s = s.substring(8) }
            s.startsWith("http://", true) -> { tls = false; port = 80; s = s.substring(7) }
        }
        val path = s.indexOf('/').let { if (it >= 0) s.substring(it) else "/" }
        val hostPort = s.substringBefore('/')
        val host: String
        if (hostPort.startsWith("[")) {
            host = hostPort.substringAfter('[').substringBefore(']')
            hostPort.substringAfter("]:", "").toIntOrNull()?.let { port = it }
        } else if (hostPort.count { it == ':' } == 1) {
            host = hostPort.substringBefore(':')
            port = hostPort.substringAfter(':').toIntOrNull() ?: return null
        } else host = hostPort
        if (host.isBlank() || port !in 1..65535) return null
        if (!s0.trim().startsWith("http", true) && port in setOf(443, 8443, 9443) && !defTls) tls = true
        return Target(host, port, tls, path)
    }

    // ---------------- banner ----------------

    fun banner(arg: String): Flow<String> = flow {
        val t = parseTarget(arg, 0, false)
        if (t == null || t.port == 0) { emit("usage: <ip>:<port>   e.g. 192.168.1.1:22"); return@flow }
        emit("Connecting to ${t.host}:${t.port} …")
        val t0 = System.currentTimeMillis()
        val b = Banner.grab(t.host, t.port, 3000)
        if (b == null) {
            emit("No banner: the port is closed or filtered, or the service waits for the client to speak first.")
        } else {
            emit("service   ${Banner.refineService(t.port, b)}")
            b.split(" | ").forEach { emit("          $it") }
        }
        emit("Done in ${System.currentTimeMillis() - t0} ms")
    }.flowOn(Dispatchers.IO)

    // ---------------- HTTP headers ----------------

    private val TITLE = Regex("(?is)<title[^>]*>(.*?)</title>")

    fun http(arg: String): Flow<String> = flow {
        val t = parseTarget(arg, 80, false)
        if (t == null) { emit("usage: <ip>[:port][/path]  or  http(s)://host/path"); return@flow }
        emit("${if (t.tls) "HTTPS" else "HTTP"} GET ${t.path}  →  ${t.host}:${t.port}")
        val t0 = System.currentTimeMillis()
        val r = Checks.request(t.host, t.port, t.tls, "GET", t.path, 5000, 32768)
        if (r == null) { emit("No HTTP reply (closed, filtered, or not HTTP${if (!t.tls) "; try https://" else ""})"); return@flow }
        emit("HTTP ${r.status} in ${System.currentTimeMillis() - t0} ms")
        TITLE.find(r.body)?.groupValues?.get(1)?.trim()?.take(120)?.let { emit("title     $it") }
        emit("")
        emit("RESPONSE HEADERS")
        r.headers.forEach { (k, v) -> emit("  $k: ${v.take(220)}") }
        emit("")
        emit("SECURITY HEADERS")
        val csp = r.header("Content-Security-Policy")
        val checks = listOfNotNull(
            if (t.tls) Triple("Strict-Transport-Security", r.header("Strict-Transport-Security") != null, "forces HTTPS on return visits") else null,
            Triple("Content-Security-Policy", csp != null, "limits where scripts can load from"),
            Triple("X-Frame-Options / frame-ancestors", r.header("X-Frame-Options") != null || csp?.contains("frame-ancestors") == true, "blocks clickjacking"),
            Triple("X-Content-Type-Options", r.header("X-Content-Type-Options")?.contains("nosniff", true) == true, "stops MIME sniffing"),
            Triple("Referrer-Policy", r.header("Referrer-Policy") != null, "limits URL leaks to other sites"),
            Triple("Permissions-Policy", r.header("Permissions-Policy") != null, "limits camera, mic and location use"),
        )
        checks.forEach { (name, ok, why) -> emit("  ${if (ok) "[ok]  " else "[miss]"} ${name.padEnd(34)} $why") }
        val leaks = listOfNotNull(r.header("Server")?.let { "Server: $it" }, r.header("X-Powered-By")?.let { "X-Powered-By: $it" },
            r.header("X-AspNet-Version")?.let { "X-AspNet-Version: $it" })
        if (leaks.isNotEmpty()) {
            emit("")
            emit("VERSION DISCLOSURE")
            leaks.forEach { emit("  $it") }
        }
        val cookies = r.all("Set-Cookie")
        if (cookies.isNotEmpty()) {
            emit("")
            emit("COOKIES")
            cookies.forEach { c ->
                val name = c.substringBefore('=').trim()
                val flags = c.lowercase()
                val miss = listOfNotNull(
                    if (t.tls && "secure" !in flags) "Secure" else null,
                    if ("httponly" !in flags) "HttpOnly" else null,
                    if ("samesite" !in flags) "SameSite" else null,
                )
                emit("  $name  ${if (miss.isEmpty()) "flags ok" else "missing ${miss.joinToString(", ")}"}")
            }
        }
        val score = checks.count { it.second }
        val grade = when {
            score == checks.size && leaks.isEmpty() -> "A"
            score >= checks.size - 1 -> "B"
            score >= checks.size - 3 -> "C"
            score >= 1 -> "D"
            else -> "F"
        }
        emit("")
        emit("Header grade $grade · $score of ${checks.size} security headers present")
    }.flowOn(Dispatchers.IO)

    // ---------------- TLS certificate ----------------

    private val day = SimpleDateFormat("dd MMM yyyy", Locale.US)

    private fun hexColon(b: ByteArray) = b.joinToString(":") { "%02X".format(it) }

    fun tls(arg: String): Flow<String> = flow {
        val t = parseTarget(arg, 443, true)
        if (t == null) { emit("usage: <host>[:port]   e.g. 192.168.1.1:443"); return@flow }
        emit("TLS handshake with ${t.host}:${t.port} …")
        val chain: List<X509Certificate>
        val proto: String
        val cipher: String
        try {
            Checks.tlsSocket(t.host, t.port, 5000).use { s ->
                s.startHandshake()
                proto = s.session.protocol
                cipher = s.session.cipherSuite
                chain = s.session.peerCertificates.filterIsInstance<X509Certificate>()
            }
        } catch (e: Exception) {
            emit("Handshake failed: ${e.message ?: e.javaClass.simpleName}"); return@flow
        }
        emit("protocol  $proto")
        emit("cipher    $cipher")
        val c = chain.firstOrNull() ?: run { emit("No certificate sent"); return@flow }
        val facts = Checks.certFacts(t.port, c, chain.toTypedArray())
        fun f(k: String) = facts["tls.${t.port}.$k"]
        emit("")
        emit("CERTIFICATE")
        emit("  subject   ${c.subjectX500Principal.name.take(200)}")
        emit("  issuer    ${c.issuerX500Principal.name.take(200)}")
        val left = (c.notAfter.time - System.currentTimeMillis()) / 86_400_000L
        emit("  valid     ${day.format(c.notBefore)}  →  ${day.format(c.notAfter)}  (${if (left >= 0) "$left days left" else "EXPIRED ${-left} days ago"})")
        val sans = runCatching { c.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() } }.getOrNull().orEmpty()
        if (sans.isNotEmpty()) emit("  names     ${sans.take(12).joinToString(", ")}${if (sans.size > 12) " +${sans.size - 12}" else ""}")
        emit("  key       ${f("keyAlg") ?: c.publicKey.algorithm} ${f("keyBits")?.let { "$it bits" } ?: ""}")
        emit("  signature ${c.sigAlgName}")
        emit("  serial    ${c.serialNumber.toString(16).uppercase()}")
        emit("  sha256    ${hexColon(MessageDigest.getInstance("SHA-256").digest(c.encoded))}")
        emit("  chain     ${chain.size} certificate${if (chain.size != 1) "s" else ""}")
        emit("  trusted   ${if (f("trusted") == "true") "yes (Android trust store)" else "no"}${if (f("selfSigned") == "true") " · self-signed" else ""}")
        emit("")
        emit("LEGACY PROTOCOLS")
        val legacy = Checks.tls(t.host, t.port, 4000, testLegacy = true)
        listOf("TLSv1", "TLSv1.1").forEach { p ->
            val v = legacy["tls.${t.port}.$p"] ?: "untested"
            emit("  ${p.padEnd(8)} ${when (v) { "yes" -> "ACCEPTED (should be disabled)"; "no" -> "refused"; else -> "untested (this phone cannot offer it)" }}")
        }
    }.flowOn(Dispatchers.IO)

    // ---------------- names ----------------

    /** Asks one device, and the DNS servers of [net], for its name over every protocol the scan uses. */
    fun names(ip: String, net: NetworkSnapshot?): Flow<String> = flow {
        if (!Subnet.isValidIp(ip)) { emit("usage: <ip>   e.g. 192.168.1.20"); return@flow }
        emit("Looking up names for $ip …")
        val r = NameResolvers.reverseNames(listOf(ip), net?.let { NameResolvers.lanDnsServers(it) }.orEmpty(), net?.localIp)
        val own = r.byHost[ip]
        emit("mdns      ${own?.takeIf { it.source == "mDNS" }?.name ?: "—"}")
        emit("llmnr     ${own?.takeIf { it.source == "LLMNR" }?.name ?: "—"}")
        val nb = NameResolvers.netbiosSweep(listOf(ip), 1500)[ip]
        emit("netbios   ${nb?.name ?: "—"}${nb?.info?.get("Workgroup")?.let { "  (workgroup $it)" } ?: ""}")
        nb?.mac?.let { emit("nb mac    $it  ${Oui.vendor(it) ?: ""}") }
        val smb = Checks.smbIdentity(ip, timeoutMs = 2000)
        emit("smb       ${smb["smb.dnsName"] ?: smb["smb.netbios"] ?: "—"}")
        emit("router    ${r.byDns[ip]?.name ?: "—"}")
        emit("dns       ${NameResolvers.reverseDns(ip) ?: "—"}")
        emit("snmp      ${NameResolvers.snmpSweep(listOf(ip))[ip]?.name ?: "—"}")
    }.flowOn(Dispatchers.IO)

    // ---------------- subnet calculator ----------------

    fun subnet(arg: String): List<String> {
        val s = arg.trim()
        val ip: String
        val prefix: Int
        if ('/' in s) {
            ip = s.substringBefore('/').trim()
            prefix = s.substringAfter('/').trim().let { p ->
                p.toIntOrNull() ?: if (Subnet.isValidIp(p)) Integer.bitCount(Subnet.toInt(p)) else -1
            }
        } else if (' ' in s) {
            ip = s.substringBefore(' ').trim()
            prefix = s.substringAfter(' ').trim().let { if (Subnet.isValidIp(it)) Integer.bitCount(Subnet.toInt(it)) else -1 }
        } else {
            ip = s; prefix = 24
        }
        if (!Subnet.isValidIp(ip) || prefix !in 0..32) return listOf("usage: <ip>/<prefix>  or  <ip> <mask>   e.g. 192.168.1.37/26")
        val v = Subnet.toInt(ip)
        val mask = Subnet.mask(prefix)
        val net = v and mask
        val bc = net or mask.inv()
        val size = 1L shl (32 - prefix)
        val usable = when (prefix) { 32 -> 1L; 31 -> 2L; else -> size - 2 }
        val first = if (prefix >= 31) net else net + 1
        val last = if (prefix >= 31) bc else bc - 1
        val o1 = v ushr 24 and 0xff
        val o2 = v ushr 16 and 0xff
        val kind = when {
            o1 == 10 || (o1 == 172 && o2 in 16..31) || (o1 == 192 && o2 == 168) -> "private (RFC 1918)"
            o1 == 100 && o2 in 64..127 -> "carrier-grade NAT (RFC 6598)"
            o1 == 169 && o2 == 254 -> "link-local (no DHCP lease)"
            o1 == 127 -> "loopback"
            o1 in 224..239 -> "multicast"
            else -> "public"
        }
        return listOf(
            "address    $ip",
            "network    ${Subnet.fromInt(net)}/$prefix",
            "netmask    ${Subnet.fromInt(mask)}",
            "wildcard   ${Subnet.fromInt(mask.inv())}",
            "broadcast  ${if (prefix >= 31) "—" else Subnet.fromInt(bc)}",
            "hosts      ${Subnet.fromInt(first)} – ${Subnet.fromInt(last)}",
            "usable     ${"%,d".format(Locale.US, usable)} of ${"%,d".format(Locale.US, size)} addresses",
            "range      $kind",
        )
    }

    // ---------------- MAC vendor ----------------

    /** The hex digits of a MAC or of its first bytes (the maker's OUI), or null. */
    private fun macDigits(arg: String): String? {
        Oui.find(arg)?.let { return it.replace(":", "") }
        val hex = arg.filter { it !in ":-. " }.uppercase()
        return hex.takeIf { it.length in 6..12 && it.length % 2 == 0 && it.all { c -> c in "0123456789ABCDEF" } && !Subnet.isValidIp(arg.trim()) }
    }

    fun isMac(arg: String) = macDigits(arg) != null

    fun mac(arg: String): List<String> {
        val hex = macDigits(arg) ?: return listOf("usage: <mac> or <oui>   e.g. 3C:5A:B4:12:34:56")
        val pretty = hex.chunked(2).joinToString(":")
        val first = hex.take(2).toInt(16)
        return listOfNotNull(
            "mac        $pretty",
            "oui        ${hex.take(6).chunked(2).joinToString(":")}",
            "vendor     ${if (first and 0x02 != 0) "none: locally administered (randomized / private MAC)" else Oui.vendor(pretty) ?: "not in the IEEE list"}",
            "type       ${if (first and 0x01 != 0) "multicast / group address" else "unicast"}",
            "scope      ${if (first and 0x02 != 0) "locally administered" else "globally unique (burned-in)"}",
        )
    }

    // ---------------- safe checks on one scanned host ----------------

    fun checks(h: Host, t: ScanTemplate): Flow<String> = flow {
        if (h.openPorts.isEmpty()) { emit("${h.ip} has no open ports in the last scan. Run a port scan on it first."); return@flow }
        emit("Safe checks on ${h.ip} · ${h.openPorts.size} open port${if (h.openPorts.size != 1) "s" else ""} · policy ${t.name}")
        val t0 = System.currentTimeMillis()
        val facts = ServiceChecks.collect(h, t, null)
        val done = ServiceChecks.finish(h, facts, t)
        emit("")
        emit("EVIDENCE COLLECTED")
        if (facts.isEmpty()) emit("  nothing beyond the banners")
        facts.entries.sortedBy { it.key }.forEach { (k, v) -> emit("  ${k.padEnd(28)} ${v.take(160)}") }
        emit("")
        val fs = done.findings.filter { it.active }.sortedByDescending { it.severity.ordinal }
        emit("FINDINGS · ${fs.size}")
        if (fs.isEmpty()) emit("  none")
        fs.forEach { f ->
            emit("  [${f.severity.name.padEnd(8)}] ${f.title}${f.port?.let { " :$it" } ?: ""}")
            f.evidence?.let { emit("             evidence: ${it.take(200)}") }
        }
        emit("")
        emit("Done in ${(System.currentTimeMillis() - t0) / 1000.0}s")
    }.flowOn(Dispatchers.IO)
}
