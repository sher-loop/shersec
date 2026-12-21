package com.infrascan.net

import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object Banner {
    val TLS_PORTS = setOf(443, 465, 636, 993, 995, 4443, 5001, 5986, 8443, 9443, 8009)
    val HTTP_PORTS = setOf(80, 81, 3000, 5000, 5357, 7547, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 10000, 32400)

    private val trustAll: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
                override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }), null)
        }
    }

    /**
     * Admin and VPN ports of firewalls and controllers that are usually HTTPS but not registered as such: SonicWall 4433,
     * Sophos 4444, Aruba 4343, UniFi 7443/8843, Omada 8043, FortiGate SSL-VPN 10443. TLS first, then the plain probes.
     */
    val GEAR_TLS_PORTS = setOf(4343, 4433, 4444, 7443, 8043, 8843, 10443)

    fun grab(ip: String, port: Int, timeoutMs: Int = 1200): String? = runCatching {
        when (port) {
            in TLS_PORTS -> tls(ip, port, timeoutMs)
            in HTTP_PORTS -> http(ip, port, timeoutMs)
            in GEAR_TLS_PORTS -> runCatching { tls(ip, port, timeoutMs) }.getOrNull() ?: plain(ip, port, timeoutMs)
            else -> plain(ip, port, timeoutMs)
        }
    }.getOrNull()?.let(::clean)

    private fun plain(ip: String, port: Int, timeoutMs: Int): String? =
        passive(ip, port, timeoutMs) ?: if (port > 1024) http(ip, port, timeoutMs) else null

    /** What a server that speaks first (FTP, SMTP) says within [waitMs]; null when it says nothing. */
    fun greeting(ip: String, port: Int, waitMs: Int): String? = runCatching { passive(ip, port, waitMs) }.getOrNull()?.let(::clean)

    private fun clean(s: String) = s.replace(Regex("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f]"), "")
        .lines().map { it.trim() }.filter { it.isNotEmpty() }.joinToString(" | ").take(240).ifBlank { null }

    /** Services that talk first (SSH, FTP, SMTP, POP, IMAP, MySQL, VNC, Telnet...). */
    private fun passive(ip: String, port: Int, timeoutMs: Int): String? =
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), timeoutMs)
            s.soTimeout = timeoutMs
            val buf = ByteArray(512)
            val n = runCatching { s.getInputStream().read(buf) }.getOrDefault(-1)
            if (n <= 0) return null
            if (port == 3306 && n > 5) {
                // MySQL greeting: 4-byte header, protocol byte, then NUL-terminated version
                val end = (5 until n).firstOrNull { buf[it].toInt() == 0 } ?: n
                return "MySQL " + String(buf, 5, end - 5)
            }
            if (port == 23 || (buf[0].toInt() and 0xff) == 0xff) return "Telnet negotiation" +
                String(buf, 0, n, Charsets.ISO_8859_1).filter { it in ' '..'~' }.let { if (it.length > 3) " $it" else "" }
            String(buf, 0, n, Charsets.ISO_8859_1)
        }

    private fun http(ip: String, port: Int, timeoutMs: Int): String? =
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), timeoutMs)
            s.soTimeout = timeoutMs
            s.getOutputStream().write("GET / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: SherSec\r\n\r\n".toByteArray())
            val raw = s.getInputStream().readNBytesCompat(16384)
            httpSummary(String(raw, Charsets.ISO_8859_1))
        }

    private fun httpSummary(resp: String): String? {
        if (!resp.startsWith("HTTP/")) return resp.take(120).ifBlank { null }
        val status = resp.lineSequence().first().trim()
        fun hdr(n: String) = Regex("(?im)^$n:\\s*(.+)$").find(resp)?.groupValues?.get(1)?.trim()
        val title = Regex("(?is)<title[^>]*>(.*?)</title>").find(resp)?.groupValues?.get(1)
            ?.replace(Regex("\\s+"), " ")?.trim()?.take(80)
        return listOfNotNull(
            status,
            hdr("Server")?.let { "Server: $it" },
            hdr("X-Powered-By")?.let { "Powered-By: $it" },
            hdr("WWW-Authenticate")?.let { "Auth: ${it.take(40)}" },
            title?.takeIf { it.isNotBlank() }?.let { "Title: $it" },
        ).joinToString("\n")
    }

    private fun tls(ip: String, port: Int, timeoutMs: Int): String? {
        val raw = Socket().apply { connect(InetSocketAddress(ip, port), timeoutMs); soTimeout = timeoutMs }
        (trustAll.socketFactory.createSocket(raw, ip, port, true) as SSLSocket).use { s ->
            s.startHandshake()
            val cert = s.session.peerCertificates.firstOrNull() as? X509Certificate
            val cn = cert?.subjectX500Principal?.name?.let { Regex("CN=([^,]+)").find(it)?.groupValues?.get(1) }
            val selfSigned = cert != null && cert.subjectX500Principal == cert.issuerX500Principal
            val expired = cert != null && cert.notAfter.time < System.currentTimeMillis()
            val tlsLine = listOfNotNull(
                s.session.protocol,
                cn?.let { "CN=$it" },
                if (selfSigned) "self-signed" else null,
                if (expired) "EXPIRED" else null,
            ).joinToString(" ")
            val httpPart = if (port != 993 && port != 995 && port != 465 && port != 636) runCatching {
                s.outputStream.write("GET / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: SherSec\r\n\r\n".toByteArray())
                httpSummary(String(s.inputStream.readNBytesCompat(16384), Charsets.ISO_8859_1))
            }.getOrNull() else null
            return listOfNotNull("TLS: $tlsLine", httpPart).joinToString("\n")
        }
    }

    private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (out.size() < max) {
            val n = try { read(buf) } catch (_: Exception) { -1 }
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /**
     * Service name from what the port actually said. Keeps the registered name when it is more
     * specific: WSDAPI on 5357 speaks HTTP, so it becomes "wsdapi (http)", matching nmap's naming.
     */
    fun refineService(port: Int, banner: String?): String {
        val known = Ports.name(port)
        val b = banner?.lowercase() ?: return known
        val detected = when {
            b.startsWith("ssh-") -> "ssh"
            b.startsWith("http/") -> "http"
            b.startsWith("tls:") -> if ("http/" in b) "https" else "ssl/$known"
            b.startsWith("220") && "ftp" in b -> "ftp"
            b.startsWith("220") && ("smtp" in b || "esmtp" in b) -> "smtp"
            b.startsWith("+ok") -> "pop3"
            b.startsWith("* ok") -> "imap"
            b.startsWith("rfb ") -> "vnc"
            b.startsWith("mysql") -> "mysql"
            b.startsWith("telnet") -> "telnet"
            b.startsWith("-err") || b.startsWith("-noauth") -> "redis"
            else -> return known
        }
        return when {
            known == "unknown" || known == detected || detected.startsWith("ssl/") -> detected
            known.startsWith("http") && detected.startsWith("http") -> detected
            detected == "http" || detected == "https" -> "$known ($detected)"
            else -> detected // e.g. SSH on a non-standard port
        }
    }
}
