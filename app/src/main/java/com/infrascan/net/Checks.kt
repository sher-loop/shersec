package com.infrascan.net

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Safe, read-only service checks, in the spirit of Nessus "safe checks": protocol handshakes and
 * plain GET/OPTIONS requests only. Nothing logs in, sends exploit payloads or changes state.
 * Each check returns facts ("ns.port.name" -> value) that the plugin rules evaluate later.
 */
object Checks {
    const val UA = "SherSec/1.3 (safe-check)"

    private val trustAll: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
                override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }), SecureRandom())
        }
    }

    private fun connect(ip: String, port: Int, timeoutMs: Int) = Socket().apply {
        connect(InetSocketAddress(ip, port), timeoutMs)
        soTimeout = timeoutMs
        tcpNoDelay = true
    }

    internal fun tlsSocket(ip: String, port: Int, timeoutMs: Int, protocols: Array<String>? = null): SSLSocket {
        val raw = connect(ip, port, timeoutMs)
        val s = trustAll.socketFactory.createSocket(raw, ip, port, true) as SSLSocket
        if (protocols != null) s.enabledProtocols = protocols
        s.soTimeout = timeoutMs
        return s
    }

    private fun InputStream.readUpTo(max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (out.size() < max) {
            val n = try { read(buf, 0, minOf(buf.size, max - out.size())) } catch (_: Exception) { -1 }
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    // ================================================================== SSH

    /** Reads the server's SSH_MSG_KEXINIT to list its algorithms. No key exchange, no login. */
    fun ssh(ip: String, port: Int, timeoutMs: Int = 2500): Map<String, String> = runCatching {
        connect(ip, port, timeoutMs).use { s ->
            val inp = DataInputStream(s.getInputStream().buffered())
            var ident: String? = null
            for (i in 0 until 20) {
                val line = readLine(inp) ?: break
                if (line.startsWith("SSH-")) { ident = line; break }
            }
            ident ?: return emptyMap()
            s.getOutputStream().apply { write("SSH-2.0-SherSec\r\n".toByteArray()); flush() }
            val kex = parseKexInit(inp) ?: return mapOf("ssh.$port.ident" to ident)
            mapOf(
                "ssh.$port.ident" to ident,
                "ssh.$port.kex" to kex[0], "ssh.$port.hostkey" to kex[1],
                "ssh.$port.enc" to (kex[3].split(',') + kex[2].split(',')).distinct().joinToString(","),
                "ssh.$port.mac" to (kex[5].split(',') + kex[4].split(',')).distinct().joinToString(","),
            )
        }
    }.getOrDefault(emptyMap())

    private fun readLine(inp: InputStream, max: Int = 512): String? {
        val sb = StringBuilder()
        while (sb.length < max) {
            val c = inp.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    /** First binary packet = KEXINIT: returns kex, hostkey, enc c2s, enc s2c, mac c2s, mac s2c. */
    fun parseKexInit(inp: DataInputStream): List<String>? {
        val len = inp.readInt()
        if (len !in 16..65536) return null
        val pad = inp.readUnsignedByte()
        val payload = ByteArray(len - 1)
        inp.readFully(payload)
        val body = payload.copyOfRange(0, (len - 1 - pad).coerceAtLeast(0))
        return parseKexInitPayload(body)
    }

    fun parseKexInitPayload(p: ByteArray): List<String>? {
        if (p.isEmpty() || p[0].toInt() != 20 || p.size < 17) return null
        var off = 17
        val out = ArrayList<String>()
        repeat(6) {
            if (off + 4 > p.size) return null
            val n = ((p[off].toInt() and 0xff) shl 24) or ((p[off + 1].toInt() and 0xff) shl 16) or
                ((p[off + 2].toInt() and 0xff) shl 8) or (p[off + 3].toInt() and 0xff)
            off += 4
            if (n < 0 || off + n > p.size) return null
            out += String(p, off, n, Charsets.US_ASCII)
            off += n
        }
        return out
    }

    // ================================================================== TLS

    fun tls(ip: String, port: Int, timeoutMs: Int = 2500, testLegacy: Boolean = true): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        runCatching {
            tlsSocket(ip, port, timeoutMs).use { s ->
                s.startHandshake()
                f["tls.$port.proto"] = s.session.protocol
                f["tls.$port.cipher"] = s.session.cipherSuite
                val chain = s.session.peerCertificates.filterIsInstance<X509Certificate>()
                chain.firstOrNull()?.let { c -> f.putAll(certFacts(port, c, chain.toTypedArray())) }
            }
        }.onFailure { return f }
        if (testLegacy) for (p in listOf("TLSv1", "TLSv1.1")) f["tls.$port.$p"] = tryProtocol(ip, port, p, timeoutMs)
        return f
    }

    fun certFacts(port: Int, c: X509Certificate, chain: Array<X509Certificate>): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        fun cn(dn: String) = Regex("CN=([^,]+)").find(dn)?.groupValues?.get(1) ?: dn.take(80)
        // Organisation: firewalls and access points sign their factory certificates in their maker's name.
        fun org(dn: String) = Regex("(?:^|,)O=((?:\\\\,|[^,])+)").find(dn)?.groupValues?.get(1)?.replace("\\,", ",")?.trim()?.take(80)
        f["tls.$port.subject"] = cn(c.subjectX500Principal.name)
        f["tls.$port.issuer"] = cn(c.issuerX500Principal.name)
        org(c.subjectX500Principal.name)?.let { f["tls.$port.org"] = it }
        org(c.issuerX500Principal.name)?.let { f["tls.$port.issuerOrg"] = it }
        f["tls.$port.notBefore"] = c.notBefore.time.toString()
        f["tls.$port.notAfter"] = c.notAfter.time.toString()
        f["tls.$port.sigAlg"] = c.sigAlgName
        val key = c.publicKey
        f["tls.$port.keyAlg"] = key.algorithm
        when (key) {
            is RSAPublicKey -> f["tls.$port.keyBits"] = key.modulus.bitLength().toString()
            is ECPublicKey -> f["tls.$port.keyBits"] = key.params.order.bitLength().toString()
        }
        val selfSigned = c.subjectX500Principal == c.issuerX500Principal &&
            runCatching { c.verify(c.publicKey); true }.getOrDefault(false)
        f["tls.$port.selfSigned"] = selfSigned.toString()
        f["tls.$port.trusted"] = runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
            val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            tm.checkServerTrusted(chain, if (key is RSAPublicKey) "ECDHE_RSA" else if (key is ECPublicKey) "ECDHE_ECDSA" else "GENERIC")
            true
        }.getOrDefault(false).toString()
        return f
    }

    /** "yes" = server accepted this protocol, "no" = refused, "untested" = this phone can't offer it. */
    private fun tryProtocol(ip: String, port: Int, proto: String, timeoutMs: Int): String {
        val s = try { tlsSocket(ip, port, timeoutMs, arrayOf(proto)) } catch (_: IllegalArgumentException) { return "untested" } catch (_: Exception) { return "no" }
        return try {
            s.startHandshake()
            if (s.session.protocol == proto) "yes" else "no"
        } catch (e: SSLHandshakeException) {
            val m = e.message.orEmpty()
            if ("No appropriate protocol" in m || "protocol is disabled" in m) "untested" else "no"
        } catch (_: Exception) {
            "no"
        } finally {
            runCatching { s.close() }
        }
    }

    // ================================================================== HTTP

    data class HttpResp(val status: Int, val headers: List<Pair<String, String>>, val body: String) {
        fun header(n: String) = headers.firstOrNull { it.first.equals(n, true) }?.second
        fun all(n: String) = headers.filter { it.first.equals(n, true) }.map { it.second }
    }

    fun request(ip: String, port: Int, tls: Boolean, method: String, path: String, timeoutMs: Int = 2500, maxBody: Int = 65536): HttpResp? = runCatching {
        val s: Socket = if (tls) tlsSocket(ip, port, timeoutMs).also { it.startHandshake() } else connect(ip, port, timeoutMs)
        s.use {
            val hostHdr = if ((tls && port == 443) || (!tls && port == 80)) ip else "$ip:$port"
            it.getOutputStream().apply {
                write("$method $path HTTP/1.1\r\nHost: $hostHdr\r\nUser-Agent: $UA\r\nAccept: */*\r\nConnection: close\r\n\r\n".toByteArray())
                flush()
            }
            parseHttp(it.getInputStream().readUpTo(maxBody + 16384))
        }
    }.getOrNull()

    fun parseHttp(raw: ByteArray): HttpResp? {
        val text = String(raw, Charsets.ISO_8859_1)
        if (!text.startsWith("HTTP/")) return null
        val headEnd = text.indexOf("\r\n\r\n").let { if (it < 0) text.indexOf("\n\n") else it }
        val head = if (headEnd < 0) text else text.substring(0, headEnd)
        val lines = head.split(Regex("\r?\n"))
        val status = lines.first().split(' ').getOrNull(1)?.toIntOrNull() ?: return null
        val headers = lines.drop(1).mapNotNull { l -> l.indexOf(':').takeIf { it > 0 }?.let { l.substring(0, it).trim() to l.substring(it + 1).trim() } }
        var body = if (headEnd < 0) "" else text.substring(headEnd).trimStart('\r', '\n')
        if (headers.any { it.first.equals("Transfer-Encoding", true) && it.second.contains("chunked", true) }) body = dechunk(body)
        return HttpResp(status, headers, body)
    }

    private fun dechunk(s: String): String {
        val out = StringBuilder()
        var i = 0
        while (i < s.length) {
            val nl = s.indexOf("\r\n", i).takeIf { it >= 0 } ?: break
            val size = s.substring(i, nl).substringBefore(';').trim().toIntOrNull(16) ?: break
            if (size == 0) break
            val start = nl + 2
            out.append(s, start, minOf(s.length, start + size))
            i = start + size + 2
        }
        return out.toString()
    }

    private val TITLE = Regex("(?is)<title[^>]*>(.*?)</title>")

    /**
     * Web checks on one HTTP(S) port: response headers, cookies, allowed methods, directory listing,
     * and a few well-known files (/.git/HEAD, /server-status, /phpinfo.php) checked by signature.
     */
    fun web(ip: String, port: Int, tls: Boolean, deep: Boolean, timeoutMs: Int = 2500): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        val root = request(ip, port, tls, "GET", "/", timeoutMs) ?: return f
        val k = "http.$port"
        f["$k.status"] = root.status.toString()
        root.header("Server")?.let { f["$k.server"] = it.take(100) }
        root.header("X-Powered-By")?.let { f["$k.powered"] = it.take(80) }
        root.header("Location")?.let { f["$k.location"] = it.take(120) }
        val title = TITLE.find(root.body)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(80)
        title?.let { f["$k.title"] = it }
        // Admin and VPN pages often answer "/" with a redirect to their login page: follow one, on the same host and port.
        val hop = (if (root.status in 300..399) root.header("Location") else null) ?: jsRedirect(root.body)
        hop?.let { sameHostPath(it.trim(), ip, port, tls) }?.takeIf { it != "/" }?.let { path ->
            f["$k.landing"] = path.take(120)
            request(ip, port, tls, "GET", path, timeoutMs, 32768)?.let { r ->
                if (title == null) TITLE.find(r.body)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(80)
                    ?.takeIf { it.isNotEmpty() }?.let { f["$k.title"] = it }
                if (f["$k.server"] == null) r.header("Server")?.let { f["$k.server"] = it.take(100) }
                if (!tls && r.status in 200..299 && Regex("(?i)<input[^>]+type=[\"']?password").containsMatchIn(r.body)) f["$k.loginForm"] = "true"
            }
        }

        val ctype = root.header("Content-Type").orEmpty().lowercase()
        val html = "html" in ctype || root.body.trimStart().startsWith("<")
        if (root.status in 200..299 && html) {
            val missing = ArrayList<String>()
            val csp = root.header("Content-Security-Policy")
            if (tls && root.header("Strict-Transport-Security") == null) missing += "Strict-Transport-Security"
            if (root.header("X-Frame-Options") == null && csp?.contains("frame-ancestors", true) != true) missing += "X-Frame-Options / CSP frame-ancestors"
            if (root.header("X-Content-Type-Options")?.contains("nosniff", true) != true) missing += "X-Content-Type-Options"
            if (csp == null) missing += "Content-Security-Policy"
            if (missing.isNotEmpty()) f["$k.missing"] = missing.joinToString(", ")
        }
        val bad = root.all("Set-Cookie").mapNotNull { c ->
            val name = c.substringBefore('=').trim()
            val flags = c.lowercase()
            val miss = listOfNotNull("HttpOnly".takeIf { "httponly" !in flags }, "Secure".takeIf { tls && "secure" !in flags })
            if (miss.isEmpty()) null else "$name (no ${miss.joinToString("/")})"
        }
        if (bad.isNotEmpty()) f["$k.badCookies"] = bad.take(6).joinToString(", ")
        if (root.status == 401 && !tls && root.header("WWW-Authenticate")?.startsWith("Basic", true) == true) {
            f["$k.basicAuth"] = "true"
            Regex("realm=\"?([^\"]+)").find(root.header("WWW-Authenticate")!!)?.let { f["$k.realm"] = it.groupValues[1].take(60) }
        }
        if (!tls && Regex("(?i)<input[^>]+type=[\"']?password").containsMatchIn(root.body)) f["$k.loginForm"] = "true"
        if (Regex("(?i)<title>\\s*(Index of /|Directory listing for /)").containsMatchIn(root.body)) f["$k.listing"] = "true"
        defaultPage(root.body, title)?.let { f["$k.default"] = it }
        tomcatVersion(root.body)?.let { f["ver.$port"] = "Apache Tomcat/$it" }

        if (!deep) return f
        request(ip, port, tls, "OPTIONS", "/", timeoutMs)?.let { r ->
            val allow = (r.all("Allow") + r.all("Public")).joinToString(",")
            val methods = allow.split(',').map { it.trim().uppercase() }.filter { it.isNotEmpty() }.distinct()
            if (methods.isNotEmpty()) f["$k.methods"] = methods.joinToString(",")
        }
        request(ip, port, tls, "GET", "/.git/HEAD", timeoutMs, 4096)?.let { r ->
            val b = r.body.trim()
            if (r.status == 200 && (b.startsWith("ref: refs/") || Regex("^[0-9a-f]{40}$").matches(b))) f["$k.git"] = "true"
        }
        request(ip, port, tls, "GET", "/server-status", timeoutMs, 16384)?.let { r ->
            if (r.status == 200 && "Apache Server Status" in r.body) f["$k.serverStatus"] = "true"
        }
        request(ip, port, tls, "GET", "/phpinfo.php", timeoutMs, 65536)?.let { r ->
            if (r.status == 200 && Regex("(?i)<title>(phpinfo\\(\\)|PHP [0-9.]+ - phpinfo\\(\\))").containsMatchIn(r.body)) {
                f["$k.phpinfo"] = "true"
                Regex("PHP Version ([0-9]+\\.[0-9]+\\.[0-9]+)").find(r.body)?.let { m ->
                    f["ver.$port"] = listOfNotNull(f["ver.$port"], "PHP/${m.groupValues[1]}").joinToString(" ")
                }
            }
        }
        return f
    }

    private val META_REFRESH = Regex("(?is)<meta[^>]+http-equiv=[\"']?refresh[^>]+content=[\"']?\\s*[0-9]+\\s*;\\s*url=['\"]?([^'\">\\s]+)")
    private val JS_LOCATION = Regex("(?:top|window|self|document)\\.location(?:\\.href)?\\s*=\\s*[\"']([^\"']+)[\"']")

    /** A redirect written into a small page (meta refresh or a script), as many admin pages do. */
    internal fun jsRedirect(body: String): String? {
        if (body.length > 4096) return null
        return (META_REFRESH.find(body) ?: JS_LOCATION.find(body))?.groupValues?.get(1)
    }

    /** The path of a redirect when it stays on this host, port and scheme; null when it leaves. */
    internal fun sameHostPath(loc: String, ip: String, port: Int, tls: Boolean): String? {
        if (loc.isEmpty() || loc.startsWith("//")) return null
        if (loc.startsWith("/")) return loc
        val u = runCatching { java.net.URI(loc) }.getOrNull() ?: return null
        if (u.scheme == null) return if (loc.startsWith("javascript:", true) || ':' in loc.substringBefore('/')) null else "/$loc"
        if (u.scheme.lowercase() != (if (tls) "https" else "http") || u.host != ip) return null
        if ((if (u.port == -1) (if (tls) 443 else 80) else u.port) != port) return null
        return u.rawPath.orEmpty().ifEmpty { "/" } + (u.rawQuery?.let { "?$it" } ?: "")
    }

    private fun defaultPage(body: String, title: String?): String? {
        val t = title.orEmpty()
        return when {
            "IIS Windows" in t || "iisstart" in body -> "IIS default page"
            "Apache2 Ubuntu Default Page" in t || "Apache2 Debian Default Page" in t -> t
            t.equals("Welcome to nginx!", true) -> "nginx welcome page"
            Regex("(?i)<h1>It works!</h1>").containsMatchIn(body) -> "Apache 'It works!' page"
            "Test Page for the Apache HTTP Server" in t || "Test Page for the HTTP Server on" in t -> t
            "Welcome to CentOS" in t || "Fedora Test Page" in t -> t
            else -> null
        }
    }

    private fun tomcatVersion(body: String) = Regex("Apache Tomcat/([0-9]+\\.[0-9]+\\.[0-9]+)").find(body)?.groupValues?.get(1)

    // ================================================================== SMB

    private val NTLMSSP = "NTLMSSP\u0000".toByteArray(Charsets.ISO_8859_1)

    private fun nb(msg: ByteArray): ByteArray = byteArrayOf(0, (msg.size shr 16).toByte(), (msg.size shr 8).toByte(), msg.size.toByte()) + msg

    private fun le16(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte())
    private fun le32(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())
    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)
    private fun u32(b: ByteArray, o: Int) = u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16)

    private fun smb2Header(command: Int, messageId: Long): ByteArray {
        val h = ByteArray(64)
        h[0] = 0xFE.toByte(); h[1] = 'S'.code.toByte(); h[2] = 'M'.code.toByte(); h[3] = 'B'.code.toByte()
        h[4] = 64
        h[12] = command.toByte()
        h[14] = 1 // credits requested
        for (i in 0 until 8) h[24 + i] = (messageId shr (8 * i)).toByte()
        h[32] = 0xFF.toByte(); h[33] = 0xFE.toByte() // process id
        return h
    }

    /**
     * Offers every dialect, and encryption. Nothing is ever encrypted here, but a Windows PC that requires encrypted file sharing
     * refuses to tell its name to a client that does not offer it.
     */
    fun smb2NegotiateRequest(): ByteArray {
        val rnd = SecureRandom()
        val dialects = listOf(0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
        val body = ByteArrayOutputStream()
        body.write(le16(36)); body.write(le16(dialects.size)); body.write(le16(1)); body.write(le16(0))
        body.write(le32(0x40)) // capabilities: encryption (3.0 and 3.0.2)
        body.write(ByteArray(16).also { rnd.nextBytes(it) }) // client guid
        val ctxOffset = 64 + 36 + dialects.size * 2
        val aligned = (ctxOffset + 7) / 8 * 8
        body.write(le32(aligned)); body.write(le16(2)); body.write(le16(0))
        dialects.forEach { body.write(le16(it)) }
        body.write(ByteArray(aligned - ctxOffset))
        // SMB2_PREAUTH_INTEGRITY_CAPABILITIES: one hash (SHA-512), 32-byte salt
        body.write(le16(1)); body.write(le16(38)); body.write(le32(0))
        body.write(le16(1)); body.write(le16(32)); body.write(le16(1))
        body.write(ByteArray(32).also { rnd.nextBytes(it) })
        body.write(ByteArray(2)) // the next context starts on a multiple of 8
        // SMB2_ENCRYPTION_CAPABILITIES (3.1.1): AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM
        body.write(le16(2)); body.write(le16(10)); body.write(le32(0))
        body.write(le16(4)); listOf(2, 1, 4, 3).forEach { body.write(le16(it)) }
        return nb(smb2Header(0, 0) + body.toByteArray())
    }

    private fun der(tag: Int, content: ByteArray): ByteArray {
        val len = content.size
        val l = when {
            len < 0x80 -> byteArrayOf(len.toByte())
            len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
            else -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
        }
        return byteArrayOf(tag.toByte()) + l + content
    }

    /** NTLMSSP NEGOTIATE in an SPNEGO NegTokenInit: asks the server for its CHALLENGE (no credentials). */
    fun ntlmNegotiateToken(): ByteArray {
        val ntlm = NTLMSSP + le32(1) + le32(0xE2088297.toInt()) + ByteArray(16) +
            byteArrayOf(10, 0) + le16(19041) + byteArrayOf(0, 0, 0, 0x0F)
        val spnegoOid = byteArrayOf(0x2b, 0x06, 0x01, 0x05, 0x05, 0x02)
        val ntlmOid = byteArrayOf(0x2b, 0x06, 0x01, 0x04, 0x01, 0x82.toByte(), 0x37, 0x02, 0x02, 0x0a)
        val mechTypes = der(0xA0, der(0x30, der(0x06, ntlmOid)))
        val mechToken = der(0xA2, der(0x04, ntlm))
        val init = der(0xA0, der(0x30, mechTypes + mechToken))
        return der(0x60, der(0x06, spnegoOid) + init)
    }

    private fun smb2SessionSetup(token: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(le16(25)); body.write(0); body.write(1) // structure size, flags, security mode
        body.write(le32(0)); body.write(le32(0)) // capabilities, channel
        body.write(le16(64 + 24)); body.write(le16(token.size))
        body.write(ByteArray(8)) // previous session id
        body.write(token)
        return nb(smb2Header(1, 1) + body.toByteArray())
    }

    private fun readNb(inp: DataInputStream): ByteArray {
        val h = ByteArray(4); inp.readFully(h)
        val len = ((h[1].toInt() and 0xff) shl 16) or ((h[2].toInt() and 0xff) shl 8) or (h[3].toInt() and 0xff)
        require(len in 1..1_048_576)
        return ByteArray(len).also { inp.readFully(it) }
    }

    /** Facts from an SMB2 NEGOTIATE response: dialect and signing. */
    fun parseNegotiate(r: ByteArray): Map<String, String> {
        if (r.size < 72 || r[0] != 0xFE.toByte() || r[1] != 'S'.code.toByte()) return emptyMap()
        if (u32(r, 8) != 0L) return emptyMap()
        val b = 64
        val mode = u16(r, b + 2)
        val dialect = when (u16(r, b + 4)) {
            0x0202 -> "2.0.2"; 0x0210 -> "2.1"; 0x0300 -> "3.0"; 0x0302 -> "3.0.2"; 0x0311 -> "3.1.1"; else -> "0x%04x".format(u16(r, b + 4))
        }
        return mapOf(
            "smb.dialect" to dialect,
            "smb.signing" to when { mode and 2 != 0 -> "required"; mode and 1 != 0 -> "enabled"; else -> "disabled" },
        )
    }

    /** Facts from the NTLMSSP CHALLENGE inside a SESSION_SETUP response: OS version and names. */
    fun parseChallenge(r: ByteArray): Map<String, String> {
        val i = indexOf(r, NTLMSSP)
        if (i < 0 || i + 48 > r.size || u32(r, i + 8) != 2L) return emptyMap()
        val f = LinkedHashMap<String, String>()
        val flags = u32(r, i + 20)
        if (flags and 0x02000000L != 0L && i + 56 <= r.size) {
            val major = r[i + 48].toInt() and 0xff
            val minor = r[i + 49].toInt() and 0xff
            val build = u16(r, i + 50)
            f["smb.osVersion"] = "$major.$minor.$build"
        }
        val tiLen = u16(r, i + 40)
        val tiOff = u32(r, i + 44).toInt()
        var p = i + tiOff
        val end = minOf(r.size, p + tiLen)
        while (p + 4 <= end) {
            val id = u16(r, p); val len = u16(r, p + 2)
            if (id == 0 || p + 4 + len > end) break
            val v = String(r, p + 4, len, Charsets.UTF_16LE)
            when (id) {
                1 -> f["smb.netbios"] = v
                2 -> f["smb.domain"] = v
                3 -> f["smb.dnsName"] = v
                4 -> f["smb.dnsDomain"] = v
                5 -> f["smb.forest"] = v
            }
            p += 4 + len
        }
        return f
    }

    private fun indexOf(h: ByteArray, n: ByteArray): Int {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }

    /** SMB1 NEGOTIATE offering only "NT LM 0.12": a positive answer means SMBv1 is enabled. */
    private fun smb1Header(command: Int, flags2: Int, mid: Int): ByteArray {
        val h = ByteArray(32)
        h[0] = 0xFF.toByte(); h[1] = 'S'.code.toByte(); h[2] = 'M'.code.toByte(); h[3] = 'B'.code.toByte()
        h[4] = command.toByte(); h[9] = 0x18
        h[10] = flags2.toByte(); h[11] = (flags2 shr 8).toByte()
        h[26] = 0xFF.toByte(); h[27] = 0xFE.toByte() // process id
        h[30] = mid.toByte(); h[31] = (mid shr 8).toByte()
        return h
    }

    /** Flags2: Unicode, NT status codes, long names, plus extended security (SPNEGO) when asked. */
    private fun smb1Flags2(extended: Boolean) = 0xC001 or (if (extended) 0x0800 else 0)

    fun smb1NegotiateRequest(extended: Boolean = true): ByteArray {
        val dialect = byteArrayOf(0x02) + "NT LM 0.12".toByteArray() + byteArrayOf(0)
        return nb(smb1Header(0x72, smb1Flags2(extended), 0) + byteArrayOf(0) + le16(dialect.size) + dialect)
    }

    /** SESSION_SETUP_ANDX carrying an NTLMSSP NEGOTIATE: the reply holds the CHALLENGE (no credentials sent). */
    fun smb1SessionSetup(token: ByteArray): ByteArray {
        val words = ByteArrayOutputStream().apply {
            write(0xFF); write(0); write(le16(0))                 // no AndX command
            write(le16(4356)); write(le16(2)); write(le16(1)); write(le32(0)) // max buffer, mpx, VC, session key
            write(le16(token.size)); write(le32(0)); write(le32(0x80000044.toInt())) // blob length, reserved, caps
        }.toByteArray()
        var bytes = token
        if ((32 + 1 + words.size + 2 + token.size) % 2 == 1) bytes += byteArrayOf(0)
        bytes += ByteArray(4) // empty native OS and LAN manager strings (Unicode)
        return nb(smb1Header(0x73, smb1Flags2(true), 1) + byteArrayOf((words.size / 2).toByte()) + words + le16(bytes.size) + bytes)
    }

    data class Smb1Negotiate(val securityMode: Int, val extendedSecurity: Boolean, val domain: String?, val server: String?)

    /** An accepted SMB1 NEGOTIATE ("NT LM 0.12"), or null when the server refused SMBv1. */
    fun parseSmb1Negotiate(r: ByteArray): Smb1Negotiate? {
        if (r.size < 69 || r[0] != 0xFF.toByte() || r[1] != 'S'.code.toByte() || r[4] != 0x72.toByte()) return null
        if (u32(r, 5) != 0L || (r[32].toInt() and 0xff) != 17 || u16(r, 33) == 0xFFFF) return null
        val caps = u32(r, 52)
        val ext = caps and 0x80000000L != 0L
        var domain: String? = null; var server: String? = null
        if (!ext) {
            // Non-extended reply: challenge, then primary domain and server name.
            val unicode = u16(r, 10) and 0x8000 != 0
            var p = 69 + (r[66].toInt() and 0xff)
            fun str(): String? {
                val start = p
                if (unicode) {
                    while (p + 1 < r.size && !(r[p].toInt() == 0 && r[p + 1].toInt() == 0)) p += 2
                    if (p + 1 >= r.size) return null
                    return String(r, start, p - start, Charsets.UTF_16LE).also { p += 2 }
                }
                while (p < r.size && r[p].toInt() != 0) p++
                if (p >= r.size) return null
                return String(r, start, p - start, Charsets.ISO_8859_1).also { p += 1 }
            }
            domain = str()?.ifBlank { null }; server = str()?.ifBlank { null }
        }
        return Smb1Negotiate(r[35].toInt() and 0xff, ext, domain, server)
    }

    fun parseSmb1(r: ByteArray): Boolean = parseSmb1Negotiate(r) != null

    /** Native OS / LAN manager strings after the security blob of a SESSION_SETUP_ANDX reply. */
    fun parseSmb1SessionStrings(r: ByteArray): Map<String, String> {
        if (r.size < 43 || r[0] != 0xFF.toByte() || r[4] != 0x73.toByte() || (r[32].toInt() and 0xff) != 4) return emptyMap()
        var p = 43 + u16(r, 39)
        if (p % 2 == 1) p++
        val out = LinkedHashMap<String, String>()
        listOf("smb.nativeOs", "smb.lanman").forEach { k ->
            val start = p
            while (p + 1 < r.size && !(r[p].toInt() == 0 && r[p + 1].toInt() == 0)) p += 2
            if (p + 1 >= r.size) return out
            String(r, start, p - start, Charsets.UTF_16LE).trim().takeIf { it.isNotEmpty() }?.let { out[k] = it }
            p += 2
        }
        return out
    }

    /** Windows "major.minor.build" from an SMB1 native OS string, for hosts too old to send an NTLM version. */
    fun nativeOsVersion(s: String): String? {
        val build = Regex("\\b(\\d{4,5})\\b").findAll(s).map { it.groupValues[1].toInt() }.firstOrNull { it in 2195..30000 }
        return when {
            s.startsWith("Windows 5.0") -> "5.0.2195"
            s.startsWith("Windows 5.1") -> "5.1.2600"
            "Server 2003" in s -> "5.2.${build ?: 3790}"
            !s.startsWith("Windows") || build == null -> null
            build < 7600 -> "6.0.$build"
            build < 9200 -> "6.1.$build"
            build < 9600 -> "6.2.$build"
            build < 10240 -> "6.3.$build"
            else -> "10.0.$build"
        }
    }

    /** Dialect, signing, OS build and the computer's own names, from NEGOTIATE and the NTLM challenge. Nobody logs in. */
    fun smbIdentity(ip: String, port: Int = 445, timeoutMs: Int = 3000): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        runCatching {
            connect(ip, port, timeoutMs).use { s ->
                val inp = DataInputStream(s.getInputStream().buffered())
                s.getOutputStream().apply { write(smb2NegotiateRequest()); flush() }
                val neg = parseNegotiate(readNb(inp))
                f.putAll(neg)
                if (neg.isNotEmpty()) {
                    s.getOutputStream().apply { write(smb2SessionSetup(ntlmNegotiateToken())); flush() }
                    f.putAll(parseChallenge(readNb(inp)))
                }
            }
        }
        return f
    }

    fun smb(ip: String, port: Int = 445, timeoutMs: Int = 3000): Map<String, String> {
        val f = LinkedHashMap(smbIdentity(ip, port, timeoutMs))
        // SMBv1 (the WannaCry / EternalBlue surface). On SMB1-only hosts this is also where the OS comes from.
        runCatching {
            connect(ip, port, timeoutMs).use { s ->
                val inp = DataInputStream(s.getInputStream().buffered())
                s.getOutputStream().apply { write(smb1NegotiateRequest()); flush() }
                val neg = parseSmb1Negotiate(readNb(inp))
                f["smb.v1"] = (neg != null).toString()
                if (neg != null) {
                    f["smb.v1.dialect"] = "NT LM 0.12 accepted"
                    if ("smb.dialect" !in f) f["smb.dialect"] = "NT LM 0.12 (SMBv1 only)"
                    if ("smb.signing" !in f) f["smb.signing"] = when {
                        neg.securityMode and 0x08 != 0 -> "required"; neg.securityMode and 0x04 != 0 -> "enabled"; else -> "disabled"
                    }
                    neg.domain?.let { f.putIfAbsent("smb.domain", it) }
                    neg.server?.let { f.putIfAbsent("smb.netbios", it) }
                    if ("smb.osVersion" !in f && neg.extendedSecurity) {
                        s.getOutputStream().apply { write(smb1SessionSetup(ntlmNegotiateToken())); flush() }
                        val r = readNb(inp)
                        parseChallenge(r).forEach { (k, v) -> f.putIfAbsent(k, v) }
                        parseSmb1SessionStrings(r).forEach { (k, v) -> f.putIfAbsent(k, v) }
                        if ("smb.osVersion" !in f) f["smb.nativeOs"]?.let { nativeOsVersion(it) }?.let { f["smb.osVersion"] = it }
                    }
                }
            }
        }.onFailure { if (f.isNotEmpty() && "smb.v1" !in f) f["smb.v1"] = "false" }
        // Hosts that refuse the NTLM step still name themselves in a plain (non-extended) negotiate reply.
        if (f["smb.v1"] == "true" && "smb.netbios" !in f && "smb.domain" !in f) runCatching {
            connect(ip, port, timeoutMs).use { s ->
                val inp = DataInputStream(s.getInputStream().buffered())
                s.getOutputStream().apply { write(smb1NegotiateRequest(extended = false)); flush() }
                parseSmb1Negotiate(readNb(inp))?.let { n ->
                    n.domain?.let { f["smb.domain"] = it }
                    n.server?.let { f["smb.netbios"] = it }
                }
            }
        }
        return f
    }

    // ================================================================== RDP

    /** X.224 connection request with an RDP_NEG_REQ; returns (type, value): 2 = selected protocol, 3 = failure code. */
    fun rdpNegotiate(ip: String, port: Int, requested: Int, timeoutMs: Int = 2500): Pair<Int, Int>? = runCatching {
        connect(ip, port, timeoutMs).use { rdpHello(it, requested) }
    }.getOrNull()

    private fun rdpHello(s: Socket, requested: Int): Pair<Int, Int>? {
        val req = byteArrayOf(3, 0, 0, 19, 14, 0xE0.toByte(), 0, 0, 0, 0, 0, 1, 0, 8, 0) + le32(requested)
        s.getOutputStream().apply { write(req); flush() }
        val inp = DataInputStream(s.getInputStream())
        val tpkt = ByteArray(4); inp.readFully(tpkt)
        val len = ((tpkt[2].toInt() and 0xff) shl 8) or (tpkt[3].toInt() and 0xff)
        val d = ByteArray((len - 4).coerceIn(0, 512)); inp.readFully(d)
        return parseRdp(d)
    }

    /** Computer name from the certificate Windows makes for Remote Desktop. Ends after the TLS handshake, before any login. */
    fun rdpName(ip: String, port: Int, timeoutMs: Int = 2500): String? = runCatching {
        connect(ip, port, timeoutMs).use { raw ->
            if (rdpHello(raw, 3)?.first != 2) return null
            (trustAll.socketFactory.createSocket(raw, ip, port, true) as SSLSocket).use { s ->
                s.soTimeout = timeoutMs
                s.startHandshake()
                (s.session.peerCertificates.first() as X509Certificate).let { certFacts(port, it, arrayOf(it))["tls.$port.subject"] }
            }
        }
    }.getOrNull()

    fun parseRdp(d: ByteArray): Pair<Int, Int>? {
        if (d.size < 7 || (d[1].toInt() and 0xF0) != 0xD0) return null
        if (d.size < 15) return 0 to 0 // connection confirm without negotiation: legacy server
        return (d[7].toInt() and 0xff) to u32(d, 11).toInt()
    }

    fun rdp(ip: String, port: Int, timeoutMs: Int = 2500): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        val tlsOnly = rdpNegotiate(ip, port, 1, timeoutMs) ?: return f
        f["rdp.$port.nla"] = when {
            tlsOnly.first == 2 && tlsOnly.second == 1 -> "optional"
            tlsOnly.first == 3 && tlsOnly.second == 5 -> "required"
            tlsOnly.first == 3 && tlsOnly.second == 2 -> "optional" // TLS not allowed: legacy security only
            tlsOnly.first == 0 -> "optional"
            else -> "unknown"
        }
        val legacy = rdpNegotiate(ip, port, 0, timeoutMs)
        f["rdp.$port.stdsec"] = (legacy != null && ((legacy.first == 2 && legacy.second == 0) || legacy.first == 0)).toString()
        rdpName(ip, port, timeoutMs)?.let { f["rdp.$port.name"] = it }
        return f
    }

    // ================================================================== VNC

    /** Reads the security types a VNC server offers. Stops before choosing one. */
    fun vnc(ip: String, port: Int, timeoutMs: Int = 2500): Map<String, String> = runCatching {
        connect(ip, port, timeoutMs).use { s ->
            val inp = DataInputStream(s.getInputStream())
            val v = ByteArray(12); inp.readFully(v)
            val ver = String(v, Charsets.US_ASCII)
            if (!ver.startsWith("RFB ")) return emptyMap()
            val minor = ver.substring(8, 11).toIntOrNull() ?: 3
            val reply = if (minor >= 8) "RFB 003.008\n" else if (minor == 7) "RFB 003.007\n" else "RFB 003.003\n"
            s.getOutputStream().apply { write(reply.toByteArray()); flush() }
            val types: List<Int> = if (minor < 7) {
                listOf(inp.readInt())
            } else {
                val n = inp.readUnsignedByte()
                (0 until n).map { inp.readUnsignedByte() }
            }
            val names = types.map { when (it) { 0 -> "failed"; 1 -> "None"; 2 -> "VNC auth"; 16 -> "Tight"; 18 -> "TLS"; 19 -> "VeNCrypt"; 30 -> "Apple ARD"; else -> "type $it" } }
            mapOf(
                "vnc.$port.version" to ver.trim(),
                "vnc.$port.types" to names.joinToString(", "),
                "vnc.$port.auth" to if (1 in types) "none" else "required",
            )
        }
    }.getOrDefault(emptyMap())

    // ================================================================== databases & caches

    fun redis(ip: String, port: Int, timeoutMs: Int = 2000): Map<String, String> = runCatching {
        connect(ip, port, timeoutMs).use { s ->
            s.getOutputStream().apply { write("INFO server\r\n".toByteArray()); flush() }
            val r = String(s.getInputStream().readUpTo(8192), Charsets.ISO_8859_1)
            val f = LinkedHashMap<String, String>()
            when {
                r.startsWith("$") -> {
                    f["redis.$port.auth"] = "none"
                    Regex("redis_version:([0-9.]+)").find(r)?.let { f["redis.$port.version"] = it.groupValues[1]; f["ver.$port"] = "redis_version:${it.groupValues[1]}" }
                }
                r.startsWith("-NOAUTH") || (r.startsWith("-") && "auth" in r.lowercase()) -> f["redis.$port.auth"] = "required"
                r.startsWith("-DENIED") -> f["redis.$port.auth"] = "protected"
            }
            f
        }
    }.getOrDefault(emptyMap())

    fun memcached(ip: String, port: Int, timeoutMs: Int = 2000): Map<String, String> = runCatching {
        connect(ip, port, timeoutMs).use { s ->
            s.getOutputStream().apply { write("version\r\n".toByteArray()); flush() }
            val r = String(s.getInputStream().readUpTo(256), Charsets.ISO_8859_1).trim()
            Regex("^VERSION ([0-9.]+)").find(r)?.let { mapOf("memcached.$port.version" to it.groupValues[1], "ver.$port" to "memcached ${it.groupValues[1]}") }
                ?: emptyMap()
        }
    }.getOrDefault(emptyMap())

    fun elasticsearch(ip: String, port: Int, timeoutMs: Int = 2500): Map<String, String> {
        val r = request(ip, port, false, "GET", "/", timeoutMs, 8192) ?: return emptyMap()
        val f = LinkedHashMap<String, String>()
        if (r.status == 200 && "cluster_name" in r.body) {
            f["es.$port.auth"] = "none"
            Regex("\"cluster_name\"\\s*:\\s*\"([^\"]+)\"").find(r.body)?.let { f["es.$port.cluster"] = "cluster ${it.groupValues[1]}" }
            Regex("\"number\"\\s*:\\s*\"([0-9.]+)\"").find(r.body)?.let { f["ver.$port"] = "Elasticsearch ${it.groupValues[1]}" }
        } else if (r.status == 401) f["es.$port.auth"] = "required"
        return f
    }

    fun docker(ip: String, port: Int, timeoutMs: Int = 2500): Map<String, String> {
        val r = request(ip, port, false, "GET", "/version", timeoutMs, 8192) ?: return emptyMap()
        if (r.status != 200 || "ApiVersion" !in r.body) return emptyMap()
        val v = Regex("\"Version\"\\s*:\\s*\"([0-9.]+)").find(r.body)?.groupValues?.get(1) ?: "?"
        return mapOf("docker.$port.version" to v, "ver.$port" to "Docker $v")
    }

    // ================================================================== TTL

    /** Initial TTL from one ICMP echo via the system ping (64 = Unix-like, 128 = Windows, 255 = network gear). */
    fun ttl(ip: String): Int? = runCatching {
        val p = ProcessBuilder("ping", "-c", "1", "-W", "1", ip).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor()
        Regex("ttl=(\\d+)", RegexOption.IGNORE_CASE).find(out)?.groupValues?.get(1)?.toInt()
    }.getOrNull()
}
