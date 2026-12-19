package com.infrascan.web

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class HttpRequest(
    val method: String,
    val path: String,
    val query: Map<String, String>,
    /** Lower-case header names. */
    val headers: Map<String, String>,
    val body: ByteArray,
    val remote: String,
) {
    fun header(name: String): String? = headers[name.lowercase()]

    fun cookie(name: String): String? = header("cookie")?.split(';')?.map { it.trim() }
        ?.firstOrNull { it.startsWith("$name=") }?.substringAfter('=')

    val keepAlive: Boolean get() = header("connection")?.equals("close", ignoreCase = true) != true

    fun bodyText(): String = String(body, Charsets.UTF_8)
}

class HttpResponse(val status: Int, val type: String, val body: ByteArray) {
    val headers = LinkedHashMap<String, String>()

    fun header(k: String, v: String) = apply { headers[k] = v }

    companion object {
        fun json(o: Any, status: Int = 200) = HttpResponse(status, "application/json; charset=utf-8", o.toString().toByteArray())
        fun text(s: String, status: Int = 200) = HttpResponse(status, "text/plain; charset=utf-8", s.toByteArray())
        fun error(status: Int, msg: String) = json(JSONObject().put("error", msg), status)
    }
}

/**
 * Minimal HTTP/1.1 server for the LAN web panel: keep-alive, Content-Length bodies only,
 * strict limits on header size, body size and concurrent connections. [stop] drops every open
 * connection too: a browser keeps one alive for its polling, and closing only the listening
 * socket would leave that connection served.
 */
class HttpServer(
    private val bind: InetAddress,
    private val port: Int,
    private val handler: (HttpRequest) -> HttpResponse,
    maxConnections: Int = 24,
) {
    private val server = ServerSocket()
    private val pool = ThreadPoolExecutor(
        2, maxConnections, 30, TimeUnit.SECONDS, SynchronousQueue(),
        { r -> Thread(r, "shersec-http-worker").apply { isDaemon = true } },
    )
    private val conns: MutableSet<Socket> = ConcurrentHashMap.newKeySet()
    @Volatile private var closed = false
    @Volatile private var accepting = false

    val localPort: Int get() = server.localPort

    /** False once stopped, or when the listening socket has failed. */
    val running: Boolean get() = !closed && accepting

    /** Client connections open right now. */
    val connections: Int get() = conns.size

    fun start(): HttpServer {
        try {
            server.reuseAddress = true
            server.bind(InetSocketAddress(bind, port), 32)
        } catch (e: IOException) {
            runCatching { server.close() }
            pool.shutdownNow()
            throw e
        }
        accepting = true
        thread(isDaemon = true, name = "shersec-http") { acceptLoop() }
        return this
    }

    /** Stops listening and closes every open connection. Returns at once. */
    fun stop() {
        closed = true
        runCatching { server.close() }
        conns.toList().forEach { runCatching { it.close() } }
        conns.clear()
        pool.shutdownNow()
    }

    private fun acceptLoop() {
        var errors = 0
        try {
            while (!closed) {
                val s = try {
                    server.accept()
                } catch (_: IOException) {
                    if (closed || server.isClosed || ++errors > 20) break
                    runCatching { Thread.sleep(250) }
                    continue
                }
                errors = 0
                conns.add(s)
                // stop() may have run between accept() and add(): it would have missed this socket.
                if (closed) { conns.remove(s); runCatching { s.close() }; break }
                try {
                    pool.execute { try { serve(s) } finally { conns.remove(s) } }
                } catch (_: RejectedExecutionException) {
                    conns.remove(s); runCatching { s.close() }
                }
            }
        } catch (_: Exception) {
            // Never let the accept thread take the app down.
        } finally {
            accepting = false
        }
    }

    private class BadRequest(val status: Int, msg: String) : Exception(msg)

    private fun serve(sock: Socket) = try {
        sock.use { s ->
            s.soTimeout = 20_000
            s.tcpNoDelay = true
            val inp = BufferedInputStream(s.getInputStream(), 8192)
            val out = BufferedOutputStream(s.getOutputStream(), 16384)
            val remote = (s.remoteSocketAddress as? InetSocketAddress)?.address?.hostAddress ?: "?"
            for (n in 0 until 200) {
                if (closed) return@use
                val req = try {
                    read(inp, remote) ?: return@use
                } catch (e: BadRequest) {
                    write(out, HttpResponse.text(e.message ?: "Bad request", e.status), head = false, keep = false)
                    return@use
                } catch (_: IOException) {
                    return@use
                }
                // A request that arrives while the panel is stopping gets no answer.
                if (closed) return@use
                val resp = try { handler(req) } catch (_: Exception) { HttpResponse.error(500, "Internal error") }
                val keep = req.keepAlive && n < 199 && !closed
                try { write(out, resp, req.method == "HEAD", keep) } catch (_: IOException) { return@use }
                if (!keep) return@use
            }
        }
    } catch (_: Exception) {
        // The socket was closed under us (stop(), or the client left): nothing to answer.
    }

    private fun read(inp: InputStream, remote: String): HttpRequest? {
        val buf = ByteArrayOutputStream(512)
        var last = 0
        while (true) {
            val b = inp.read()
            if (b < 0) { if (buf.size() == 0) return null else throw IOException("EOF in headers") }
            buf.write(b)
            last = (last shl 8) or b
            if (last == 0x0D0A0D0A) break
            if (buf.size() > MAX_HEAD) throw BadRequest(431, "Request headers too large")
        }
        val lines = String(buf.toByteArray(), Charsets.ISO_8859_1).split("\r\n")
        val first = lines.first().split(' ')
        if (first.size != 3 || !first[2].startsWith("HTTP/1.")) throw BadRequest(400, "Bad request line")
        val method = first[0].uppercase()
        val target = first[1]
        if (!target.startsWith("/")) throw BadRequest(400, "Bad request target")
        val headers = LinkedHashMap<String, String>()
        for (l in lines.drop(1)) {
            if (l.isEmpty()) continue
            val i = l.indexOf(':')
            if (i <= 0) throw BadRequest(400, "Bad header")
            val k = l.substring(0, i).trim().lowercase()
            val v = l.substring(i + 1).trim()
            headers[k] = headers[k]?.let { "$it, $v" } ?: v
            if (headers.size > 100) throw BadRequest(431, "Too many headers")
        }
        if ("transfer-encoding" in headers) throw BadRequest(501, "Chunked request bodies are not supported")
        val len = headers["content-length"]?.let { it.toIntOrNull() ?: throw BadRequest(400, "Bad Content-Length") } ?: 0
        if (len < 0 || len > MAX_BODY) throw BadRequest(413, "Request body too large")
        val body = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(body, off, len - off)
            if (r < 0) throw IOException("EOF in body")
            off += r
        }
        val path = decodePath(target.substringBefore('?'))
        val query = target.substringAfter('?', "").split('&').filter { it.isNotEmpty() }.associate { kv ->
            val k = runCatching { URLDecoder.decode(kv.substringBefore('='), "UTF-8") }.getOrDefault("")
            val v = runCatching { URLDecoder.decode(kv.substringAfter('=', ""), "UTF-8") }.getOrDefault("")
            k to v
        }
        return HttpRequest(method, path, query, headers, body, remote)
    }

    private fun write(out: OutputStream, r: HttpResponse, head: Boolean, keep: Boolean) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(r.status).append(' ').append(reason(r.status)).append("\r\n")
        sb.append("Content-Type: ").append(r.type).append("\r\n")
        sb.append("Content-Length: ").append(r.body.size).append("\r\n")
        sb.append("Connection: ").append(if (keep) "keep-alive" else "close").append("\r\n")
        r.headers.forEach { (k, v) -> sb.append(k).append(": ").append(v.replace("\r", "").replace("\n", "")).append("\r\n") }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        if (!head) out.write(r.body)
        out.flush()
    }

    companion object {
        const val MAX_HEAD = 16 * 1024
        const val MAX_BODY = 64 * 1024

        /** Percent-decoding for paths ('+' stays a plus). */
        fun decodePath(p: String): String {
            if ('%' !in p) return p
            val out = ByteArrayOutputStream()
            var i = 0
            while (i < p.length) {
                val c = p[i]
                if (c == '%' && i + 2 < p.length) {
                    val v = p.substring(i + 1, i + 3).toIntOrNull(16)
                    if (v != null) { out.write(v); i += 3; continue }
                }
                out.write(c.toString().toByteArray(Charsets.UTF_8))
                i++
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }

        fun reason(s: Int) = when (s) {
            200 -> "OK"; 204 -> "No Content"; 302 -> "Found"; 304 -> "Not Modified"
            400 -> "Bad Request"; 401 -> "Unauthorized"; 403 -> "Forbidden"; 404 -> "Not Found"
            405 -> "Method Not Allowed"; 409 -> "Conflict"; 413 -> "Payload Too Large"; 421 -> "Misdirected Request"
            429 -> "Too Many Requests"; 431 -> "Request Header Fields Too Large"; 500 -> "Internal Server Error"
            501 -> "Not Implemented"; 503 -> "Service Unavailable"
            else -> "Status"
        }
    }
}
