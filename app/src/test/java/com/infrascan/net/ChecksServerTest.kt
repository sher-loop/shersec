package com.infrascan.net

import com.infrascan.vuln.CveDb
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import kotlin.concurrent.thread

/**
 * The safe checks end to end against small fake servers on loopback (127.0.0.2, away from the
 * Gradle worker on 127.0.0.1): what goes over the wire, what is parsed, which rules fire.
 */
class ChecksServerTest {
    companion object {
        private const val IP = "127.0.0.2"
        private val servers = ArrayList<ServerSocket>()

        @BeforeClass @JvmStatic fun db() {
            Vuln.setDb(CveDb.parse(File("src/main/assets/vulndb.json").readText()))
            Vuln.setRules(emptyList())
        }

        @AfterClass @JvmStatic fun close() = servers.forEach { runCatching { it.close() } }
    }

    private fun serve(handler: (Socket) -> Unit): Int {
        val ss = ServerSocket(0, 20, InetAddress.getByName(IP))
        servers += ss
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val s = runCatching { ss.accept() }.getOrNull() ?: break
                thread(isDaemon = true) { runCatching { s.use { it.soTimeout = 3000; handler(it) } } }
            }
        }
        return ss.localPort
    }

    private fun evaluate(port: OpenPort, facts: Map<String, String>) =
        Vuln.evaluate(Host(ip = IP, openPorts = listOf(port), facts = facts), Templates.FULL)

    @Test fun sshAlgorithmsFromKexinit() {
        val lists = listOf("curve25519-sha256,ecdh-sha2-nistp256", "rsa-sha2-512,ssh-ed25519",
            "chacha20-poly1305@openssh.com,aes128-ctr,aes128-cbc", "chacha20-poly1305@openssh.com,aes128-ctr,aes128-cbc",
            "hmac-sha2-256-etm@openssh.com,hmac-sha1", "hmac-sha2-256-etm@openssh.com,hmac-sha1", "none", "none", "", "")
        val payload = ByteArrayOutputStream().apply {
            write(20); write(ByteArray(16))
            lists.forEach { s -> val b = s.toByteArray(); write(ByteBuffer.allocate(4).putInt(b.size).array()); write(b) }
            write(0); write(ByteArray(4))
        }.toByteArray()
        var pad = 8 - (4 + 1 + payload.size) % 8
        if (pad < 4) pad += 8
        val port = serve { s ->
            val out = DataOutputStream(s.getOutputStream())
            out.write("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n".toByteArray())
            out.writeInt(1 + payload.size + pad); out.write(pad); out.write(payload); out.write(ByteArray(pad)); out.flush()
            BufferedReader(InputStreamReader(s.getInputStream())).readLine() // client ident
        }
        val f = Checks.ssh(IP, port)
        assertEquals("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", f["ssh.$port.ident"])
        assertEquals(lists[0], f["ssh.$port.kex"])
        assertTrue(f["ssh.$port.enc"]!!.contains("aes128-cbc"))
        val ids = evaluate(OpenPort(port, "ssh", f["ssh.$port.ident"]), f).map { it.pluginId }
        assertTrue(ids.toString(), "IS-SSH-TERRAPIN" in ids)
        assertTrue(ids.toString(), "IS-SSH-CBC" in ids)
        assertEquals("Ubuntu 20.04", OsGuess.ssh(f["ssh.$port.ident"]!!))
    }

    @Test fun webChecksReadOnlyRequests() {
        val seen = java.util.Collections.synchronizedList(ArrayList<String>())
        val port = serve { s ->
            val r = BufferedReader(InputStreamReader(s.getInputStream()))
            val line = r.readLine() ?: return@serve
            while (r.readLine()?.isNotEmpty() == true) Unit
            seen += line
            val (method, path) = line.split(' ').let { it[0] to it[1] }
            val resp = when {
                method == "OPTIONS" -> "HTTP/1.1 200 OK\r\nAllow: GET, POST, OPTIONS, TRACE, PUT\r\nContent-Length: 0\r\n\r\n"
                path == "/" -> {
                    val body = "<html><head><title>Admin Login</title></head><body><form><input type=\"password\" name=\"pw\"></form></body></html>"
                    "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nX-Powered-By: PHP/7.4.3\r\nContent-Type: text/html\r\n" +
                        "Set-Cookie: SESSIONID=abc; Path=/\r\nContent-Length: ${body.length}\r\n\r\n$body"
                }
                path == "/.git/HEAD" -> "HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\nref: refs/heads/main\n"
                else -> "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
            }
            s.getOutputStream().write(resp.toByteArray()); s.getOutputStream().flush()
        }
        val f = Checks.web(IP, port, tls = false, deep = true)
        val k = "http.$port"
        assertEquals("200", f["$k.status"])
        assertEquals("Admin Login", f["$k.title"])
        assertEquals("true", f["$k.loginForm"])
        assertEquals("true", f["$k.git"])
        assertTrue(f["$k.badCookies"]!!.startsWith("SESSIONID"))
        assertTrue(f["$k.missing"]!!.contains("Content-Security-Policy"))
        assertTrue(f["$k.methods"]!!.contains("TRACE"))
        // Only GET and OPTIONS were sent.
        assertTrue(seen.toString(), seen.all { it.startsWith("GET ") || it.startsWith("OPTIONS ") })

        val banner = "HTTP/1.1 200 OK | Server: Apache/2.4.49 (Unix) | X-Powered-By: PHP/7.4.3"
        val fs = evaluate(OpenPort(port, "http", banner), f)
        val ids = fs.map { it.pluginId }
        listOf("IS-WEB-GIT", "IS-WEB-LOGIN-HTTP", "IS-WEB-HEADERS", "IS-WEB-COOKIES", "IS-CVE-apache", "IS-CVE-php")
            .forEach { assertTrue("$it in $ids", it in ids) }
        val apache = fs.single { it.pluginId == "IS-CVE-apache" }
        assertTrue("Apache 2.4.49 path traversal is known exploited", apache.kev && "CVE-2021-41773" in apache.cves)
    }

    @Test fun vncSecurityTypes() {
        val port = serve { s ->
            s.getOutputStream().write("RFB 003.008\n".toByteArray())
            val v = ByteArray(12); java.io.DataInputStream(s.getInputStream()).readFully(v)
            s.getOutputStream().write(byteArrayOf(2, 1, 2)); s.getOutputStream().flush() // None + VNC auth
            Thread.sleep(200)
        }
        val f = Checks.vnc(IP, port)
        assertEquals("none", f["vnc.$port.auth"])
        assertTrue(evaluate(OpenPort(port, "vnc", "RFB 003.008"), f).any { it.pluginId == "IS-VNC-NOAUTH" && it.severity == Severity.CRITICAL })
    }

    @Test fun redisWithAndWithoutPassword() {
        val open = serve { s ->
            BufferedReader(InputStreamReader(s.getInputStream())).readLine()
            val body = "# Server\r\nredis_version:6.0.9\r\nredis_mode:standalone\r\n"
            s.getOutputStream().write("$${body.length}\r\n$body\r\n".toByteArray())
        }
        val locked = serve { s ->
            BufferedReader(InputStreamReader(s.getInputStream())).readLine()
            s.getOutputStream().write("-NOAUTH Authentication required.\r\n".toByteArray())
        }
        val a = Checks.redis(IP, open)
        assertEquals("none", a["redis.$open.auth"]); assertEquals("6.0.9", a["redis.$open.version"])
        assertEquals("required", Checks.redis(IP, locked)["redis.$locked.auth"])
        val ids = evaluate(OpenPort(open, "redis"), a).map { it.pluginId }
        assertTrue(ids.toString(), "IS-REDIS-NOAUTH" in ids)
    }

    @Test fun rdpNlaNegotiation() {
        // Answers every RDP_NEG_REQ with HYBRID_REQUIRED_BY_SERVER (code 5), like a server that enforces NLA.
        val port = serve { s ->
            val req = ByteArray(19); java.io.DataInputStream(s.getInputStream()).readFully(req)
            s.getOutputStream().write(byteArrayOf(3, 0, 0, 19, 14, 0xD0.toByte(), 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0))
        }
        val f = Checks.rdp(IP, port)
        assertEquals("required", f["rdp.$port.nla"])
        assertEquals("false", f["rdp.$port.stdsec"])
    }
}
