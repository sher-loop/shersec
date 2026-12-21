package com.infrascan.net

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.Collections
import kotlin.concurrent.thread

/**
 * A firewall that answers a port for every address, played by servers on loopback addresses: the "devices" and the empty
 * addresses all accept on the same port, as they do behind a transparent FTP proxy.
 */
class MiddleboxTest {
    private val open = Collections.synchronizedList(ArrayList<AutoCloseable>())

    @After fun close() = open.forEach { runCatching { it.close() } }

    /** Accepts on [ip]:[port]; [say] is sent on every connection (null: say nothing), then the line stays open for [holdMs]. */
    private fun listen(ip: String, port: Int, say: String?, holdMs: Long = 0): Int {
        val ss = ServerSocket(port, 20, InetAddress.getByName(ip)).also { open += it }
        thread(isDaemon = true) {
            while (!ss.isClosed) runCatching {
                val s = ss.accept()
                thread(isDaemon = true) {
                    s.use {
                        say?.let { t -> it.getOutputStream().write("$t\r\n".toByteArray()); it.getOutputStream().flush() }
                        if (holdMs > 0) Thread.sleep(holdMs)
                    }
                }
            }
        }
        return ss.localPort
    }

    private fun freePort(ip: String) = ServerSocket(0, 1, InetAddress.getByName(ip)).use { it.localPort }

    private fun result(ip: String, vararg open: OpenPort) = ip to PortScanResult(ip, open.toList(), emptyList(), emptyList())

    @Test fun portTheNetworkAnswersForEveryAddress() = runBlocking {
        val p = freePort("127.0.0.31")
        listen("127.0.0.31", p, null) // no FTP: the proxy hangs up
        listen("127.0.0.32", p, "220 vsFTPd 3.0.5 ready", 3000) // a real FTP server behind the proxy
        listen("127.0.0.33", p, "421 Service not available", 3000) // what some proxies say when nobody is there
        listen("127.0.0.41", p, null, 5000) // empty addresses: the proxy waits for an answer that never comes
        listen("127.0.0.42", p, null, 5000)
        val q = 80
        val results = mapOf(
            result("127.0.0.31", OpenPort(p, "ftp")),
            result("127.0.0.32", OpenPort(p, "ftp", "220 vsFTPd 3.0.5 ready"), OpenPort(q, "http")),
            result("127.0.0.33", OpenPort(p, "ftp", "421 Service not available")),
            result("127.0.0.34", OpenPort(q, "http")),
            result("127.0.0.35"),
        )
        val mb = Middlebox.check(results, listOf("127.0.0.40", "127.0.0.41", "127.0.0.42", "127.0.0.43"), ftpPorts = setOf(p), ftpWaitMs = 500)
        assertEquals(setOf(p), mb.proxied)
        assertEquals(emptyList<OpenPort>(), mb.results.getValue("127.0.0.31").open)
        assertEquals(listOf(p), mb.results.getValue("127.0.0.31").filtered)
        assertEquals(listOf(p, q), mb.results.getValue("127.0.0.32").open.map { it.port })
        assertEquals(emptyList<OpenPort>(), mb.results.getValue("127.0.0.33").open)
        assertEquals(setOf("127.0.0.31", "127.0.0.33"), mb.notes.keys)
        assertTrue(mb.notes.getValue("127.0.0.31"), mb.notes.getValue("127.0.0.31").startsWith("$p: a firewall or proxy"))
        assertSame("untouched", results.getValue("127.0.0.34"), mb.results.getValue("127.0.0.34"))
    }

    @Test fun ftpPortWithoutAnFtpServer() = runBlocking {
        val p = freePort("127.0.0.51")
        listen("127.0.0.51", p, null) // accepts and hangs up
        listen("127.0.0.52", p, "220 FileZilla Server", 2000) // slow to greet the first time: the banner was missed
        listen("127.0.0.53", p, "SSH-2.0-OpenSSH_9.6", 2000) // something else on the FTP port
        val results = mapOf(
            result("127.0.0.51", OpenPort(p, "ftp")),
            result("127.0.0.52", OpenPort(p, "ftp")),
            result("127.0.0.53", OpenPort(p, "ftp", "SSH-2.0-OpenSSH_9.6")),
        )
        // No empty addresses to compare with: only the FTP check runs.
        val mb = Middlebox.check(results, emptyList(), ftpPorts = setOf(p), ftpWaitMs = 1000)
        assertTrue(mb.proxied.isEmpty())
        assertEquals(emptyList<OpenPort>(), mb.results.getValue("127.0.0.51").open)
        assertEquals("$p: the connection was accepted, but no FTP server answered", mb.notes["127.0.0.51"])
        assertEquals("220 FileZilla Server", mb.results.getValue("127.0.0.52").open.single().banner)
        assertNull(mb.notes["127.0.0.52"])
        assertSame(results.getValue("127.0.0.53"), mb.results.getValue("127.0.0.53"))
    }

    @Test fun nothingChangesWhenEmptyAddressesStayEmpty() = runBlocking {
        val q = freePort("127.0.0.61")
        val results = (61..64).associate { result("127.0.0.$it", OpenPort(q, "http")) }
        val mb = Middlebox.check(results, listOf("127.0.0.70", "127.0.0.71", "127.0.0.72"))
        assertTrue(mb.proxied.isEmpty())
        assertTrue(mb.notes.isEmpty())
        results.forEach { (ip, r) -> assertSame(r, mb.results.getValue(ip)) }
    }

    @Test fun ftpRepliesAndSpread() {
        assertFalse(Middlebox.silentFtp("220 ProFTPD Server ready."))
        assertFalse(Middlebox.silentFtp("120 Service ready in 5 minutes"))
        assertTrue(Middlebox.silentFtp(null))
        assertTrue(Middlebox.silentFtp("421 Service not available, remote server has closed connection"))
        assertTrue(Middlebox.silentFtp("530-Access denied"))
        assertFalse("another service on port 21", Middlebox.silentFtp("SSH-2.0-dropbear"))
        assertEquals(listOf("b", "c", "d"), Middlebox.spread(listOf("a", "b", "c", "d"), 3))
        assertEquals(listOf("a", "b"), Middlebox.spread(listOf("a", "b"), 3))
        assertEquals(listOf("g", "n", "t"), Middlebox.spread(('a'..'z').map { "$it" }, 3))
    }
}
