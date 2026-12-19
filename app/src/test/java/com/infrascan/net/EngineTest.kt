package com.infrascan.net

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.SocketTimeoutException
import kotlin.concurrent.thread

class EngineTest {

    @Test fun subnetMath() {
        assertEquals("192.168.1.0", Subnet.networkOf("192.168.1.77", 24))
        val hosts = Subnet.hosts("192.168.1.77", 24)
        assertEquals(254, hosts.size)
        assertEquals("192.168.1.1", hosts.first())
        assertEquals("192.168.1.254", hosts.last())
        // /16 is clamped to the /22 around us
        assertEquals(1022, Subnet.hosts("10.0.5.9", 16).size)
        assertEquals("10.0.4.1", Subnet.hosts("10.0.5.9", 16).first())
    }

    @Test fun portSpecParsing() {
        assertEquals(listOf(22, 80, 8000, 8001, 8002), Ports.parse("80, 22,8000-8002"))
        assertEquals(listOf(1, 2), Ports.parse("2-1"))
        assertTrue(Ports.parse("abc").isEmpty())
        assertEquals(65535, Ports.forProfile(PortProfile.FULL).size)
    }

    /** The profiles must be the exact sets nmap scans (verified against `nmap --top-ports`). */
    @Test fun topPortsMatchNmap() {
        assertEquals(1000, TopPorts.top(1000).size)
        assertEquals(1000, TopPorts.top(1000).toSet().size)
        assertEquals(100, TopPorts.top(100).size)
        assertEquals(80 to "http", TopPorts.ranked.first())
        val top100 = TopPorts.top(100).toSet()
        val top1000 = TopPorts.top(1000).toSet()
        // The six ports nmap found on the user's Windows PC.
        listOf(135, 139, 445, 2179, 5357, 7070).forEach { assertTrue("$it in top1000", it in top1000) }
        listOf(135, 139, 445, 5357, 7070).forEach { assertTrue("$it in top100", it in top100) }
        assertTrue(2179 !in top100)
        // Discovery covers nmap's top 100 plus 2179 (Hyper-V) and the IoT extras.
        assertTrue(Ports.DISCOVERY.containsAll(top100))
        assertTrue(2179 in Ports.DISCOVERY && 62078 in Ports.DISCOVERY)
        assertEquals("vmrdp", Ports.name(2179))
        assertEquals("realserver", Ports.name(7070))
        assertEquals("wsdapi", Ports.name(5357))
        assertEquals("smb", Ports.name(445))
    }

    @Test fun serviceNamingFromBanners() {
        assertEquals("wsdapi (http)", Banner.refineService(5357, "HTTP/1.1 503 Service Unavailable\nServer: Microsoft-HTTPAPI/2.0"))
        assertEquals("http", Banner.refineService(80, "HTTP/1.1 200 OK"))
        assertEquals("http", Banner.refineService(8080, "HTTP/1.0 200 OK"))
        assertEquals("ssh", Banner.refineService(2222, "SSH-2.0-OpenSSH_8.9"))
        assertEquals("realserver", Banner.refineService(7070, null))
    }

    @Test fun errorClassification() {
        fun st(e: Throwable) = PortScanner.stateOf(PortScanner.classify(e))
        // Android libcore and desktop JVM wordings
        assertEquals(PortState.CLOSED, st(ConnectException("failed to connect to /10.0.0.5 (port 445) from /10.0.0.2 (port 40000) after 400ms: isConnected failed: ECONNREFUSED (Connection refused)")))
        assertEquals(PortState.CLOSED, st(ConnectException("Connection refused: no further information")))
        assertEquals(PortState.FILTERED, st(SocketTimeoutException("connect timed out")))
        assertEquals(PortState.FILTERED, st(NoRouteToHostException("EHOSTUNREACH (No route to host)")))
        assertEquals(PortState.FILTERED, st(ConnectException("ENETUNREACH (Network is unreachable)")))
        // Running out of sockets on our side is neither: it must be retried.
        assertEquals(4.toByte(), PortScanner.classify(IOException("socket failed: EMFILE (Too many open files)")))
    }

    @Test fun dnsRoundTrip() {
        val q = Dns.query("printer.local" to 1)
        val answer = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192.toByte(), 168.toByte(), 1, 50)
        val resp = q.copyOf().also { it[2] = 0x84.toByte(); it[7] = 1 } + answer
        val recs = Dns.parse(resp)
        assertEquals(1, recs.size)
        assertEquals("printer.local", recs[0].name)
        assertEquals("192.168.1.50", recs[0].data)
    }

    @Test fun randomizedMac() {
        assertTrue(Oui.isRandomized("DA:A1:19:00:00:01"))
        assertTrue(!Oui.isRandomized("00:1A:2B:00:00:01"))
        assertEquals("AA:BB:CC:DD:EE:FF", Oui.normalize("aa-bb-cc-dd-ee-ff"))
    }

    private fun sshServer(bind: String? = null): ServerSocket {
        val server = if (bind == null) ServerSocket(0) else ServerSocket(0, 50, java.net.InetAddress.getByName(bind))
        thread(isDaemon = true) {
            while (!server.isClosed) runCatching {
                server.accept().use { it.getOutputStream().write("SSH-2.0-OpenSSH_7.2p2 Ubuntu\r\n".toByteArray()) }
            }
        }
        return server
    }

    @Test fun tcpScanFindsOpenAndClosedPorts() = runBlocking<Unit> {
        // 127.0.0.2, not .1: the Gradle test worker listens on 127.0.0.1 near the same ephemeral
        // ports, and the banner probe must not write into its connection.
        val server = sshServer("127.0.0.2")
        val port = server.localPort
        val ports = (port - 150..port + 150).filter { it in 1..65535 }
        val t0 = System.currentTimeMillis()
        val r = PortScanner.scan("127.0.0.2", ports, timeoutMs = 300)
        server.close()
        println("loopback: ${ports.size} ports in ${System.currentTimeMillis() - t0} ms -> open=${r.open} closed=${r.closed.size} filtered=${r.filtered.size}")
        // Other services bound to all addresses may also answer; ours must be among them.
        val hit = r.open.first { it.port == port }
        assertEquals(port, hit.port)
        assertEquals("ssh", hit.service)
        assertTrue(hit.banner!!.startsWith("SSH-2.0-OpenSSH_7.2p2"))
        assertEquals(ports.size, r.scanned)
        assertTrue("closed ports must be reported as closed (RST), got ${r.closed.size}", r.closed.size > ports.size / 2)
    }

    @Test fun unansweredProbeIsFiltered() {
        // TEST-NET-1 is never routed: the SYN gets no reply, like a firewall drop.
        assertEquals(PortState.FILTERED, PortScanner.probe("192.0.2.1", 80, 300))
    }

    @Test fun multiHostScanKeepsResultsPerHost() = runBlocking<Unit> {
        val server = sshServer()
        val port = server.localPort
        val ports = listOf(port, port + 1, port + 2).filter { it <= 65535 }
        // 127.0.0.2 is also loopback; the server listens on all addresses.
        val res = PortScanner.scanHosts(listOf("127.0.0.1" to 300, "127.0.0.2" to 300), ports, grabBanners = false)
        server.close()
        assertEquals(setOf("127.0.0.1", "127.0.0.2"), res.keys)
        res.values.forEach { r ->
            assertEquals(listOf(port), r.open.map { it.port })
            assertEquals(ports.size, r.scanned)
        }
    }

    /**
     * Safe service checks against a real machine you own, printed for review:
     *   gradlew testDebugUnitTest --tests "*liveChecks*" -PscanTarget=127.0.0.2
     */
    @Test fun liveChecks() = runBlocking<Unit> {
        val target = System.getProperty("scanTarget")
        assumeTrue("set -PscanTarget to run", target != null)
        val r = PortScanner.scan(target!!, TopPorts.top(1000), timeoutMs = 400)
        println("open: ${r.open.map { "${it.port}/${it.service}" }}")
        val h = Host(ip = target, openPorts = r.open)
        val t = com.infrascan.vuln.Templates.FULL.copy(credentialed = false)
        val facts = ServiceChecks.collect(h, t, null)
        facts.toSortedMap().forEach { (k, v) -> println("  $k = ${v.take(140)}") }
        com.infrascan.vuln.Vuln.setDb(com.infrascan.vuln.CveDb.parse(java.io.File("src/main/assets/vulndb.json").readText()))
        val done = ServiceChecks.finish(h, facts, t)
        println("os: ${done.os} (${done.osSource}) · type ${done.type}")
        done.findings.forEach { println("  ${it.severity} ${it.pluginId} · ${it.title} :${it.port ?: "-"} · ${it.evidence ?: ""}") }
    }

    /**
     * Live check against a real machine. Run with:
     *   gradlew testDebugUnitTest --tests "*liveTarget*" -PscanTarget=<ip> -PexpectOpen=22,80
     */
    @Test fun liveTarget() = runBlocking<Unit> {
        val target = System.getProperty("scanTarget").orEmpty()
        assumeTrue("set -PscanTarget to run", target.isNotBlank())
        val t0 = System.currentTimeMillis()
        val r = PortScanner.scan(target, TopPorts.top(1000), timeoutMs = 350)
        println("LIVE $target top-1000 in ${System.currentTimeMillis() - t0} ms")
        println("LIVE open: " + r.open.joinToString { "${it.port}/${it.service}" + (it.banner?.let { b -> " [${b.take(50)}]" } ?: "") })
        println("LIVE closed=${r.closed.size} filtered=${r.filtered.size}")
        val nb = NameResolvers.netbiosSweep(listOf(target), 1500)
        println("LIVE netbios: ${nb[target]}")
        var answered = false
        PortScanner.probeMany(listOf(target), Discovery.SWEEP_PORTS, 600, 64) { _, _, st, _ -> if (st != PortState.FILTERED) answered = true }
        println("LIVE sweep sees host: $answered")
        System.getProperty("expectOpen")?.takeIf { it.isNotBlank() }?.let { exp ->
            assertEquals(exp.split(',').map { it.trim().toInt() }.sorted(), r.open.map { it.port })
        }
    }
}
