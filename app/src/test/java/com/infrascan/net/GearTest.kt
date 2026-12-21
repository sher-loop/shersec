package com.infrascan.net

import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

class GearTest {
    companion object {
        private val servers = ArrayList<ServerSocket>()
        @AfterClass @JvmStatic fun close() = servers.forEach { runCatching { it.close() } }

        fun fortigate(facts: Map<String, String> = emptyMap()) = Host(
            ip = "10.9.0.1", isGateway = true,
            openPorts = listOf(OpenPort(443, "https", "TLS: TLSv1.3"), OpenPort(10443, "https", "TLS: TLSv1.3")),
            facts = mapOf(
                "tls.443.subject" to "FGT60FTK2009ABCD", "tls.443.org" to "Fortinet", "tls.443.issuerOrg" to "Fortinet",
                "http.443.server" to "xxxxxxxx-xxxxx", "http.10443.landing" to "/remote/login?lang=en",
            ) + facts,
        )

        fun ciscoSwitch(ports: List<OpenPort> = emptyList()) = Host(
            ip = "10.9.0.20", openPorts = ports,
            extra = mapOf("SNMP" to "community 'public' answers",
                "sysDescr" to "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(4)E10, RELEASE SOFTWARE (fc2)"),
        )
    }

    @Test fun fortigateFromCertificateAndHeader() {
        val h = fortigate(mapOf("snmp.firmware" to "v7.2.5,build1517,230606 (GA.F)"))
        val g = Gear.identify(h)!!
        assertEquals("fortinet", g.key)
        assertEquals(DeviceType.FIREWALL, g.kind)
        assertEquals("FGT60F", g.model)
        assertEquals("7.2.5", g.firmware)
        assertEquals("FortiOS 7.2.5", g.firmwareLabel)
        assertEquals("TLS certificate", g.source)
        assertEquals("Fortinet FortiGate", g.name)
        assertEquals(DeviceType.FIREWALL, Classifier.guess(h))
        assertEquals("FortiOS 7.2.5" to "TLS certificate", OsGuess.guess(h))
        val ex = Gear.extras(h, g)
        assertEquals("Fortinet FortiGate (TLS certificate)", ex[Gear.DEVICE])
        assertEquals("FortiOS 7.2.5", ex[Gear.FIRMWARE])
        assertEquals("FGT60F", ex["Model"])
    }

    @Test fun sophosFromItsLoginPath() {
        val h = Host(ip = "10.9.0.1", isGateway = true, openPorts = listOf(OpenPort(4444, "https")),
            facts = mapOf("http.4444.landing" to "/webconsole/webpages/login.jsp"))
        val g = Gear.identify(h)!!
        assertEquals("sophos", g.key)
        assertEquals("Sophos Firewall", g.name)
        assertEquals(DeviceType.FIREWALL, Classifier.guess(h))
        assertEquals("Sophos webadmin", Gear.portalOf("/webconsole/webpages/login.jsp"))
    }

    @Test fun ciscoSwitchFromSnmp() {
        val h = ciscoSwitch()
        val g = Gear.identify(h)!!
        assertEquals("cisco-ios", g.key)
        assertEquals(DeviceType.SWITCH, g.kind)
        assertEquals("C2960X", g.model)
        assertEquals("15.2(4)E10", g.firmware)
        assertEquals("SNMP", g.source)
        assertEquals(DeviceType.SWITCH, Classifier.guess(h))
        assertEquals("Cisco IOS 15.2(4)E10" to "SNMP", OsGuess.guess(h))
    }

    @Test fun ciscoWithSmartInstallIsASwitch() {
        val h = Host(ip = "10.9.0.21", openPorts = listOf(OpenPort(80, "http"), OpenPort(4786, "smart-install")),
            facts = mapOf("http.80.server" to "cisco-IOS", "http.80.realm" to "level_15_access"))
        val g = Gear.identify(h)!!
        assertEquals(DeviceType.SWITCH, g.kind)
        assertEquals("Cisco Catalyst switch", g.name)
        assertEquals(DeviceType.SWITCH, Classifier.guess(h))
        assertEquals(DeviceType.ROUTER, Gear.identify(h.copy(openPorts = h.openPorts.take(1)))!!.kind)
        assertEquals(DeviceType.SWITCH, Gear.kindHint(Host(ip = "10.9.0.22", openPorts = listOf(OpenPort(4786, "smart-install")))))
    }

    @Test fun ciscoAsaBeforeIos() {
        val h = Host(ip = "10.9.0.2", extra = mapOf("sysDescr" to "Cisco Adaptive Security Appliance Version 9.8(4)25"))
        val g = Gear.identify(h)!!
        assertEquals("cisco-asa", g.key)
        assertEquals("9.8(4)25", g.firmware)
    }

    @Test fun unifiAccessPointFromDiscovery() {
        val h = Host(ip = "10.9.0.30", openPorts = listOf(OpenPort(22, "ssh", "SSH-2.0-dropbear_2019.78")),
            facts = mapOf("ubnt.model" to "U6-LR", "ubnt.platform" to "U6LR", "ubnt.firmware" to "UAP6.MT7621.v6.5.62.14787.230927.1404"))
        val g = Gear.identify(h)!!
        assertEquals("ubiquiti", g.key)
        assertEquals(DeviceType.ACCESS_POINT, g.kind)
        assertEquals("Ubiquiti UniFi access point", g.name)
        assertEquals("U6-LR", g.model)
        assertEquals("6.5.62", g.firmware)
        assertEquals(DeviceType.ACCESS_POINT, Classifier.guess(h))
        assertEquals("UniFi 6.5.62" to "Ubiquiti discovery", OsGuess.guess(h))
        // A switch has no system name of its own here: the maker names the firmware.
        val usw = Host(ip = "10.9.0.31", facts = mapOf("ubnt.model" to "USW-24-PoE", "ubnt.firmware" to "USW.MT7621.v6.5.59.14777.230818.1006"))
        assertEquals(DeviceType.SWITCH, Gear.identify(usw)!!.kind)
        assertEquals("Ubiquiti firmware 6.5.59" to "Ubiquiti discovery", OsGuess.guess(usw))
    }

    @Test fun unifiControllerKeepsItsOwnType() {
        val h = Host(ip = "10.9.0.40", openPorts = listOf(OpenPort(135, "msrpc"), OpenPort(445, "smb"), OpenPort(8443, "https")),
            facts = mapOf("http.8443.title" to "UniFi Network", "unifi.8443.version" to "7.4.162"))
        val g = Gear.identify(h)!!
        assertNull(g.kind)
        assertEquals("7.4.162", g.firmware)
        assertEquals(DeviceType.COMPUTER, Classifier.guess(h))
    }

    @Test fun mikrotikFromFtpBanner() {
        val h = Host(ip = "10.9.0.3", openPorts = listOf(OpenPort(21, "ftp", "220 MikroTik FTP server (MikroTik 6.40.5) ready"), OpenPort(8291, "winbox")))
        val g = Gear.identify(h)!!
        assertEquals("mikrotik", g.key)
        assertEquals("6.40.5", g.firmware)
        assertEquals("RouterOS 6.40.5", g.firmwareLabel)
        assertEquals(DeviceType.ROUTER, Classifier.guess(h))
    }

    @Test fun tplinkAccessPointFromUpnp() {
        val h = Host(ip = "10.9.0.50", extra = mapOf("Manufacturer" to "TP-Link", "Model" to "EAP245", "UPnP type" to "WLANAccessPointDevice"))
        val g = Gear.identify(h)!!
        assertEquals(DeviceType.ACCESS_POINT, g.kind)
        assertEquals("EAP245", g.model)
        assertEquals(DeviceType.ACCESS_POINT, Classifier.guess(h))
    }

    @Test fun otherDevicesAreNotGear() {
        val printer = Host(ip = "10.9.0.60", vendor = "HP Inc.", openPorts = listOf(OpenPort(9100, "jetdirect"), OpenPort(80, "http")),
            extra = mapOf("Manufacturer" to "HP", "Model" to "HP LaserJet Pro M404dn"))
        assertNull(Gear.identify(printer))
        assertEquals(DeviceType.PRINTER, Classifier.guess(printer))
        val pc = Host(ip = "10.9.0.61", openPorts = listOf(OpenPort(135, "msrpc"), OpenPort(445, "smb"), OpenPort(3389, "rdp")))
        assertNull(Gear.identify(pc))
        assertFalse(Gear.suspect(pc))
        assertTrue(Gear.suspect(Host(ip = "10.9.0.1", isGateway = true)))
        assertTrue(Gear.suspect(Host(ip = "10.9.0.62", openPorts = listOf(OpenPort(4786, "smart-install")))))
    }

    @Test fun makerFromTheMacIsWeak() {
        val ap = Host(ip = "10.9.0.70", vendor = "Ubiquiti Inc", mac = "74:83:c2:00:00:01")
        val g = Gear.identify(ap)!!
        assertTrue(g.weak)
        assertEquals("MAC maker", g.source)
        assertEquals(DeviceType.ACCESS_POINT, Classifier.guess(ap))
        // The gateway's maker taken from the Wi-Fi BSSID is the access point's, not the gateway's.
        assertNull(Gear.identify(Host(ip = "10.9.0.1", isGateway = true, vendor = "Fortinet, Inc. (from BSSID)")))
        assertEquals(DeviceType.FIREWALL, Classifier.guess(Host(ip = "10.9.0.1", isGateway = true, vendor = "Fortinet, Inc.")))
    }

    @Test fun switchFromGenericSnmp() {
        val h = Host(ip = "10.9.0.80", extra = mapOf("SNMP" to "community 'public' answers", "sysDescr" to "24-port Gigabit Smart Managed Switch"),
            facts = mapOf("snmp.bridgePorts" to "26", "snmp.services" to "2"))
        assertNull(Gear.identify(h))
        assertEquals(DeviceType.SWITCH, Gear.kindHint(h))
        assertEquals(DeviceType.SWITCH, Classifier.guess(h))
    }

    @Test fun redirectPaths() {
        assertEquals("/remote/login?lang=en", Checks.sameHostPath("/remote/login?lang=en", "10.9.0.1", 10443, true))
        assertEquals("/remote/login?lang=en", Checks.sameHostPath("https://10.9.0.1:10443/remote/login?lang=en", "10.9.0.1", 10443, true))
        assertEquals("/login.html", Checks.sameHostPath("login.html", "10.9.0.1", 80, false))
        assertNull(Checks.sameHostPath("https://example.com/x", "10.9.0.1", 443, true))
        assertNull(Checks.sameHostPath("http://10.9.0.1/x", "10.9.0.1", 443, true))
        assertNull(Checks.sameHostPath("https://10.9.0.1:8443/x", "10.9.0.1", 443, true))
        assertNull(Checks.sameHostPath("//10.9.0.1/x", "10.9.0.1", 443, true))
        assertEquals("/login", Checks.jsRedirect("<html><script>top.location=\"/login\";</script></html>"))
        assertEquals("/webconsole/webpages/login.jsp",
            Checks.jsRedirect("<meta http-equiv=\"refresh\" content=\"0; URL='/webconsole/webpages/login.jsp'\">"))
        assertNull(Checks.jsRedirect("<html><body>Hello</body></html>"))
    }

    /** A fake firewall admin page on loopback: "/" redirects to the login page, which names the maker. */
    @Test fun webCheckFollowsTheLoginRedirect() {
        val ss = ServerSocket(0, 20, InetAddress.getByName("127.0.0.2"))
        servers += ss
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val s = runCatching { ss.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching {
                        s.use {
                            // Read the whole request first: closing with unread bytes resets the connection on Windows.
                            val rd = it.getInputStream().bufferedReader()
                            val line = rd.readLine().orEmpty()
                            while (rd.readLine()?.isNotEmpty() == true) Unit
                            val resp = if (line.startsWith("GET / ")) "HTTP/1.1 302 Found\r\nLocation: /webconsole/webpages/login.jsp\r\nContent-Length: 0\r\n\r\n"
                            else "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Sophos</title></head><body>login</body></html>"
                            it.getOutputStream().write(resp.toByteArray()); it.getOutputStream().flush()
                        }
                    }
                }
            }
        }
        val f = Checks.web("127.0.0.2", ss.localPort, tls = false, deep = false)
        val p = ss.localPort
        assertEquals("302", f["http.$p.status"])
        assertEquals("/webconsole/webpages/login.jsp", f["http.$p.landing"])
        assertEquals("Sophos", f["http.$p.title"])
        val g = Gear.identify(Host(ip = "127.0.0.2", openPorts = listOf(OpenPort(p, "http")), facts = f))
        assertNotNull(g)
        assertEquals("sophos", g!!.key)
    }
}
