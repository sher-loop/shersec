package com.infrascan.vuln

import com.infrascan.net.Gear
import com.infrascan.net.GearTest
import com.infrascan.net.Host
import com.infrascan.net.OpenPort
import com.infrascan.net.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

class GearPluginsTest {
    companion object {
        @BeforeClass @JvmStatic fun db() {
            Vuln.setDb(CveDb.parse(File("src/main/assets/vulndb.json").readText()))
            Vuln.setRules(emptyList())
        }
    }

    private fun eval(h: Host, t: ScanTemplate = Templates.GEAR) = Vuln.evaluate(h, t).associateBy { it.pluginId }

    @Test fun everyAdvisoryCveIsKnownExploited() {
        GearPlugins.ADVISORY_CVES.forEach { assertNotNull("$it is not in CISA KEV", Vuln.db.kev(it)) }
    }

    @Test fun templates() {
        assertTrue(Family.NETWORK in Templates.GEAR.families && Family.WIFI in Templates.GEAR.families)
        assertFalse(Family.WIFI in Templates.BASIC.families)
        assertFalse(Family.WIFI in Templates.DISCOVERY.families)
        assertTrue(Family.WIFI in Templates.ALL_IN_ONE.families)
        assertTrue(listOf(4786, 8291, 8728, 10443, 4444).all { it in Templates.ALL_IN_ONE.ports.orEmpty() })
        assertEquals(Templates.GEAR, Templates.byId("x-gear"))
    }

    @Test fun smartInstallIsCritical() {
        val f = eval(Host(ip = "10.9.0.20", openPorts = listOf(OpenPort(4786, "smart-install"))))["IS-GEAR-SMI"]!!
        assertEquals(Severity.CRITICAL, f.severity)
        assertTrue(f.kev)
        assertTrue(f.confirmed)
        assertEquals(4786, f.port)
    }

    @Test fun fortigateWithUnknownFirmware() {
        val h = GearTest.fortigate(mapOf("gear.10443.portal" to "FortiGate SSL-VPN", "gear.10443.path" to "/remote/login"))
        val fs = eval(h)
        val vpn = fs["IS-GEAR-FORTIOS-VPN"]!!
        assertEquals(Severity.MEDIUM, vpn.severity)
        assertFalse(vpn.confirmed)
        assertTrue(vpn.kev)
        assertEquals(10443, vpn.port)
        assertTrue("could not be read" in vpn.detail)
        assertEquals(Severity.MEDIUM, fs["IS-GEAR-FORTIOS-ADMIN"]!!.severity)
        assertEquals(443, fs["IS-GEAR-FORTIOS-ADMIN"]!!.port)
        assertEquals(Severity.INFO, fs["IS-GEAR-VPN"]!!.severity)
        assertEquals(Severity.LOW, fs["IS-GEAR-MGMT"]!!.severity)
    }

    @Test fun fortigateFirmwareDecides() {
        val portal = mapOf("gear.10443.portal" to "FortiGate SSL-VPN", "gear.10443.path" to "/remote/login")
        val fixed = eval(GearTest.fortigate(portal + ("snmp.firmware" to "v7.2.7,build1577,240131 (GA.M)")))
        assertNull(fixed["IS-GEAR-FORTIOS-VPN"])
        assertNull(fixed["IS-GEAR-FORTIOS-ADMIN"])
        val old = eval(GearTest.fortigate(portal + ("snmp.firmware" to "v7.0.12,build0523,230601 (GA.F)")))
        assertEquals(Severity.CRITICAL, old["IS-GEAR-FORTIOS-VPN"]!!.severity)
        assertFalse(old["IS-GEAR-FORTIOS-VPN"]!!.confirmed)
        assertTrue("FortiOS 7.0.12" in old["IS-GEAR-FORTIOS-VPN"]!!.evidence!!)
        assertEquals(Severity.CRITICAL, old["IS-GEAR-FORTIOS-ADMIN"]!!.severity)
    }

    @Test fun mikrotikWinbox() {
        fun mt(v: String) = Host(ip = "10.9.0.3", openPorts = listOf(OpenPort(21, "ftp", "220 MikroTik FTP server (MikroTik $v) ready"), OpenPort(8291, "winbox")))
        assertEquals(Severity.CRITICAL, eval(mt("6.40.5"))["IS-GEAR-WINBOX"]!!.severity)
        assertEquals(Severity.CRITICAL, eval(mt("6.41.3"))["IS-GEAR-WINBOX"]!!.severity)
        assertNull(eval(mt("6.40.8"))["IS-GEAR-WINBOX"])
        assertNull(eval(mt("6.49.10"))["IS-GEAR-WINBOX"])
    }

    @Test fun unifiControllerLog4Shell() {
        fun ctl(v: String) = Host(ip = "10.9.0.40", openPorts = listOf(OpenPort(8443, "https", "TLS: TLSv1.2")),
            facts = mapOf("http.8443.title" to "UniFi Network", "unifi.8443.version" to v))
        val f = eval(ctl("6.2.26"))["IS-GEAR-UNIFI-LOG4J"]!!
        assertEquals(Severity.CRITICAL, f.severity)
        assertEquals(8443, f.port)
        assertNull(eval(ctl("7.4.162"))["IS-GEAR-UNIFI-LOG4J"])
    }

    @Test fun sophosPortal() {
        val h = Host(ip = "10.9.0.1", isGateway = true, openPorts = listOf(OpenPort(443, "https", "TLS: TLSv1.2")),
            facts = mapOf("http.443.landing" to "/userportal/webpages/myaccount/login.jsp"))
        val f = eval(h)["IS-GEAR-SOPHOS"]!!
        assertEquals(Severity.MEDIUM, f.severity)
        assertTrue("Sophos user portal" in f.evidence!!)
    }

    @Test fun adminPageOverHttpOnAnyGear() {
        val f = eval(GearTest.ciscoSwitch(listOf(OpenPort(80, "http"), OpenPort(22, "ssh"))))
        assertEquals("Admin page over HTTP only", f["IS-ROUTER-HTTP"]!!.title)
        assertNotNull(f["IS-GEAR-MGMT"])
        // Not on a switch that also offers HTTPS.
        assertNull(eval(GearTest.ciscoSwitch(listOf(OpenPort(80, "http"), OpenPort(443, "https"))))["IS-ROUTER-HTTP"])
    }

    @Test fun pptpRouterOsApiAndInterception() {
        val h = Host(ip = "10.9.0.1", isGateway = true, openPorts = listOf(OpenPort(1723, "pptp"), OpenPort(8728, "mikrotik-api")),
            extra = mapOf(Gear.INTERCEPTED to "21"))
        val f = eval(h)
        assertEquals(Severity.MEDIUM, f["IS-GEAR-PPTP"]!!.severity)
        assertEquals(Severity.MEDIUM, f["IS-GEAR-ROSAPI"]!!.severity)
        assertEquals("ports 21", f["IS-GEAR-INTERCEPT"]!!.evidence)
    }

    @Test fun nothingForOtherDevices() {
        val pc = Host(ip = "10.9.0.61", openPorts = listOf(OpenPort(135, "msrpc"), OpenPort(445, "smb"), OpenPort(80, "http")))
        assertTrue(eval(pc).keys.none { it.startsWith("IS-GEAR") || it == "IS-ROUTER-HTTP" })
    }

    @Test fun kevScanKeepsOnlyTheAdvisories() {
        val h = GearTest.fortigate(mapOf("gear.10443.portal" to "FortiGate SSL-VPN", "gear.10443.path" to "/remote/login"))
        val ids = Vuln.evaluate(h, Templates.byId("x-kev")).map { it.pluginId }.toSet()
        assertTrue("IS-GEAR-FORTIOS-VPN" in ids)
        assertFalse("IS-GEAR-VPN" in ids)
        assertFalse("IS-GEAR-MGMT" in ids)
    }
}
