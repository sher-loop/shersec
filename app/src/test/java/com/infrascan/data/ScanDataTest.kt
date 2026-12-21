package com.infrascan.data

import com.infrascan.net.DeviceType
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.OpenPort
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.TopPorts
import com.infrascan.vuln.Family
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanDataTest {
    private val hour = 3_600_000L
    private val now = 1_800_000_000_000L
    private val home = NetworkSnapshot("Home", "02:00:00:00:00:01", "192.168.1.10", 24, "192.168.1.1", listOf("192.168.1.1"), null, null, null, null, true)
    private val office = home.copy(ssid = "Office", bssid = "02:00:00:00:00:02")
    private val mac = "3C:5A:B4:12:34:56"

    private fun scan(ago: Long, vararg hosts: Host, net: NetworkSnapshot = home, policy: String? = "basic") = ScanRecord(now - ago, now - ago, 60_000, net, hosts.toList(), policy)
    private fun fill(records: List<ScanRecord>, vararg hosts: Host, net: NetworkSnapshot = home) =
        DeviceMemory(records, net, now).fill(hosts.toList()).associateBy { it.ip }

    // ------------------------------------------------------------------ names and MACs from earlier scans

    @Test fun aMacKeepsItsName() {
        val old = scan(400 * hour, Host("10.9.9.9", mac = mac, hostname = "nas", nameSource = "mDNS"), net = office)
        val r = fill(listOf(old), Host("192.168.1.30", mac = mac))
        assertEquals("nas", r["192.168.1.30"]!!.hostname); assertEquals("earlier scan", r["192.168.1.30"]!!.nameSource)
        assertTrue("a name found now stays", fill(listOf(old), Host("192.168.1.30", mac = mac, hostname = "nas-new")).isEmpty())
    }

    @Test fun anAddressKeepsItsNameForADay() {
        val h = Host("192.168.1.20", hostname = "DESKTOP-7", nameSource = "SMB", type = DeviceType.COMPUTER, mac = mac, vendor = "Google")
        val now20 = Host("192.168.1.20")
        val r = fill(listOf(scan(2 * hour, h)), now20)["192.168.1.20"]!!
        assertEquals("DESKTOP-7", r.hostname); assertEquals(mac, r.mac); assertEquals("Google", r.vendor); assertEquals("earlier scan", r.extra["MAC from"])
        assertTrue("older than a day", fill(listOf(scan(25 * hour, h)), now20).isEmpty())
        assertTrue("another network with the same addresses", fill(listOf(scan(2 * hour, h, net = office)), now20).isEmpty())
        assertEquals("another access point of the same Wi-Fi", 1, fill(listOf(scan(2 * hour, h, net = home.copy(bssid = "02:00:00:00:00:99"))), now20).size)
    }

    @Test fun contradictionsWin() {
        val pc = Host("192.168.1.20", hostname = "DESKTOP-7", nameSource = "SMB", type = DeviceType.COMPUTER, os = "Windows 11")
        val old = listOf(scan(hour, pc))
        assertTrue("now it is a phone", fill(old, Host("192.168.1.20", type = DeviceType.PHONE)).isEmpty())
        assertTrue("now it runs Linux", fill(old, Host("192.168.1.20", os = "Linux / Unix")).isEmpty())
        assertTrue("now it is the gateway", fill(old, Host("192.168.1.20", isGateway = true)).isEmpty())
        assertTrue("another MAC", fill(listOf(scan(hour, pc.copy(mac = mac))), Host("192.168.1.20", mac = "00:1A:2B:00:00:01")).isEmpty())
        // The computer moved to .21 and says so; whatever is at .20 now is something else.
        assertTrue(fill(old, Host("192.168.1.20"), Host("192.168.1.21", hostname = "desktop-7")).isEmpty())
        assertEquals("a server is a computer too", 1, fill(old, Host("192.168.1.20", type = DeviceType.SERVER)).size)
        assertTrue("never for this phone", fill(listOf(scan(hour, Host("192.168.1.10", hostname = "x"))), Host("192.168.1.10", isSelf = true)).isEmpty())
    }

    @Test fun rememberedNamesDoNotKeepThemselvesAlive() {
        val heard = Host("192.168.1.20", hostname = "DESKTOP-7", nameSource = "SMB")
        val echoed = heard.copy(nameSource = "earlier scan")
        assertTrue(fill(listOf(scan(hour, echoed), scan(30 * hour, heard)), Host("192.168.1.20")).isEmpty())
        val macEcho = Host("192.168.1.20", mac = mac, extra = mapOf("MAC from" to "earlier scan"))
        assertTrue(fill(listOf(scan(hour, macEcho)), Host("192.168.1.20")).isEmpty())
    }

    // ------------------------------------------------------------------ MAC for Wake-on-LAN

    private fun finder(hosts: List<Host> = emptyList(), records: List<ScanRecord> = emptyList(), saved: Map<String, String> = emptyMap(), labels: Map<String, String> = emptyMap()) =
        MacFinder(home, hosts, labels, records, saved)

    @Test fun macComesFromWhereverItIsKnown() {
        val hidden = Host("192.168.1.20", hostname = "DESKTOP-7")
        val m2 = "00:1A:2B:00:00:02"; val m3 = "00:1A:2B:00:00:03"; val m4 = "00:1A:2B:00:00:04"
        assertEquals(mac, finder().find("3c-5a-b4-12-34-56")!!.mac)
        // By address, name and label; in capitals or not.
        val shown = listOf(Host("192.168.1.20", hostname = "DESKTOP-7", mac = mac))
        listOf("192.168.1.20", "desktop-7", " Dad's PC ").forEach { assertEquals(it, mac, finder(shown, labels = mapOf(mac to "Dad's PC")).find(it)!!.mac) }
        assertEquals("Dad's PC", finder(shown, labels = mapOf(mac to "Dad's PC")).find(mac)!!.name)

        val earlier = listOf(scan(90 * hour, Host("192.168.1.77", hostname = "DESKTOP-7", mac = m3)), scan(hour, Host("192.168.1.20", mac = m4)))
        assertEquals("typed in, by name", mac, finder(listOf(hidden), earlier, mapOf("desktop-7" to mac, "192.168.1.20" to m2)).find("192.168.1.20")!!.mac)
        assertEquals("typed in, by address", m2, finder(listOf(hidden), earlier, mapOf("192.168.1.20" to m2)).find("192.168.1.20")!!.mac)
        assertEquals("same name in an earlier scan", m3, finder(listOf(hidden), earlier).find("192.168.1.20")!!.mac)
        assertEquals("same address in an earlier scan", m4, finder(listOf(Host("192.168.1.20")), earlier).find("192.168.1.20")!!.mac)
        assertEquals("asleep, so only in an earlier scan", m3, finder(emptyList(), earlier).find("DESKTOP-7")!!.mac)
        assertNull("that address had another name", finder(listOf(hidden), listOf(scan(hour, Host("192.168.1.20", hostname = "other", mac = m4)))).find("192.168.1.20")!!.mac)
        assertNull("another network", finder(listOf(hidden), listOf(scan(hour, Host("192.168.1.20", mac = m4), net = office))).find("192.168.1.20")!!.mac)
    }

    @Test fun unknownMacIsAskedFor() {
        val d = finder(listOf(Host("192.168.1.20", hostname = "DESKTOP-7"))).find("192.168.1.20")!!
        assertNull(d.mac); assertEquals("DESKTOP-7", d.name); assertEquals("DESKTOP-7", d.hostname)
        assertEquals("192.168.1.99", finder().find("192.168.1.99")!!.name)
        listOf("", "printer", "3C:5A:B4").forEach { assertNull(it, finder().find(it)) }
    }

    // ------------------------------------------------------------------ what is stored per network

    @Test fun labelsByAddressStayOnTheirNetwork() {
        val all = mapOf("192.168.1.20@Home" to "Dad's PC", "192.168.1.20@Office" to "Printer", mac to "NAS", "192.168.1.30" to "Saved by an older version", "x@y@Home" to "odd")
        assertEquals(mapOf("192.168.1.20" to "Dad's PC", mac to "NAS", "192.168.1.30" to "Saved by an older version"), Store.onNetwork(all, home))
        assertEquals("Printer", Store.onNetwork(all, office)["192.168.1.20"])
        assertEquals(setOf(mac, "192.168.1.30"), Store.onNetwork(all, home.copy(ssid = "Cafe")).keys)
        assertEquals(setOf(mac, "192.168.1.30"), Store.onNetwork(all, null).keys)
    }

    // ------------------------------------------------------------------ log filter

    @Test fun logByNetworkNameAndType() {
        val hidden = home.copy(ssid = null, bssid = null)
        val log = listOf(
            scan(1, Host("192.168.1.1"), policy = "all"), scan(2, policy = "discovery", net = home.copy(bssid = "02:00:00:00:00:99")), scan(3, policy = "basic", net = office),
            scan(4, policy = null, net = hidden), scan(5, policy = "x-web"), scan(6, policy = "basic", net = home.copy(mode = "Wi-Fi hotspot")),
        )
        assertEquals("both access points are one network", listOf("Home" to 3, "192.168.1.0/24" to 1, "Office" to 1, "Wi-Fi hotspot · this phone" to 1), LogFilter.networks(log))
        assertEquals(listOf("All-in-one scan" to 1, "Host discovery" to 2, "Basic network scan" to 2, "Web server audit" to 1), LogFilter.types(log).map { it.first.name to it.second })
        fun ids(f: LogFilter) = f.apply(log).map { (now - it.id).toInt() }
        assertEquals(listOf(1, 2, 3, 4, 5, 6), ids(LogFilter()))
        assertEquals(listOf(1, 2, 5), ids(LogFilter(network = "Home")))
        assertEquals(listOf(2, 4), ids(LogFilter(type = "discovery")))
        assertEquals(listOf(2), ids(LogFilter(network = "Home", type = "discovery")))
        assertEquals("words and filters together", listOf(5), ids(LogFilter(" web ", network = "Home")))
        assertTrue(ids(LogFilter("nothing like this")).isEmpty())
        // After scans were deleted: what is gone stops filtering, what still has scans stays.
        assertEquals(LogFilter("a", "Home", "discovery"), LogFilter("a", "Home", "discovery").on(log))
        assertEquals(LogFilter(), LogFilter(network = "Cafe", type = "x-smb").on(log))
        assertEquals("a type this network has no scans of", LogFilter(network = "Office"), LogFilter(network = "Office", type = "all").on(log))
        assertEquals("the type stays when only the network is gone", LogFilter(type = "basic"), LogFilter(network = "Cafe", type = "basic").on(log))
    }

    @Test fun scanRangeIsSavedAndShown() {
        val r = ScanRecord(now - 5, now - 5, 10, home, emptyList(), policy = "basic", range = "10.0.0.0-10.0.1.254")
        val back = ScanRecord.fromJson(JSONObject(r.toJson().toString()))
        assertEquals("10.0.0.0-10.0.1.254", back.range); assertEquals("10.0.0.0-10.0.1.254", back.scope)
        val whole = ScanRecord.fromJson(JSONObject(r.copy(range = null).toJson().toString()))
        assertNull(whole.range); assertEquals("scans without a range show the subnet", "192.168.1.0/24", whole.scope)
        assertEquals("the log search finds the range", listOf(r), LogFilter("10.0.1.254").apply(listOf(r, whole)))
        assertTrue(DeviceList.txt(r, emptyMap()).contains("Range      10.0.0.0-10.0.1.254"))
        assertEquals("10.0.0.0-10.0.1.254", DeviceList.json(r, emptyMap()).getJSONObject("network").getString("range"))
    }

    // ------------------------------------------------------------------ all-in-one scan

    @Test fun allInOneCoversEveryOtherScan() {
        val all = Templates.byId("all")
        assertEquals("All-in-one scan", all.name)
        assertEquals("first in the list", all, Templates.ALL_TEMPLATES.first())
        assertEquals(Family.entries.toSet(), all.families)
        assertTrue(all.webChecks && all.credentialed && all.serviceChecks)
        val ports = all.ports!!
        assertEquals("no port twice", ports.size, ports.toSet().size)
        assertTrue(ports.toSet().containsAll(TopPorts.top(1000)))
        Templates.ALL_TEMPLATES.forEach { t ->
            assertTrue(t.name, ports.toSet().containsAll(t.ports.orEmpty()))
            assertTrue(t.name, all.families.containsAll(t.families))
        }
        // No filter of the single audits: everything they would report is reported.
        assertTrue(all.focusCves.isEmpty() && all.focusPlugins.isEmpty() && !all.kevOnly)
        assertEquals("the default stays", Templates.BASIC, Templates.byId(null))
        assertEquals(Templates.ALL_TEMPLATES.size, Templates.ALL_TEMPLATES.map { it.id }.toSet().size)
    }

    // ------------------------------------------------------------------ comparing scans when a MAC appears or disappears

    @Test fun aNewlySeenMacIsNoNewDevice() {
        val f = Finding(Severity.HIGH, "Telnet", "open", port = 23, pluginId = "IS-TELNET")
        val before = Host("192.168.1.20", openPorts = listOf(OpenPort(23, "telnet")), portsScanned = true, findings = listOf(f))
        val after = before.copy(mac = mac, openPorts = listOf(OpenPort(23, "telnet"), OpenPort(80, "http")))
        for ((a, b) in listOf(after to before, before.copy(openPorts = after.openPorts) to before.copy(mac = mac))) {
            val d = Store.diff(listOf(a), listOf(b))
            assertTrue(d.added.isEmpty() && d.removed.isEmpty())
            assertEquals("+ opened 80", d.portChanges.single().second)
            val v = Vuln.diff(scan(hour, b), scan(0, a))
            assertTrue(v.added.isEmpty() && v.removed.isEmpty())
        }
        val gone = Store.diff(listOf(Host("192.168.1.21")), listOf(before))
        assertEquals(listOf("192.168.1.21"), gone.added.map { it.ip }); assertEquals(listOf("192.168.1.20"), gone.removed.map { it.ip })
        val fixed = Vuln.diff(scan(hour, before), scan(0, Host("192.168.1.21", findings = listOf(f))))
        assertEquals(1, fixed.added.size); assertEquals(1, fixed.removed.size)
    }

    @Test fun savedScansKeepTheirNames() {
        val h = Host("192.168.1.20", hostname = "DESKTOP-7", nameSource = "earlier scan", extra = mapOf(Host.ANSWERED_ON to "tcp 135, 445"))
        val back = Host.fromJson(JSONObject(h.toJson().toString()))
        assertEquals(h.hostname, back.hostname); assertEquals(h.nameSource, back.nameSource)
        assertEquals(setOf(135, 445), back.seenPorts)
        assertEquals("Windows" to "services", com.infrascan.net.OsGuess.guess(back)?.let { it.first to it.second })
    }
}
