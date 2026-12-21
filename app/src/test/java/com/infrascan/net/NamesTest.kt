package com.infrascan.net

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * How devices get their names. The network protocols run against small fake servers on loopback addresses, which stand in
 * for the devices and the router; some of them ignore the first packet, as a busy Wi-Fi would.
 */
class NamesTest {
    private val open = Collections.synchronizedList(ArrayList<AutoCloseable>())

    @After fun close() = open.forEach { runCatching { it.close() } }

    /** A UDP server; [reply] gets the request and returns the answer, or null to stay silent. */
    private fun udp(ip: String, port: Int = 0, reply: (ByteArray) -> ByteArray?): Int {
        val s = DatagramSocket(InetSocketAddress(InetAddress.getByName(ip), port)).also { open += it }
        thread(isDaemon = true) {
            val buf = ByteArray(4096)
            while (!s.isClosed) runCatching {
                val p = DatagramPacket(buf, buf.size)
                s.receive(p)
                reply(buf.copyOf(p.length))?.let { s.send(DatagramPacket(it, it.size, p.socketAddress)) }
            }
        }
        return s.localPort
    }

    /** One HTTP answer with [body] for every connection. */
    private fun http(ip: String, body: String, seen: MutableList<String>): Int {
        val ss = ServerSocket(0, 5, InetAddress.getByName(ip)).also { open += it }
        thread(isDaemon = true) {
            while (!ss.isClosed) runCatching {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    val head = StringBuilder()
                    val inp = s.getInputStream()
                    while (!head.endsWith("\r\n\r\n")) head.append(inp.read().toChar())
                    seen += head.lineSequence().first()
                    Regex("(?i)content-length: (\\d+)").find(head)?.let { m -> repeat(m.groupValues[1].toInt()) { inp.read() } }
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body".toByteArray())
                }
            }
        }
        return ss.localPort
    }

    // ------------------------------------------------------------------ cleaning and describing

    @Test fun cleanNames() {
        fun c(n: String?, ip: String = "192.168.1.20") = DeviceNames.clean(n, ip)
        assertEquals("living-room-tv", c("living-room-tv.local"))
        assertEquals("NAS", c(" NAS.fritz.box. "))
        assertEquals("pc7.corp.example.com", c("pc7.corp.example.com"))
        listOf(null, "", "   ", "localhost", "localhost.localdomain", "unknown", "(none)", "_gateway", "*", "192.168.1.20", "192-168-1-20.lan",
            "ip-192-168-1-20", "host20.1.168.192", "20.1.168.192.in-addr.arpa").forEach { assertNull("$it", c(it)) }
        // The same digits in a real name are kept, and so is another device's address.
        assertEquals("cam-192-168-1-20", c("cam-192-168-1-20"))
        assertEquals("printer20", c("printer20"))
        assertEquals("a[31mb", c("a\u001B[31mb"))
    }

    @Test fun bestNameWins() {
        val hints = listOf(null, NameHint("localhost", "mDNS"), NameHint("DESKTOP-7", "NetBIOS"), NameHint("pc7.lan", "DNS"))
        assertEquals("DESKTOP-7" to "NetBIOS", DeviceNames.pick("10.0.0.7", hints))
        assertNull(DeviceNames.pick("10.0.0.7", listOf(NameHint("10-0-0-7", "DNS"), NameHint(null, "SNMP"))))
    }

    @Test fun brands() {
        mapOf(
            "Samsung Electronics Co.,Ltd" to "Samsung", "Apple, Inc." to "Apple", "Intel Corporate" to "Intel", "HUAWEI TECHNOLOGIES CO.,LTD" to "HUAWEI",
            "Xiaomi Communications Co Ltd" to "Xiaomi", "TP-LINK TECHNOLOGIES CO.,LTD." to "TP-LINK", "Espressif Inc." to "Espressif",
            "Hangzhou Hikvision Digital Technology Co.,Ltd." to "Hikvision Digital", "LG Electronics" to "LG", "Synology Incorporated" to "Synology",
            "Raspberry Pi Trading Ltd" to "Raspberry Pi", "Hewlett Packard" to "Hewlett Packard", "Amazon Technologies Inc." to "Amazon",
            "Cisco Systems, Inc" to "Cisco",
        ).forEach { (vendor, brand) -> assertEquals(vendor, brand, DeviceNames.brand(vendor)) }
        assertNull(DeviceNames.brand(null))
        assertNull("a private MAC has no maker", DeviceNames.brand("Private (randomized MAC)"))
    }

    @Test fun nameless() {
        fun d(h: Host) = DeviceNames.describe(h)
        val ip = "10.0.0.9"
        assertEquals("Samsung phone", d(Host(ip, vendor = "Samsung Electronics Co.,Ltd", type = DeviceType.PHONE)))
        assertEquals("iPhone or iPad", d(Host(ip, type = DeviceType.PHONE, openPorts = listOf(OpenPort(62078, "iphone-sync")))))
        assertEquals("Windows computer", d(Host(ip, type = DeviceType.COMPUTER, os = "Windows 11")))
        assertEquals("Dell Windows computer", d(Host(ip, vendor = "Dell Inc.", type = DeviceType.COMPUTER, os = "Windows 11")))
        assertEquals("Hikvision DS-2CD2032", d(Host(ip, vendor = "Hikvision", type = DeviceType.CAMERA, extra = mapOf("Model" to "DS-2CD2032"))))
        assertEquals("HP LaserJet M227", d(Host(ip, vendor = "HP Inc.", type = DeviceType.PRINTER, extra = mapOf("Model" to "HP LaserJet M227"))))
        assertEquals("Espressif device", d(Host(ip, vendor = "Espressif Inc.")))
        assertEquals("Windows device", d(Host(ip, os = "Windows")))
        assertEquals("Unnamed device", d(Host(ip)))
        assertEquals("a TTL alone does not make a Linux computer", "Computer", d(Host(ip, type = DeviceType.COMPUTER, os = "Linux / Unix / Android / Apple")))
        assertEquals("the label comes first", "Hall", Host(ip, hostname = "x").nameOrKind("Hall"))
        assertEquals("x", Host(ip, hostname = "x").nameOrKind(" "))
        DeviceType.entries.forEach { t -> assertFalse("$t", "unknown" in d(Host(ip, type = t)).lowercase()) }
    }

    // ------------------------------------------------------------------ one device, with or without its MAC

    @Test fun identityAcrossScans() {
        val mac = "3C:5A:B4:12:34:56"
        val before = listOf(Host("10.0.0.1", mac = "00:1A:2B:00:00:01"), Host("10.0.0.5"), Host("10.0.0.6", mac = mac), Host("10.0.0.7", mac = "00:1A:2B:00:00:07"))
        // .5 now shows its MAC, .6 moved to .8, .7 was taken over by another device, .1 shows no MAC this time.
        val now = listOf(Host("10.0.0.1"), Host("10.0.0.5", mac = "00:1A:2B:00:00:05"), Host("10.0.0.8", mac = mac), Host("10.0.0.7", mac = "00:1A:2B:00:00:99"))
        val same = sameDevices(now, before)
        assertEquals(mapOf("10.0.0.1" to "10.0.0.1", "10.0.0.5" to "10.0.0.5", "10.0.0.8" to "10.0.0.6"), same.mapValues { it.value.ip })

        val h = Host("10.0.0.5", mac = mac)
        assertEquals("by MAC", mapOf(mac to "by MAC", "10.0.0.5" to "by IP").forHost(h))
        assertEquals("by IP", mapOf("10.0.0.5" to "by IP").forHost(h))
        assertTrue(setOf("10.0.0.5").knows(h) && setOf(mac).knows(h))
        assertFalse(setOf("10.0.0.6").knows(h))
    }

    // ------------------------------------------------------------------ mDNS

    private fun rec(from: String, name: String, type: Int, data: String) = Mdns.Seen(from, Dns.Record(name, type, data))

    @Test fun mdnsNamesGoToTheRightDevice() {
        val r = Mdns.assemble(listOf(
            // A speaker: its instance carries MAC@name, the host name is machine-made.
            rec("10.0.0.2", "_raop._tcp.local", 12, "3C5AB4123456@Living Room._raop._tcp.local"),
            rec("10.0.0.2", "3C5AB4123456@Living Room._raop._tcp.local", 33, "a1b2c3d4e5f6a7b8.local:7000"),
            rec("10.0.0.2", "a1b2c3d4e5f6a7b8.local", 1, "10.0.0.2"),
            rec("10.0.0.2", "Living Room._raop._tcp.local", 16, "am=AudioAccessory5,1"),
            // The router repeats the answers of a printer on another address.
            rec("10.0.0.1", "_ipp._tcp.local", 12, "Office Printer._ipp._tcp.local"),
            rec("10.0.0.1", "Office Printer._ipp._tcp.local", 33, "BRW001122.local:631"),
            rec("10.0.0.1", "Office Printer._ipp._tcp.local", 16, "txtvers=1;ty=Brother HL-L2350DW;usb_MFG=Brother"),
            rec("10.0.0.1", "BRW001122.local", 1, "10.0.0.9"),
            // A Linux computer with its MAC in the workstation record.
            rec("10.0.0.4", "_workstation._tcp.local", 12, "homelab [00:1a:2b:3c:4d:5e]._workstation._tcp.local"),
            rec("10.0.0.4", "homelab.local", 1, "10.0.0.4"),
            // A device that only sends an address with its MAC inside, and one with a random MAC, which says nothing.
            rec("10.0.0.6", "cam-hall.local", 1, "10.0.0.6"),
            rec("10.0.0.6", "cam-hall.local", 28, "fe80:0:0:0:21a:2bff:fe77:8899"),
            rec("10.0.0.7", "_companion-link._tcp.local", 12, "Priya's iPad._companion-link._tcp.local"),
            rec("10.0.0.7", "Priya's iPad._companion-link._tcp.local", 16, "deviceid=DA:A1:19:00:00:01"),
        ))
        fun n(ip: String) = r.getValue(ip).let { DeviceNames.clean(it.name, ip) }
        assertEquals("Living Room", n("10.0.0.2")); assertEquals("3C:5A:B4:12:34:56", r["10.0.0.2"]!!.mac)
        assertEquals("BRW001122", n("10.0.0.9")); assertEquals("Brother HL-L2350DW", r["10.0.0.9"]!!.info["Model"])
        assertNull("the router keeps no name of the printer", r["10.0.0.1"]!!.name)
        assertEquals("homelab", n("10.0.0.4")); assertEquals("00:1A:2B:3C:4D:5E", r["10.0.0.4"]!!.mac)
        assertEquals("cam-hall", n("10.0.0.6")); assertEquals("00:1A:2B:77:88:99", r["10.0.0.6"]!!.mac)
        assertEquals("Priya's iPad", n("10.0.0.7")); assertNull(r["10.0.0.7"]!!.mac)
    }

    @Test fun mdnsAsksForWhatIsMissing() {
        val seen = listOf(
            rec("10.0.0.3", "_services._dns-sd._udp.local", 12, "_sonos._tcp.local"), rec("10.0.0.3", "_services._dns-sd._udp.local", 12, "_http._tcp.local"),
            rec("10.0.0.3", "_http._tcp.local", 12, "Kitchen._http._tcp.local"), rec("10.0.0.3", "_http._tcp.local", 12, "Hall._http._tcp.local"),
            rec("10.0.0.3", "Hall._http._tcp.local", 33, "hall.local:80"),
        )
        assertEquals(listOf("_sonos._tcp.local" to 12, "Kitchen._http._tcp.local" to 33), Mdns.followUps(seen))
        assertNull("privacy addresses hide the MAC", Mdns.macFromIpv6("fe80:0:0:0:9d3c:1b2a:77aa:8899"))
    }

    // ------------------------------------------------------------------ reverse names

    private fun encode(name: String) = ByteArrayOutputStream().apply {
        name.split('.').forEach { write(it.length); write(it.toByteArray()) }; write(0)
    }.toByteArray()

    private fun ptr(q: ByteArray, name: String): ByteArray = encode(name).let { rd ->
        q.copyOf().also { it[2] = 0x84.toByte(); it[3] = 0; it[7] = 1 } + byteArrayOf(0xC0.toByte(), 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, rd.size.toByte()) + rd
    }

    private fun rcode(q: ByteArray, code: Int) = q.copyOf().also { it[2] = 0x84.toByte(); it[3] = code.toByte() }

    /** "2.0.0.127.in-addr.arpa" in the question -> "127.0.0.2". */
    private fun asked(q: ByteArray): String {
        val labels = ArrayList<String>()
        var i = 12
        while (q[i].toInt() != 0) { labels += String(q, i + 1, q[i].toInt()); i += 1 + q[i] }
        return labels.take(4).reversed().joinToString(".")
    }

    @Test fun reverseNamesFromDevicesAndRouter() {
        val mac = "127.0.0.2"; val windows = "127.0.0.3"; val printer = "127.0.0.4"; val silent = "127.0.0.7"; val unclear = "127.0.0.8"
        val drops = AtomicInteger(0)
        // The first question to each gets lost.
        val mdnsPort = udp(mac) { q -> if (drops.getAndIncrement() == 0) null else ptr(q, "kitchen-mac.local") }
        val llmnrPort = udp(windows) { q ->
            // It also answers for a device it is not, which must not count.
            when (asked(q)) { windows -> ptr(q, "DESKTOP-9"); silent -> ptr(q, "WRONG"); else -> null }
        }
        val first = Collections.synchronizedSet(HashSet<String>())
        val dnsPort = udp("127.0.0.5") { q -> if (first.add(asked(q))) null else rcode(q, if (asked(q) == unclear) 2 else 3) }
        udp("127.0.0.6", dnsPort) { q -> if (asked(q) == printer) ptr(q, "printer.lan") else rcode(q, 3) }

        val r = NameResolvers.reverseNames(listOf(mac, windows, printer, silent, unclear), listOf("127.0.0.5", "127.0.0.6"), null,
            rounds = listOf(250, 250, 250), ports = NameResolvers.NamePorts(dnsPort, mdnsPort, llmnrPort, windows))
        assertEquals(NameHint("kitchen-mac.local", "mDNS"), r.byHost[mac])
        assertEquals(NameHint("DESKTOP-9", "LLMNR"), r.byHost[windows])
        assertEquals(NameHint("printer.lan", "DNS"), r.byDns[printer])
        assertEquals(setOf(mac, windows), r.byHost.keys); assertEquals(setOf(printer), r.byDns.keys)
        assertEquals("a server failure is no answer", setOf(mac, windows, printer, silent), r.dnsAnswered)
    }

    @Test fun onlyLocalDnsServersAreAsked() {
        val net = NetworkSnapshot("Home", null, "192.168.1.10", 24, "192.168.1.1", listOf("8.8.8.8", "192.168.1.1", "192.168.1.53", "fe80::1", "1.1.1.1"), null, null, null, null, true)
        assertEquals(listOf("192.168.1.1", "192.168.1.53"), NameResolvers.lanDnsServers(net))
        assertTrue("the phone is the router", NameResolvers.lanDnsServers(net.copy(mode = "Wi-Fi hotspot")).isEmpty())
    }

    @Test fun netbiosAsksAgain() {
        val asked = AtomicInteger(0)
        val reply = ByteArray(57) + "DESKTOP-4      ".toByteArray() + byteArrayOf(0, 4, 0) + "OFFICE         ".toByteArray() + byteArrayOf(0, 0x84.toByte(), 0) +
            byteArrayOf(0, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E) + ByteArray(10)
        reply[56] = 2
        val port = udp("127.0.0.2") { if (asked.getAndIncrement() == 0) null else reply }
        val r = NameResolvers.netbiosSweep(listOf("127.0.0.2"), 500, port)["127.0.0.2"]!!
        assertEquals("DESKTOP-4", r.name); assertEquals("00:1A:2B:3C:4D:5E", r.mac); assertEquals("OFFICE", r.info["Workgroup"])
        Thread.sleep(50)
        assertEquals("answered hosts are left alone", 2, asked.get())
    }

    @Test fun snmpSystemName() {
        fun tlv(t: Int, b: ByteArray) = byteArrayOf(t.toByte(), b.size.toByte()) + b
        fun value(last: Int, v: String) = tlv(0x30, tlv(6, byteArrayOf(0x2b, 6, 1, 2, 1, 1, last.toByte(), 0)) + tlv(4, v.toByteArray()))
        val pdu = tlv(0xa2, byteArrayOf(2, 1, 0x2a, 2, 1, 0, 2, 1, 0) + tlv(0x30, value(5, "sw-hall") + value(1, "Switch OS 7")))
        val msg = tlv(0x30, byteArrayOf(2, 1, 0) + tlv(4, "public".toByteArray()) + pdu)
        val port = udp("127.0.0.2") { msg }
        val r = NameResolvers.snmpSweep(listOf("127.0.0.2"), listOf(400), port)["127.0.0.2"]!!
        assertEquals("sw-hall", r.name); assertEquals("Switch OS 7", r.info["sysDescr"])
    }

    // ------------------------------------------------------------------ WS-Discovery

    private fun match(types: String, scopes: String, addrs: String) = "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" " +
        "xmlns:wsa=\"a\" xmlns:wsd=\"d\"><soap:Header><wsa:To>anonymous</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action></soap:Header>" +
        "<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:0f3c</wsa:Address></wsa:EndpointReference><wsd:Types>$types</wsd:Types>" +
        "<wsd:Scopes>$scopes</wsd:Scopes><wsd:XAddrs>$addrs</wsd:XAddrs><wsd:MetadataVersion>1</wsd:MetadataVersion></wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>"

    @Test fun windowsComputerNamesItself() {
        val seen = Collections.synchronizedList(ArrayList<String>())
        val port = http("127.0.0.2", "<soap:Envelope><soap:Body><wsx:Metadata><wsdp:Host><wsdp:Types>pub:Computer</wsdp:Types>" +
            "<pub:Computer>DESKTOP-ABC/Workgroup:OFFICE</pub:Computer></wsdp:Host></wsx:Metadata></soap:Body></soap:Envelope>", seen)
        val m = WsDiscovery.parse(match("wsdp:Device pub:Computer", "", "http://127.0.0.2:$port/0f3c http://[fe80::1]:$port/0f3c"))!!
        assertEquals("urn:uuid:0f3c", m.endpoint)
        val h = WsDiscovery.describe("127.0.0.2", m)
        assertEquals("DESKTOP-ABC", h.name); assertEquals("WS-Discovery", h.source)
        assertEquals(mapOf("WS-Discovery" to "Windows computer", "Workgroup" to "OFFICE"), h.info)
        assertEquals(listOf("POST /0f3c HTTP/1.1"), seen)
        // An address that is not the sender's own is never opened.
        val other = WsDiscovery.describe("127.0.0.3", m)
        assertNull(other.name); assertEquals(1, seen.size)
        assertEquals("the type alone still says Windows", "Windows computer", other.info["WS-Discovery"])
    }

    @Test fun printersAndCameras() {
        val p = WsDiscovery.fromMetadata("wsdp:Device wprt:PrintDeviceType", "<wsdp:ThisModel><wsdp:Manufacturer>HP</wsdp:Manufacturer><wsdp:ModelName lang=\"en\">LaserJet &amp; Co</wsdp:ModelName>" +
            "</wsdp:ThisModel><wsdp:ThisDevice><wsdp:FriendlyName>HP LaserJet (hall)</wsdp:FriendlyName></wsdp:ThisDevice>")
        assertEquals("HP LaserJet (hall)", p.name); assertEquals("LaserJet & Co", p.info["Model"]); assertEquals("printer", p.info["WS-Discovery"])

        val cam = WsDiscovery.describe("10.0.0.9", WsDiscovery.parse(match("dn:NetworkVideoTransmitter",
            "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Front%20door onvif://www.onvif.org/hardware/DS-2CD2032 onvif://www.onvif.org/MAC/00:1a:2b:3c:4d:5e",
            "http://10.0.0.9/onvif/device_service"))!!)
        assertEquals("Front door", cam.name); assertEquals("ONVIF", cam.source); assertEquals("00:1A:2B:3C:4D:5E", cam.mac); assertEquals("DS-2CD2032", cam.info["Model"])
        assertNull("other multicast traffic", WsDiscovery.parse("<soap:Envelope><Probe/></soap:Envelope>"))

        val h = Host("10.0.0.9", extra = cam.info)
        assertEquals(DeviceType.CAMERA, Classifier.guess(h))
        assertEquals("Windows", OsGuess.guess(Host("10.0.0.3", extra = mapOf("WS-Discovery" to "Windows computer")))?.first)
    }

    // ------------------------------------------------------------------ sources in order, MACs that identify nobody

    @Test fun cluesPreferWhatTheDeviceSays() {
        val net = NetworkSnapshot("Home", null, "10.0.0.2", 24, "10.0.0.1", emptyList(), null, null, null, null, true)
        val shared = "00:1A:2B:3C:4D:5E"
        val c = ScanEngine.Clues(net, emptyMap(),
            mdns = mapOf("10.0.0.5" to NameHint("tv.local", "mDNS", "00:1A:2B:00:00:05"), "10.0.0.6" to NameHint(null, null, shared)),
            netbios = mapOf("10.0.0.5" to NameHint("TV", "NetBIOS"), "10.0.0.7" to NameHint("PC7", "NetBIOS")),
            upnp = mapOf("10.0.0.6" to NameHint("Media server", "UPnP")), wsd = mapOf("10.0.0.8" to NameHint(null, null, shared)),
            reverse = NameResolvers.ReverseNames(emptyMap(), mapOf("10.0.0.6" to NameHint("box.lan", "DNS"), "10.0.0.9" to NameHint("tablet.lan", "DNS")), emptySet()))
        assertEquals("tv" to "mDNS", c.name("10.0.0.5")); assertEquals("PC7" to "NetBIOS", c.name("10.0.0.7"))
        assertEquals("Media server" to "UPnP", c.name("10.0.0.6")); assertEquals("tablet" to "DNS", c.name("10.0.0.9"))
        assertNull(c.name("10.0.0.8"))
        assertEquals("a MAC announced for two addresses identifies neither", mapOf("10.0.0.5" to "00:1A:2B:00:00:05"), c.announcedMac)
    }

    @Test fun netbiosNamesStopAt15Characters() {
        val net = NetworkSnapshot("Office", null, "10.0.0.2", 23, "10.0.0.1", emptyList(), null, null, null, null, true)
        val c = ScanEngine.Clues(net, emptyMap(), emptyMap(),
            netbios = mapOf("10.0.0.5" to NameHint("OFFICE-PC-7Q2W9", "NetBIOS"), "10.0.0.6" to NameHint("DESKTOP-1234567", "NetBIOS"),
                "10.0.0.7" to NameHint("PC7", "NetBIOS")),
            upnp = emptyMap(), wsd = emptyMap(),
            reverse = NameResolvers.ReverseNames(emptyMap(), mapOf("10.0.0.5" to NameHint("OFFICE-PC-7Q2W9X.corp.example.com", "DNS"),
                "10.0.0.6" to NameHint("printer-hall.corp.example.com", "DNS"), "10.0.0.7" to NameHint("pc7-with-a-long-name.corp", "DNS")), emptySet()))
        assertEquals("the whole name from DNS", "OFFICE-PC-7Q2W9X" to "DNS", c.name("10.0.0.5"))
        assertEquals("another name is not the rest of this one", "DESKTOP-1234567" to "NetBIOS", c.name("10.0.0.6"))
        assertEquals("a shorter name is whole", "PC7" to "NetBIOS", c.name("10.0.0.7"))
    }

    @Test fun macsLaptopsAndServersAreWhatTheyAre() {
        fun ports(vararg p: Int) = p.map { OpenPort(it, "") }
        // AirPlay receiver ports and services made this MacBook a TV.
        val macbook = Host("10.0.0.5", vendor = "Private (randomized MAC)", hostname = "Office-MacBook-Pro", nameSource = "mDNS",
            openPorts = ports(5000, 7000), extra = mapOf("mDNS" to "_airplay._tcp _raop._tcp"))
        assertEquals(DeviceType.COMPUTER, Classifier.guess(macbook))
        assertEquals("Apple macOS" to "name", OsGuess.guess(macbook))
        assertEquals(DeviceType.SERVER, Classifier.guess(Host("10.0.0.6", hostname = "Office-Mac-mini", openPorts = ports(22, 3306, 5432))))
        // Windows randomizes Wi-Fi MACs too; a phone does not answer NetBIOS.
        val laptop = Host("10.0.0.7", vendor = "Private (randomized MAC)", hostname = "DESK-K4M8P2Q", nameSource = "NetBIOS", extra = mapOf("Workgroup" to "OFFICE"))
        assertEquals(DeviceType.COMPUTER, Classifier.guess(laptop))
        assertEquals(DeviceType.PHONE, Classifier.guess(Host("10.0.0.8", vendor = "Private (randomized MAC)")))
        // 9100 is also Prometheus' node exporter.
        assertEquals(DeviceType.COMPUTER, Classifier.guess(Host("10.0.0.9", openPorts = ports(22, 80, 139, 445, 3389, 9090, 9100))))
        assertEquals(DeviceType.SERVER, Classifier.guess(Host("10.0.0.10", openPorts = ports(22, 9100))))
        assertEquals(DeviceType.PRINTER, Classifier.guess(Host("10.0.0.11", openPorts = ports(80, 443, 9100))))
    }

    @Test fun macsNoCardHas() {
        val makers = setOf("24EE9A", "3CE9F7")
        assertTrue(Oui.plausible("24:EE:9A:66:0A:DA") { it in makers })
        assertFalse("stray memory in a Samba NetBIOS answer", Oui.plausible("F0:17:48:BA:C8:7F") { it in makers })
        assertTrue("random MACs are real ones", Oui.plausible("3A:0C:84:0A:BC:DE") { it in makers })
        assertEquals("QEMU / KVM virtual machine", Oui.vendor("52:54:00:1E:00:0B"))
        assertEquals("Private (randomized MAC)", Oui.vendor("3A:0C:84:0A:BC:DE"))
    }

    // ------------------------------------------------------------------ file sharing

    /**
     * File sharing as Windows 11 answers when it requires encryption (EncryptData and RejectUnencryptedAccess): a client that does
     * not offer encryption gets "access denied" instead of the challenge with the computer's names.
     */
    private fun encryptedSmb(dialect: Int, after: AtomicInteger): Int {
        fun le16(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte())
        fun le32(v: Int) = le16(v) + le16(v shr 16)
        fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 255) or ((b[o + 1].toInt() and 255) shl 8)
        fun name(id: Int, v: String) = v.toByteArray(Charsets.UTF_16LE).let { le16(id) + le16(it.size) + it }
        val ss = ServerSocket(0, 5, InetAddress.getByName("127.0.0.2")).also { open += it }
        thread(isDaemon = true) {
            while (!ss.isClosed) runCatching {
                ss.accept().use { s ->
                    s.soTimeout = 3000
                    val inp = java.io.DataInputStream(s.getInputStream())
                    fun read() = ByteArray(inp.readInt()).also { inp.readFully(it) }
                    fun send(command: Int, status: Int, body: ByteArray) {
                        val m = byteArrayOf(0xFE.toByte(), 'S'.code.toByte(), 'M'.code.toByte(), 'B'.code.toByte()) + le16(64) + le16(0) + le32(status) + le16(command) + ByteArray(50) + body
                        s.getOutputStream().write(byteArrayOf(0, 0, (m.size shr 8).toByte(), m.size.toByte()) + m)
                    }
                    val q = read()
                    val contexts = HashMap<Int, Int>() // type to length
                    var at = u16(q, 64 + 28)
                    repeat(u16(q, 64 + 32)) { at = (at + 7) / 8 * 8; contexts[u16(q, at)] = u16(q, at + 2); at += 8 + u16(q, at + 2) }
                    val wellFormed = at == q.size && contexts[1] == 38
                    val encrypts = wellFormed && if (dialect == 0x0311) (contexts[2] ?: 0) >= 4 else u16(q, 64 + 8) and 0x40 != 0
                    send(0, 0, le16(65) + le16(3) + le16(dialect) + ByteArray(59))
                    read()
                    if (!encrypts) send(1, 0xC0000022.toInt(), le16(9) + ByteArray(6))
                    else {
                        val names = name(2, "OFFICE") + name(1, "OFFICE-PC") + name(4, "example.com") + name(3, "office-pc.example.com") + le32(0)
                        send(1, 0xC0000016.toInt(), le16(9) + ByteArray(6) + "NTLMSSP\u0000".toByteArray() + le32(2) + ByteArray(8) + le32(0xE2898215.toInt()) +
                            ByteArray(16) + le16(names.size) + le16(names.size) + le32(56) + byteArrayOf(10, 0) + le16(26100) + ByteArray(4) + names)
                    }
                    if (inp.read() >= 0) after.incrementAndGet()
                }
            }
        }
        return ss.localPort
    }

    @Test fun nameFromAComputerThatRequiresEncryptedFileSharing() {
        val after = AtomicInteger(0)
        for ((code, dialect) in listOf(0x0311 to "3.1.1", 0x0302 to "3.0.2")) {
            assertEquals(mapOf("smb.dialect" to dialect, "smb.signing" to "required", "smb.osVersion" to "10.0.26100", "smb.domain" to "OFFICE", "smb.netbios" to "OFFICE-PC",
                "smb.dnsDomain" to "example.com", "smb.dnsName" to "office-pc.example.com"), Checks.smbIdentity("127.0.0.2", encryptedSmb(code, after)))
        }
        Thread.sleep(50)
        assertEquals("nobody logs in", 0, after.get())
    }

    // ------------------------------------------------------------------ Remote Desktop certificate

    @Test fun nameFromRemoteDesktopCertificate() {
        val store = File.createTempFile("rdp", ".p12").also { it.delete() }
        val tool = File(System.getProperty("java.home"), "bin/keytool" + if (File.separatorChar == '\\') ".exe" else "")
        val p = ProcessBuilder(tool.path, "-genkeypair", "-alias", "rdp", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=DESKTOP-RDP", "-validity", "30",
            "-storetype", "PKCS12", "-keystore", store.path, "-storepass", "test-only").redirectErrorStream(true).start()
        val log = p.inputStream.bufferedReader().readText()
        assertEquals(log, 0, p.waitFor())
        val pass = "test-only".toCharArray()
        val ks = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, pass) } }
        store.delete()
        val tls = SSLContext.getInstance("TLS").apply { init(KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pass) }.keyManagers, null, null) }
        val after = AtomicInteger(0)
        val ss = ServerSocket(0, 5, InetAddress.getByName("127.0.0.2")).also { open += it }
        thread(isDaemon = true) {
            while (!ss.isClosed) runCatching {
                ss.accept().use { s ->
                    s.soTimeout = 3000
                    java.io.DataInputStream(s.getInputStream()).readFully(ByteArray(19))
                    s.getOutputStream().write(byteArrayOf(3, 0, 0, 19, 14, 0xD0.toByte(), 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0)) // TLS selected
                    (tls.socketFactory.createSocket(s, "127.0.0.2", s.port, true) as SSLSocket).use { t ->
                        t.useClientMode = false; t.startHandshake()
                        if (t.inputStream.read() >= 0) after.incrementAndGet()
                    }
                }
            }
        }
        assertEquals("DESKTOP-RDP", Checks.rdpName("127.0.0.2", ss.localPort))
        Thread.sleep(50)
        assertEquals("nothing is sent after the handshake", 0, after.get())

        val facts = mapOf("rdp.3389.name" to "DESKTOP-RDP")
        val h = ServiceChecks.finish(Host("10.0.0.5", openPorts = listOf(OpenPort(3389, "ms-wbt-server"))), facts, com.infrascan.vuln.Templates.DISCOVERY)
        assertEquals("DESKTOP-RDP", h.hostname); assertEquals("RDP certificate", h.nameSource)
        val smb = ServiceChecks.finish(Host("10.0.0.5"), facts + ("smb.dnsName" to "pc5.corp.example.com"), com.infrascan.vuln.Templates.DISCOVERY)
        assertEquals("pc5.corp.example.com", smb.hostname)
    }
}
