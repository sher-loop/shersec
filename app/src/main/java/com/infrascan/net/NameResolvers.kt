package com.infrascan.net

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URL

/** Minimal DNS wire-format writer/reader, enough for mDNS PTR/A/SRV/TXT. */
object Dns {
    data class Record(val name: String, val type: Int, val data: String)

    /** Name of the reverse-lookup record: "192.168.1.20" -> "20.1.168.192.in-addr.arpa". */
    fun reverseName(ip: String): String = ip.split('.').reversed().joinToString(".") + ".in-addr.arpa"

    fun query(vararg names: Pair<String, Int>, unicastResponse: Boolean = false, id: Int = 0, recursion: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf((id shr 8).toByte(), id.toByte(), if (recursion) 1 else 0, 0, 0, names.size.toByte(), 0, 0, 0, 0, 0, 0))
        for ((name, type) in names) {
            name.trimEnd('.').split('.').forEach { label ->
                val b = label.toByteArray()
                out.write(b.size); out.write(b)
            }
            out.write(0)
            out.write(type shr 8); out.write(type and 0xff)
            out.write(if (unicastResponse) 0x80 else 0x00); out.write(1)
        }
        return out.toByteArray()
    }

    private fun readName(d: ByteArray, start: Int): Pair<String, Int> {
        val labels = mutableListOf<String>()
        var i = start
        var end = -1
        var jumps = 0
        while (i < d.size && jumps < 20) {
            val len = d[i].toInt() and 0xff
            when {
                len == 0 -> { if (end < 0) end = i + 1; break }
                len and 0xC0 == 0xC0 -> {
                    if (i + 1 >= d.size) break
                    if (end < 0) end = i + 2
                    i = ((len and 0x3f) shl 8) or (d[i + 1].toInt() and 0xff)
                    jumps++
                }
                else -> {
                    if (i + 1 + len > d.size) break
                    labels += String(d, i + 1, len, Charsets.UTF_8)
                    i += 1 + len
                }
            }
        }
        return labels.joinToString(".") to (if (end < 0) d.size else end)
    }

    /** Parses all answer/authority/additional records. Returns empty list on garbage. */
    fun parse(d: ByteArray, len: Int = d.size): List<Record> = runCatching {
        val data = if (len == d.size) d else d.copyOf(len)
        fun u16(i: Int) = ((data[i].toInt() and 0xff) shl 8) or (data[i + 1].toInt() and 0xff)
        val qd = u16(4)
        val rrCount = u16(6) + u16(8) + u16(10)
        var i = 12
        repeat(qd) { i = readName(data, i).second + 4 }
        val out = mutableListOf<Record>()
        repeat(rrCount) {
            val (name, next) = readName(data, i)
            i = next
            val type = u16(i)
            val rdlen = u16(i + 8)
            val rd = i + 10
            val value = when (type) {
                1 -> if (rdlen == 4) (0..3).joinToString(".") { k -> (data[rd + k].toInt() and 0xff).toString() } else ""
                12, 5, 2 -> readName(data, rd).first
                15 -> "${u16(rd)} " + readName(data, rd + 2).first
                28 -> if (rdlen == 16) (0 until 8).joinToString(":") { k -> Integer.toHexString(u16(rd + 2 * k)) } else ""
                6 -> readName(data, rd).first
                33 -> readName(data, rd + 6).first + ":" + u16(rd + 4)
                16 -> {
                    val parts = mutableListOf<String>()
                    var j = rd
                    while (j < rd + rdlen) {
                        val l = data[j].toInt() and 0xff
                        if (l > 0 && j + 1 + l <= data.size) parts += String(data, j + 1, l, Charsets.UTF_8)
                        j += 1 + l
                    }
                    parts.joinToString(";")
                }
                else -> ""
            }
            out += Record(name, type, value)
            i = rd + rdlen
        }
        out
    }.getOrDefault(emptyList())
}

data class NameHint(
    val name: String? = null,
    val source: String? = null,
    val mac: String? = null,
    val info: Map<String, String> = emptyMap(),
)

object NameResolvers {

    /**
     * A UDP socket whose multicast leaves through the LAN being scanned. Without this it follows the default route, which is
     * mobile data when the phone is the hotspot.
     */
    internal fun lanSocket(localIp: String?): MulticastSocket = MulticastSocket(null as SocketAddress?).apply {
        bind(InetSocketAddress(0))
        runCatching { receiveBufferSize = 1 shl 18 }
        if (localIp != null) runCatching { NetworkInterface.getByInetAddress(InetAddress.getByName(localIp))?.let { networkInterface = it } }
    }

    /**
     * Sends in rounds and hands over the replies. Wi-Fi loses a few percent of all UDP packets, so every round asks again for
     * what has not answered yet. [rounds] holds the listening time of each round in ms; [send] returns the number of packets
     * it sent, and 0 means there is nothing left to ask.
     */
    internal fun exchange(s: DatagramSocket, rounds: List<Int>, send: (round: Int) -> Int, onReply: (DatagramPacket) -> Unit) {
        val buf = ByteArray(16_384)
        rounds.forEachIndexed { i, ms ->
            if (send(i) == 0) return
            val end = System.nanoTime() + ms * 1_000_000L
            while (true) {
                val left = (end - System.nanoTime()) / 1_000_000
                if (left <= 0) break
                s.soTimeout = left.toInt()
                val p = DatagramPacket(buf, buf.size)
                try { s.receive(p) } catch (_: SocketTimeoutException) { break }
                runCatching { onReply(p) }
            }
        }
    }

    /** Name lookup through Android's own resolver, for networks whose DNS server cannot be asked directly. */
    fun reverseDns(ip: String): String? = runCatching {
        val n = InetAddress.getByName(ip).canonicalHostName
        n.takeUnless { it == ip }
    }.getOrNull()

    /** NetBIOS node-status query for the wildcard name "*". */
    private val NBSTAT = byteArrayOf(0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20) +
        "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".toByteArray() + byteArrayOf(0, 0, 0x21, 0, 1)

    /** Parses a node-status reply: machine name, workgroup and the adapter's real MAC. */
    fun parseNbstat(d: ByteArray, len: Int): NameHint? = runCatching {
        if (len < 57) return null
        val count = d[56].toInt() and 0xff
        var off = 57
        var name: String? = null
        var group: String? = null
        repeat(count) {
            if (off + 18 > len) return@repeat
            val n = String(d, off, 15, Charsets.US_ASCII).trim { it <= ' ' }
            val suffix = d[off + 15].toInt() and 0xff
            val flags = ((d[off + 16].toInt() and 0xff) shl 8) or (d[off + 17].toInt() and 0xff)
            val isGroup = flags and 0x8000 != 0
            if (suffix == 0 && !isGroup && name == null && n.isNotEmpty()) name = n
            if (suffix == 0 && isGroup && group == null) group = n
            off += 18
        }
        val mac = if (off + 6 <= len) Oui.normalize((0 until 6).joinToString("") { "%02X".format(d[off + it]) }) else null
        NameHint(name, "NetBIOS", mac, buildMap { group?.let { put("Workgroup", it) } })
    }.getOrNull()

    /**
     * Sends a node-status query (UDP/137) to every address from one socket, then collects replies.
     * Windows and Samba hosts answer even when they drop ping and most TCP ports, so this
     * doubles as host discovery.
     */
    fun netbiosSweep(ips: List<String>, windowMs: Int = 1800, port: Int = 137, onReply: (String, NameHint) -> Unit = { _, _ -> }): Map<String, NameHint> {
        val out = HashMap<String, NameHint>()
        runCatching {
            DatagramSocket().use { s ->
                runCatching { s.receiveBufferSize = 1 shl 18 }
                exchange(s, listOf(windowMs * 45 / 100, windowMs * 55 / 100), send = {
                    ips.count { ip -> ip !in out && runCatching { s.send(DatagramPacket(NBSTAT, NBSTAT.size, InetAddress.getByName(ip), port)) }.isSuccess }
                }) { p ->
                    val ip = p.address.hostAddress ?: return@exchange
                    parseNbstat(p.data, p.length)?.let { out[ip] = it; onReply(ip, it) }
                }
            }
        }
        return out
    }

    /** Where each name protocol listens; tests point these at servers of their own. */
    internal class NamePorts(val dns: Int = 53, val mdns: Int = 5353, val llmnr: Int = 5355, val llmnrGroup: String = "224.0.0.252")

    /**
     * Reverse names for many addresses at once. [byHost] is what devices say about themselves: mDNS (Apple, Linux, printers)
     * or LLMNR (Windows). [byDns] comes from the local DNS server, usually the router, which knows the names devices gave when
     * they joined. [dnsAnswered] holds the addresses every server gave a clear answer for, so nobody has to be asked again.
     */
    class ReverseNames(val byHost: Map<String, NameHint>, val byDns: Map<String, NameHint>, val dnsAnswered: Set<String>)

    internal fun reverseNames(
        ips: List<String>,
        dnsServers: List<String>,
        localIp: String?,
        rounds: List<Int> = listOf(500, 700, 900),
        ports: NamePorts = NamePorts(),
    ): ReverseNames {
        val ipOfName = ips.associateBy { Dns.reverseName(it) }
        val firstId = (1..20_000).random()
        val mdns = HashMap<String, String>()
        val llmnr = HashMap<String, String>()
        val dns = HashMap<String, String>()
        val answered = HashMap<String, HashSet<InetAddress>>()
        val servers = dnsServers.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
        if (ips.isNotEmpty()) runCatching {
            val group = InetAddress.getByName(ports.llmnrGroup)
            lanSocket(localIp).use { s ->
                fun send(q: ByteArray, to: InetAddress, port: Int) = if (runCatching { s.send(DatagramPacket(q, q.size, to, port)) }.isSuccess) 1 else 0
                exchange(s, rounds, send = { round ->
                    var n = 0
                    ips.forEachIndexed { i, ip ->
                        val id = firstId + i
                        val q = Dns.reverseName(ip) to 12
                        if (ip !in mdns && ip !in llmnr) {
                            n += send(Dns.query(q, id = id, unicastResponse = true), InetAddress.getByName(ip), ports.mdns)
                            if (round < 2) n += send(Dns.query(q, id = id), group, ports.llmnr)
                        }
                        if (ip !in dns) servers.filter { it !in answered[ip].orEmpty() }.forEach { n += send(Dns.query(q, id = id, recursion = true), it, ports.dns) }
                    }
                    n
                }) { p ->
                    val from = p.address.hostAddress
                    val ptr = Dns.parse(p.data, p.length).filter { it.type == 12 }
                    when (p.port) {
                        ports.dns -> if (p.address in servers && p.length >= 12) {
                            val ip = ips.getOrNull((((p.data[0].toInt() and 0xff) shl 8) or (p.data[1].toInt() and 0xff)) - firstId) ?: return@exchange
                            // 0 = answer, 3 = no such name. Anything else (refused, server failure) is worth another try.
                            if (p.data[3].toInt() and 0x0f in setOf(0, 3)) answered.getOrPut(ip) { HashSet() } += p.address
                            ptr.firstOrNull { it.name.equals(Dns.reverseName(ip), true) }?.let { dns[ip] = it.data }
                        }
                        ports.mdns, ports.llmnr -> ptr.forEach { r ->
                            val ip = ipOfName[r.name.lowercase()]
                            if (ip != null && ip == from) (if (p.port == ports.mdns) mdns else llmnr)[ip] = r.data
                        }
                    }
                }
            }
        }
        return ReverseNames(
            llmnr.mapValues { NameHint(it.value, "LLMNR") } + mdns.mapValues { NameHint(it.value, "mDNS") },
            dns.mapValues { NameHint(it.value, "DNS") },
            if (servers.isEmpty()) emptySet() else ips.filterTo(HashSet()) { it in dns || answered[it]?.size == servers.size },
        )
    }

    /**
     * DNS servers inside the network being scanned: the router and any private address. Public resolvers are left out: they
     * don't know local names, and they have no business seeing which addresses exist here.
     */
    fun lanDnsServers(net: NetworkSnapshot): List<String> =
        if (net.mode != null) emptyList()
        else (listOfNotNull(net.gateway) + net.dns.filter { Subnet.isValidIp(it) && InetAddress.getByName(it).isSiteLocalAddress }).distinct().take(3)

    /** SNMPv1 GET sysName.0 + sysDescr.0 with community "public". */
    private val SNMP_GET: ByteArray by lazy {
        val vb = { o: ByteArray -> tlv(0x30, tlv(0x06, o) + byteArrayOf(5, 0)) }
        val vbl = tlv(0x30, vb(oid(5)) + vb(oid(1)))
        val pdu = tlv(0xa0, byteArrayOf(2, 1, 0x2a, 2, 1, 0, 2, 1, 0) + vbl)
        tlv(0x30, byteArrayOf(2, 1, 0) + tlv(4, "public".toByteArray()) + pdu)
    }

    private fun oid(last: Int) = byteArrayOf(0x2b, 6, 1, 2, 1, 1, last.toByte(), 0)
    private fun tlv(t: Int, body: ByteArray) = byteArrayOf(t.toByte(), body.size.toByte()) + body

    internal fun parseSnmp(d: ByteArray): NameHint? = runCatching {
        fun valueAfter(o: ByteArray): String? {
            val needle = byteArrayOf(6, 8) + o
            val i = indexOf(d, needle)
            if (i < 0) return null
            var j = i + needle.size
            if (d[j].toInt() != 4) return null
            var len = d[j + 1].toInt() and 0xff
            j += 2
            if (len == 0x81) { len = d[j].toInt() and 0xff; j++ }
            return String(d, j, minOf(len, d.size - j), Charsets.UTF_8).trim().ifBlank { null }
        }
        val name = valueAfter(oid(5))
        val descr = valueAfter(oid(1))
        NameHint(name, "SNMP", null, buildMap {
            put("SNMP", "community 'public' answers")
            descr?.let { put("sysDescr", it.take(160)) }
        })
    }.getOrNull()

    fun snmpSweep(ips: List<String>, rounds: List<Int> = listOf(600, 800), port: Int = 161): Map<String, NameHint> {
        val out = HashMap<String, NameHint>()
        runCatching {
            DatagramSocket().use { s ->
                exchange(s, rounds, send = {
                    ips.count { ip -> ip !in out && runCatching { s.send(DatagramPacket(SNMP_GET, SNMP_GET.size, InetAddress.getByName(ip), port)) }.isSuccess }
                }) { p ->
                    val ip = p.address.hostAddress
                    if (ip != null && ip in ips) parseSnmp(p.data.copyOf(p.length))?.let { out[ip] = it }
                }
            }
        }
        return out
    }

    private fun indexOf(h: ByteArray, n: ByteArray): Int {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }

    /** SSDP M-SEARCH, then each device's own description for its name, model and maker. */
    suspend fun ssdp(windowMs: Int, localIp: String?): Map<String, NameHint> = coroutineScope {
        val locations = LinkedHashMap<String, Pair<String?, String?>>() // ip -> (location, server)
        runCatching {
            lanSocket(localIp).use { s ->
                val msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\nST: ssdp:all\r\n\r\n").toByteArray()
                val group = InetAddress.getByName("239.255.255.250")
                exchange(s, listOf(windowMs * 20 / 100, windowMs * 25 / 100, windowMs * 55 / 100), send = {
                    runCatching { s.send(DatagramPacket(msg, msg.size, group, 1900)) }
                    1
                }) { p ->
                    val ip = p.address.hostAddress ?: return@exchange
                    val text = String(p.data, 0, p.length)
                    fun hdr(n: String) = text.lineSequence()
                        .firstOrNull { it.startsWith("$n:", ignoreCase = true) }?.substringAfter(':')?.trim()
                    val prev = locations[ip]
                    locations[ip] = (prev?.first ?: hdr("LOCATION")) to (prev?.second ?: hdr("SERVER"))
                }
            }
        }
        locations.map { (ip, v) -> async(NET) { ip to describeUpnp(ip, v.first, v.second) } }.awaitAll().toMap()
    }

    private fun describeUpnp(ip: String, location: String?, server: String?): NameHint {
        val info = LinkedHashMap<String, String>()
        server?.let { info["UPnP server"] = it }
        var name: String? = null
        location?.let { l ->
            info["UPnP"] = l
            runCatching {
                val u = URL(l)
                // Read it only from the device that answered: the address in the reply could point anywhere.
                if (u.protocol != "http" || u.host != ip) return@runCatching
                val c = u.openConnection() as HttpURLConnection
                c.connectTimeout = 800; c.readTimeout = 1200; c.instanceFollowRedirects = false
                val xml = c.inputStream.bufferedReader().use { r -> CharArray(64_000).let { b -> String(b, 0, r.readFully(b)) } }
                name = xmlText(xml, "friendlyName")
                xmlText(xml, "manufacturer")?.let { info["Manufacturer"] = it }
                xmlText(xml, "modelName")?.let { m -> info["Model"] = listOfNotNull(m, xmlText(xml, "modelNumber")?.takeIf { it !in m }).joinToString(" ") }
                xmlText(xml, "deviceType")?.let { info["UPnP type"] = it.substringAfter("device:").substringBefore(':') }
            }
        }
        return NameHint(name, "UPnP", null, info)
    }
}

/** Fills the buffer as far as the stream goes; returns the number of characters read. */
internal fun java.io.Reader.readFully(b: CharArray): Int {
    var n = 0
    while (n < b.size) { val k = read(b, n, b.size - n); if (k < 0) break; n += k }
    return n
}
