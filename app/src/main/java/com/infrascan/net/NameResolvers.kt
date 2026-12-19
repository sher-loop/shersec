package com.infrascan.net

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.SocketTimeoutException
import java.net.URL

/** Minimal DNS wire-format writer/reader, enough for mDNS PTR/A/SRV/TXT. */
object Dns {
    data class Record(val name: String, val type: Int, val data: String)

    fun query(vararg names: Pair<String, Int>, unicastResponse: Boolean = false, id: Int = 0): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf((id shr 8).toByte(), id.toByte(), 0, 0, 0, names.size.toByte(), 0, 0, 0, 0, 0, 0))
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
    fun netbiosSweep(ips: List<String>, windowMs: Int = 1800, onReply: (String, NameHint) -> Unit = { _, _ -> }): Map<String, NameHint> {
        val out = HashMap<String, NameHint>()
        runCatching {
            DatagramSocket().use { s ->
                s.soTimeout = 150
                ips.forEach { ip -> runCatching { s.send(DatagramPacket(NBSTAT, NBSTAT.size, InetAddress.getByName(ip), 137)) } }
                val deadline = System.currentTimeMillis() + windowMs
                val buf = ByteArray(1024)
                while (System.currentTimeMillis() < deadline) {
                    val p = DatagramPacket(buf, buf.size)
                    try { s.receive(p) } catch (_: SocketTimeoutException) { continue }
                    val ip = p.address.hostAddress ?: continue
                    parseNbstat(buf, p.length)?.let { out[ip] = it; onReply(ip, it) }
                }
            }
        }
        return out
    }

    /** Unicast mDNS reverse lookup straight to the host's port 5353. */
    fun mdnsReverse(ip: String, timeoutMs: Int = 700): String? = runCatching {
        val rev = ip.split('.').reversed().joinToString(".") + ".in-addr.arpa"
        val q = Dns.query(rev to 12, unicastResponse = true)
        DatagramSocket().use { s ->
            s.soTimeout = timeoutMs
            s.send(DatagramPacket(q, q.size, InetAddress.getByName(ip), 5353))
            val buf = ByteArray(1500)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            Dns.parse(buf, p.length).firstOrNull { it.type == 12 }?.data?.removeSuffix(".local")?.ifBlank { null }
        }
    }.getOrNull()

    /** SNMPv1 GET sysName.0 + sysDescr.0 with community "public". */
    fun snmp(ip: String, timeoutMs: Int = 700): NameHint? = runCatching {
        fun oid(last: Int) = byteArrayOf(0x2b, 6, 1, 2, 1, 1, last.toByte(), 0)
        fun tlv(t: Int, body: ByteArray) = byteArrayOf(t.toByte(), body.size.toByte()) + body
        val vb = { o: ByteArray -> tlv(0x30, tlv(0x06, o) + byteArrayOf(5, 0)) }
        val vbl = tlv(0x30, vb(oid(5)) + vb(oid(1)))
        val pdu = tlv(0xa0, byteArrayOf(2, 1, 0x2a, 2, 1, 0, 2, 1, 0) + vbl)
        val msg = tlv(0x30, byteArrayOf(2, 1, 0) + tlv(4, "public".toByteArray()) + pdu)
        DatagramSocket().use { s ->
            s.soTimeout = timeoutMs
            s.send(DatagramPacket(msg, msg.size, InetAddress.getByName(ip), 161))
            val buf = ByteArray(1500)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            val d = buf.copyOf(p.length)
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
        }
    }.getOrNull()

    private fun indexOf(h: ByteArray, n: ByteArray): Int {
        outer@ for (i in 0..h.size - n.size) {
            for (j in n.indices) if (h[i + j] != n[j]) continue@outer
            return i
        }
        return -1
    }

    /**
     * Multicast mDNS browse for common service types. Returns ip -> hint (hostname + services).
     * Also reveals hosts that ignore ping.
     */
    fun mdnsBrowse(timeoutMs: Int = 2500): Map<String, NameHint> {
        val services = listOf(
            "_services._dns-sd._udp.local", "_http._tcp.local", "_ipp._tcp.local", "_printer._tcp.local",
            "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_smb._tcp.local",
            "_workstation._tcp.local", "_device-info._tcp.local", "_companion-link._tcp.local",
            "_spotify-connect._tcp.local", "_hap._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local",
            "_androidtvremote2._tcp.local", "_amzn-wplay._tcp.local", "_rtsp._tcp.local", "_homekit._tcp.local",
        )
        val found = HashMap<String, MutableMap<String, String>>()
        val names = HashMap<String, String>()
        runCatching {
            MulticastSocket(null).use { s ->
                s.reuseAddress = true
                s.bind(InetSocketAddress(0))
                s.soTimeout = 300
                s.timeToLive = 255
                val group = InetAddress.getByName("224.0.0.251")
                services.chunked(6).forEach { chunk ->
                    val q = Dns.query(*chunk.map { it to 12 }.toTypedArray())
                    s.send(DatagramPacket(q, q.size, group, 5353))
                }
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(9000)
                while (System.currentTimeMillis() < deadline) {
                    val p = DatagramPacket(buf, buf.size)
                    try { s.receive(p) } catch (_: SocketTimeoutException) { continue }
                    val ip = p.address.hostAddress ?: continue
                    val recs = Dns.parse(buf, p.length)
                    val info = found.getOrPut(ip) { mutableMapOf() }
                    recs.forEach { r ->
                        when (r.type) {
                            1 -> if (r.data == ip && r.name.endsWith(".local")) names[ip] = r.name.removeSuffix(".local")
                            12 -> if (r.name != "_services._dns-sd._udp.local") {
                                val svc = r.name.removeSuffix(".local")
                                info["mDNS"] = ((info["mDNS"]?.split(", ")?.toSet() ?: emptySet()) + svc).joinToString(", ")
                                val inst = r.data.substringBefore("._")
                                if (inst.isNotBlank() && "friendly" !in info) info["friendly"] = inst
                            }
                            16 -> r.data.split(';').forEach { kv ->
                                val k = kv.substringBefore('=').lowercase()
                                val v = kv.substringAfter('=', "")
                                when (k) {
                                    "md", "model", "ty", "usb_mdl" -> if (v.isNotBlank()) info["Model"] = v
                                    "fn" -> if (v.isNotBlank()) info["friendly"] = v
                                    "manufacturer", "usb_mfg" -> if (v.isNotBlank()) info["Manufacturer"] = v
                                }
                            }
                        }
                    }
                }
            }
        }
        return found.mapValues { (ip, info) ->
            val friendly = info.remove("friendly")
            NameHint(names[ip] ?: friendly, if (names[ip] != null) "mDNS" else "mDNS service", null, info)
        }
    }

    /** SSDP M-SEARCH, then fetch each device description for friendlyName/model/manufacturer. */
    fun ssdp(timeoutMs: Int = 2500): Map<String, NameHint> {
        val locations = HashMap<String, Pair<String?, String?>>() // ip -> (location, server)
        runCatching {
            DatagramSocket().use { s ->
                s.soTimeout = 300
                val msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\nST: ssdp:all\r\n\r\n").toByteArray()
                val grp = InetAddress.getByName("239.255.255.250")
                repeat(2) { s.send(DatagramPacket(msg, msg.size, grp, 1900)) }
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    val p = DatagramPacket(buf, buf.size)
                    try { s.receive(p) } catch (_: SocketTimeoutException) { continue }
                    val ip = p.address.hostAddress ?: continue
                    val text = String(buf, 0, p.length)
                    fun hdr(n: String) = text.lineSequence()
                        .firstOrNull { it.startsWith("$n:", ignoreCase = true) }?.substringAfter(':')?.trim()
                    val prev = locations[ip]
                    locations[ip] = (prev?.first ?: hdr("LOCATION")) to (prev?.second ?: hdr("SERVER"))
                }
            }
        }
        return locations.mapValues { (_, v) ->
            val (loc, server) = v
            val info = mutableMapOf<String, String>()
            server?.let { info["UPnP server"] = it }
            var name: String? = null
            loc?.let { l ->
                info["UPnP"] = l
                runCatching {
                    val c = URL(l).openConnection() as HttpURLConnection
                    c.connectTimeout = 800; c.readTimeout = 1200
                    val xml = c.inputStream.bufferedReader().use { it.readText().take(64_000) }
                    fun tag(t: String) = Regex("<$t>([^<]{1,120})</$t>").find(xml)?.groupValues?.get(1)?.trim()
                    name = tag("friendlyName")
                    tag("manufacturer")?.let { info["Manufacturer"] = it }
                    tag("modelName")?.let { m -> info["Model"] = listOfNotNull(m, tag("modelNumber")).joinToString(" ") }
                    tag("deviceType")?.let { info["UPnP type"] = it.substringAfter("device:").substringBefore(':') }
                }
            }
            NameHint(name, "UPnP", null, info)
        }
    }
}
