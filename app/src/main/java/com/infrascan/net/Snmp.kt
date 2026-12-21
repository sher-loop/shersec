package com.infrascan.net

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * A small read-only SNMP GET client (BER encoder and decoder). It only asks devices that already answered the
 * community "public" in the discovery sweep, and only for a few values that tell switches, access points and firewalls apart.
 */
object Snmp {
    const val SYS_DESCR = "1.3.6.1.2.1.1.1.0"
    const val SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
    const val SYS_NAME = "1.3.6.1.2.1.1.5.0"
    /** Which layers the device works at: 2 = bridging (switches), 4 = routing, 64 = applications. */
    const val SYS_SERVICES = "1.3.6.1.2.1.1.7.0"
    /** BRIDGE-MIB dot1dBaseNumPorts: the number of switching ports. */
    const val BRIDGE_PORTS = "1.3.6.1.2.1.17.1.2.0"

    /** Firmware version, for makers that keep it out of sysDescr. Keyed by enterprise number. */
    val VERSION_OIDS = mapOf(
        12356 to "1.3.6.1.4.1.12356.101.4.1.1.0", // FORTINET-FORTIGATE-MIB fgSysVersion
        25461 to "1.3.6.1.4.1.25461.2.1.2.1.1.0", // PAN-COMMON-MIB panSysSwVersion
        14988 to "1.3.6.1.4.1.14988.1.1.4.4.0", // MIKROTIK-MIB mtxrLicVersion
    )

    /** IANA private enterprise numbers of network gear makers (the 5th arc of sysObjectID). */
    val ENTERPRISES = mapOf(
        9 to "Cisco", 43 to "3Com", 171 to "D-Link", 207 to "Allied Telesis", 674 to "Dell", 890 to "Zyxel",
        1588 to "Brocade", 1916 to "Extreme Networks", 1991 to "Brocade", 2011 to "Huawei", 2604 to "Sophos",
        2620 to "Check Point", 2636 to "Juniper", 3097 to "WatchGuard", 3224 to "Juniper", 3902 to "ZTE", 3955 to "Linksys",
        4526 to "Netgear", 4881 to "Ruijie", 5951 to "Citrix", 6486 to "Alcatel-Lucent", 8741 to "SonicWall",
        11863 to "TP-Link", 12356 to "Fortinet", 12532 to "Ivanti", 14179 to "Cisco", 14823 to "Aruba", 14988 to "MikroTik",
        17713 to "Cambium", 21067 to "Sophos", 25053 to "Ruckus", 25461 to "Palo Alto Networks", 25506 to "H3C",
        26928 to "Aerohive", 29671 to "Cisco Meraki", 30065 to "Arista", 41112 to "Ubiquiti",
    )

    fun enterprise(objectId: String?): Int? {
        val p = "1.3.6.1.4.1."
        if (objectId == null || !objectId.startsWith(p)) return null
        return objectId.removePrefix(p).substringBefore('.').toIntOrNull()
    }

    fun vendor(objectId: String?): String? = enterprise(objectId)?.let { ENTERPRISES[it] }

    // ------------------------------------------------------------------ BER

    private fun length(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }

    private fun tlv(tag: Int, body: ByteArray) = byteArrayOf(tag.toByte()) + length(body.size) + body

    private fun integer(v: Int) = tlv(0x02, BigInteger.valueOf(v.toLong()).toByteArray())

    private fun base128(v: Long, out: ByteArrayOutputStream) {
        val groups = ArrayList<Int>()
        var x = v
        do { groups += (x and 0x7f).toInt(); x = x shr 7 } while (x > 0)
        for (i in groups.indices.reversed()) out.write(if (i > 0) groups[i] or 0x80 else groups[i])
    }

    fun oidBytes(oid: String): ByteArray {
        val arcs = oid.split('.').map { it.toLong() }
        require(arcs.size >= 2)
        val out = ByteArrayOutputStream()
        base128(arcs[0] * 40 + arcs[1], out)
        arcs.drop(2).forEach { base128(it, out) }
        return out.toByteArray()
    }

    /** GetRequest for [oids]. [version] 1 = SNMPv2c, 0 = SNMPv1. */
    fun encodeGet(oids: List<String>, requestId: Int, version: Int = 1, community: String = "public"): ByteArray {
        val binds = oids.fold(ByteArray(0)) { acc, o -> acc + tlv(0x30, tlv(0x06, oidBytes(o)) + byteArrayOf(5, 0)) }
        val pdu = tlv(0xa0, integer(requestId) + integer(0) + integer(0) + tlv(0x30, binds))
        return tlv(0x30, integer(version) + tlv(0x04, community.toByteArray()) + pdu)
    }

    class Response(val requestId: Int, val error: Int, val values: Map<String, String>)

    private class Reader(val d: ByteArray) {
        var pos = 0

        /** Reads a tag and length; returns the tag and the end of its value. */
        fun header(): Pair<Int, Int> {
            val tag = d[pos++].toInt() and 0xff
            var n = d[pos++].toInt() and 0xff
            if (n and 0x80 != 0) {
                val k = n and 0x7f
                require(k in 1..3)
                n = 0
                repeat(k) { n = (n shl 8) or (d[pos++].toInt() and 0xff) }
            }
            require(pos + n <= d.size)
            return tag to pos + n
        }

        fun enter(tag: Int): Int {
            val (t, end) = header()
            require(t == tag)
            return end
        }

        fun bytes(tag: Int): ByteArray {
            val end = enter(tag)
            return d.copyOfRange(pos, end).also { pos = end }
        }

        fun int(): Int = signed(bytes(0x02)).toInt()
    }

    private fun signed(b: ByteArray) = if (b.isEmpty()) BigInteger.ZERO else BigInteger(b)

    fun oidString(b: ByteArray): String {
        val arcs = ArrayList<Long>()
        var v = 0L
        for (x in b) {
            v = (v shl 7) or (x.toLong() and 0x7f)
            if (x.toInt() and 0x80 == 0) { arcs += v; v = 0 }
        }
        if (arcs.isEmpty()) return ""
        val first = arcs[0]
        val head = if (first < 80) listOf(first / 40, first % 40) else listOf(2L, first - 80)
        return (head + arcs.drop(1)).joinToString(".")
    }

    private fun text(b: ByteArray): String {
        val s = String(b, Charsets.UTF_8).trimEnd('\u0000')
        val printable = s.count { it == '\n' || it == '\r' || it == '\t' || it >= ' ' }
        return if (s.isNotEmpty() && printable * 10 >= s.length * 9) s.filter { it >= ' ' || it == '\n' }
        else b.joinToString(":") { "%02x".format(it) }
    }

    /** Decodes a GetResponse; values that are missing on the device (noSuchObject and the like) are left out. */
    fun decode(d: ByteArray): Response? = runCatching {
        val r = Reader(d)
        r.enter(0x30)
        r.int() // version
        r.bytes(0x04) // community
        r.enter(0xa2)
        val id = r.int()
        val error = r.int()
        r.int() // error index
        val listEnd = r.enter(0x30)
        val out = LinkedHashMap<String, String>()
        while (r.pos < listEnd) {
            val end = r.enter(0x30)
            val oid = oidString(r.bytes(0x06))
            val (tag, vEnd) = r.header()
            val v = d.copyOfRange(r.pos, vEnd)
            when (tag) {
                0x02 -> signed(v).toString()
                0x04 -> text(v)
                0x06 -> oidString(v)
                0x40 -> v.joinToString(".") { (it.toInt() and 0xff).toString() }
                0x41, 0x42, 0x43, 0x46, 0x47 -> BigInteger(1, v).toString()
                else -> null // NULL, noSuchObject, noSuchInstance, endOfMibView
            }?.let { out[oid] = it }
            r.pos = end
        }
        Response(id, error, out)
    }.getOrNull()

    /** One device, one socket. Remembers which SNMP version answered. */
    class Session(ip: String, private val port: Int = 161, private val timeoutMs: Int = 800) : AutoCloseable {
        private val addr = InetAddress.getByName(ip)
        private val socket = DatagramSocket()
        private var id = (System.nanoTime() and 0x3fffffff).toInt()
        var version: Int? = null
            private set

        /**
         * The values that came back, by OID; empty when the device refused the request (SNMPv1 refuses a whole request when
         * one OID is missing); null when it did not answer. Tries SNMPv2c first, then v1.
         */
        fun get(oids: List<String>, tries: Int = 2): Map<String, String>? {
            for (v in version?.let { listOf(it) } ?: listOf(1, 0)) repeat(tries) {
                val rid = ++id
                val q = encodeGet(oids, rid, v)
                socket.send(DatagramPacket(q, q.size, addr, port))
                val deadline = System.currentTimeMillis() + timeoutMs
                while (true) {
                    val left = deadline - System.currentTimeMillis()
                    if (left <= 0) break
                    socket.soTimeout = left.toInt()
                    val buf = ByteArray(4096)
                    val p = DatagramPacket(buf, buf.size)
                    try { socket.receive(p) } catch (_: SocketTimeoutException) { break }
                    if (p.address != addr) continue
                    val r = decode(buf.copyOf(p.length)) ?: continue
                    if (r.requestId != rid) continue
                    version = v
                    return if (r.error == 0) r.values else emptyMap()
                }
            }
            return null
        }

        override fun close() = socket.close()
    }

    /** Facts from a device that answers "public": maker (sysObjectID), full sysDescr, layers, switching ports, firmware. */
    fun facts(ip: String, port: Int = 161, timeoutMs: Int = 800): Map<String, String> {
        val f = LinkedHashMap<String, String>()
        runCatching {
            Session(ip, port, timeoutMs).use { s ->
                val sys = s.get(listOf(SYS_DESCR, SYS_OBJECT_ID, SYS_SERVICES)) ?: return@use
                sys[SYS_DESCR]?.let { d -> clean(d, 300)?.let { f["snmp.descr"] = it } }
                val oid = sys[SYS_OBJECT_ID]
                oid?.let { o -> f["snmp.objectId"] = o; vendor(o)?.let { f["snmp.vendor"] = it } }
                sys[SYS_SERVICES]?.let { f["snmp.services"] = it }
                s.get(listOf(BRIDGE_PORTS), tries = 1)?.get(BRIDGE_PORTS)?.let { f["snmp.bridgePorts"] = it }
                VERSION_OIDS[enterprise(oid)]?.let { v -> s.get(listOf(v), tries = 1)?.get(v)?.let { fw -> clean(fw, 80)?.let { f["snmp.firmware"] = it } } }
            }
        }
        return f
    }

    private fun clean(s: String, max: Int) = s.replace(Regex("\\s+"), " ").trim().take(max).ifEmpty { null }
}
