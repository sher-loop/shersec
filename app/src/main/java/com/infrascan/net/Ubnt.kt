package com.infrascan.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Ubiquiti's discovery protocol (UDP 10001), the one the UniFi controller uses to find devices: a 4-byte question,
 * answered with the model, firmware, name and MAC. Read-only.
 */
object Ubnt {
    const val PORT = 10001
    private val PROBE = byteArrayOf(1, 0, 0, 0)

    data class Info(
        val mac: String? = null,
        val ip: String? = null,
        val firmware: String? = null,
        val name: String? = null,
        val platform: String? = null,
        val model: String? = null,
        val essid: String? = null,
        val version: String? = null,
    ) {
        fun facts(): Map<String, String> = buildMap {
            mac?.let { put("ubnt.mac", it) }
            firmware?.let { put("ubnt.firmware", it) }
            name?.let { put("ubnt.name", it) }
            platform?.let { put("ubnt.platform", it) }
            model?.let { put("ubnt.model", it) }
            essid?.let { put("ubnt.essid", it) }
            version?.let { put("ubnt.version", it) }
        }
    }

    private fun text(b: ByteArray): String? =
        String(b, Charsets.UTF_8).filter { it >= ' ' && it != '\u007f' }.trim().take(64).ifEmpty { null }

    private fun mac(b: ByteArray, from: Int = 0) = (from until from + 6).joinToString(":") { "%02x".format(b[it]) }

    /** A version 1 reply: 01 00 <length:2> then entries of <type:1> <length:2> <value>. */
    fun parse(d: ByteArray): Info? {
        if (d.size < 4 || d[0].toInt() != 1 || d[1].toInt() != 0) return null
        val total = ((d[2].toInt() and 0xff) shl 8) or (d[3].toInt() and 0xff)
        val end = minOf(d.size, 4 + total)
        var i = 4
        var info = Info()
        while (i + 3 <= end) {
            val type = d[i].toInt() and 0xff
            val n = ((d[i + 1].toInt() and 0xff) shl 8) or (d[i + 2].toInt() and 0xff)
            val s = i + 3
            if (s + n > end) break
            val v = d.copyOfRange(s, s + n)
            info = when (type) {
                0x01 -> if (n == 6 && info.mac == null) info.copy(mac = mac(v)) else info
                0x02 -> if (n == 10) info.copy(mac = info.mac ?: mac(v), ip = info.ip ?: (6..9).joinToString(".") { (v[it].toInt() and 0xff).toString() }) else info
                0x03 -> info.copy(firmware = text(v))
                0x0b -> info.copy(name = text(v))
                0x0c -> info.copy(platform = text(v))
                0x0d -> info.copy(essid = text(v))
                0x14 -> info.copy(model = text(v))
                0x16 -> info.copy(version = text(v))
                else -> info
            }
            i = s + n
        }
        return info.takeIf { it != Info() }
    }

    /**
     * Asks every address from one socket, then listens: a whole network in about a second. Android hides other devices'
     * MAC addresses, so this is how access points that show nothing but SSH are found.
     */
    fun sweep(ips: List<String>, rounds: List<Int> = listOf(500, 700), port: Int = PORT): Map<String, Info> {
        val out = HashMap<String, Info>()
        if (ips.isEmpty()) return out
        val wanted = ips.toHashSet()
        runCatching {
            DatagramSocket().use { s ->
                for (windowMs in rounds) {
                    val ask = ips.filter { it !in out }
                    if (ask.isEmpty()) break
                    ask.forEach { ip -> runCatching { s.send(DatagramPacket(PROBE, PROBE.size, InetAddress.getByName(ip), port)) } }
                    val deadline = System.currentTimeMillis() + windowMs
                    while (true) {
                        val left = deadline - System.currentTimeMillis()
                        if (left <= 0) break
                        s.soTimeout = left.toInt()
                        val buf = ByteArray(2048)
                        val p = DatagramPacket(buf, buf.size)
                        val got = try { s.receive(p); true } catch (_: SocketTimeoutException) { break } catch (_: java.io.IOException) { false }
                        if (!got) continue
                        val ip = p.address?.hostAddress ?: continue
                        if (ip in wanted) parse(buf.copyOf(p.length))?.let { out[ip] = it }
                    }
                }
            }
        }
        return out
    }

    /** Asks one device; null when it does not answer (most devices are not Ubiquiti). */
    fun query(ip: String, port: Int = PORT, timeoutMs: Int = 500, tries: Int = 2): Info? = runCatching {
        val addr = InetAddress.getByName(ip)
        DatagramSocket().use { s ->
            repeat(tries) {
                s.send(DatagramPacket(PROBE, PROBE.size, addr, port))
                val deadline = System.currentTimeMillis() + timeoutMs
                while (true) {
                    val left = deadline - System.currentTimeMillis()
                    if (left <= 0) break
                    s.soTimeout = left.toInt()
                    val buf = ByteArray(2048)
                    val p = DatagramPacket(buf, buf.size)
                    try { s.receive(p) } catch (_: SocketTimeoutException) { break }
                    if (p.address != addr) continue
                    parse(buf.copyOf(p.length))?.let { return@runCatching it }
                }
            }
            null
        }
    }.getOrNull()
}
