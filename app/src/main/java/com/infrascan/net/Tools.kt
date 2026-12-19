package com.infrascan.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

object Tools {

    /** Uses the system ping binary, which Android lets apps run without root. */
    fun ping(host: String, count: Int = 5): Flow<String> = flow {
        val p = ProcessBuilder("ping", "-c", count.toString(), "-W", "2", host.trim())
            .redirectErrorStream(true).start()
        try {
            p.inputStream.bufferedReader().useLines { lines ->
                for (l in lines) { if (!currentCoroutineContext().isActive) break; emit(l) }
            }
        } finally { p.destroy() }
    }.flowOn(Dispatchers.IO)

    /** Traceroute built from ping with increasing TTL (ICMP time-exceeded replies). */
    fun traceroute(host: String, maxHops: Int = 30): Flow<String> = flow {
        val target = runCatching { InetAddress.getByName(host.trim()).hostAddress }.getOrNull()
        if (target == null) { emit("Cannot resolve $host"); return@flow }
        emit("traceroute to $host ($target), $maxHops hops max")
        for (ttl in 1..maxHops) {
            if (!currentCoroutineContext().isActive) break
            val t0 = System.currentTimeMillis()
            val out = runCatching {
                val p = ProcessBuilder("ping", "-c", "1", "-W", "1", "-t", ttl.toString(), target)
                    .redirectErrorStream(true).start()
                p.inputStream.bufferedReader().readText().also { p.waitFor(); p.destroy() }
            }.getOrDefault("")
            val ms = System.currentTimeMillis() - t0
            val from = Regex("[Ff]rom ([0-9.]+)").find(out)?.groupValues?.get(1)
            val reached = Regex("bytes from ([0-9.]+)").find(out)?.groupValues?.get(1)
            val hop = reached ?: from
            if (hop == null) emit("%2d  *".format(ttl))
            else {
                val name = runCatching { InetAddress.getByName(hop).canonicalHostName }.getOrNull()
                    ?.takeUnless { it == hop }?.let { " ($it)" } ?: ""
                val rtt = Regex("time=([0-9.]+)").find(out)?.groupValues?.get(1)?.let { "$it ms" } ?: "~$ms ms"
                emit("%2d  %s%s  %s".format(ttl, hop, name, rtt))
            }
            if (reached != null || hop == target) { emit("Reached target in $ttl hops"); break }
        }
    }.flowOn(Dispatchers.IO)

    private val TYPES = linkedMapOf("A" to 1, "AAAA" to 28, "CNAME" to 5, "MX" to 15, "NS" to 2, "TXT" to 16, "PTR" to 12, "SOA" to 6)

    fun dnsLookup(name: String, server: String?): Flow<String> = flow {
        val q = name.trim().trimEnd('.')
        val srv = server?.takeIf { it.isNotBlank() } ?: "1.1.1.1"
        emit("Server: $srv")
        if (Subnet.isValidIp(q)) {
            val rev = q.split('.').reversed().joinToString(".") + ".in-addr.arpa"
            query(rev, 12, srv).forEach { emit("PTR    $it") }
            return@flow
        }
        for ((label, type) in TYPES) {
            if (type == 12) continue
            val r = query(q, type, srv)
            r.forEach { emit("${label.padEnd(6)} $it") }
        }
    }.flowOn(Dispatchers.IO)

    private fun query(name: String, type: Int, server: String): List<String> = runCatching {
        val id = (Math.random() * 65535).toInt()
        val pkt = Dns.query(name to type, id = id).also { it[2] = 0x01 } // recursion desired
        DatagramSocket().use { s ->
            s.soTimeout = 2500
            s.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(server), 53))
            val buf = ByteArray(4096)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            Dns.parse(buf, p.length).filter { it.type == type }.map { it.data }
        }
    }.getOrDefault(emptyList())

    fun whois(query: String): Flow<String> = flow {
        val q = query.trim()
        val first = raw("whois.iana.org", q)
        val refer = Regex("(?im)^(refer|whois):\\s*(\\S+)").find(first)?.groupValues?.get(2)
        val text = if (refer != null && refer != "whois.iana.org") {
            emit("→ $refer"); raw(refer, q).ifBlank { first }
        } else first
        text.lineSequence().filter { it.isNotBlank() && !it.startsWith("%") && !it.startsWith("#") }
            .take(120).forEach { emit(it) }
    }.flowOn(Dispatchers.IO)

    private fun raw(server: String, q: String): String = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress(server, 43), 4000)
            s.soTimeout = 6000
            s.getOutputStream().write("$q\r\n".toByteArray())
            s.getInputStream().bufferedReader().readText()
        }
    }.getOrElse { "whois error: ${it.message}" }

    /** Magic packet: 6 x 0xFF then the MAC 16 times, to UDP/9 broadcast. */
    fun wakeOnLan(mac: String, broadcast: String): String = runCatching {
        val norm = Oui.normalize(mac) ?: return "Invalid MAC address"
        val macBytes = norm.split(':').map { it.toInt(16).toByte() }.toByteArray()
        val pkt = ByteArray(6) { 0xff.toByte() } + (1..16).flatMap { macBytes.toList() }
        DatagramSocket().use { s ->
            s.broadcast = true
            listOf(broadcast, "255.255.255.255").distinct().forEach { b ->
                s.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(b), 9))
            }
        }
        "Magic packet sent to $norm via $broadcast"
    }.getOrElse { "Failed: ${it.message}" }

    fun broadcastOf(ip: String, prefix: Int): String =
        Subnet.fromInt(Subnet.toInt(ip) or Subnet.mask(prefix).inv())
}
