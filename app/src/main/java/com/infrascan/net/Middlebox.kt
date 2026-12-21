package com.infrascan.net

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

/**
 * Ports the network answers instead of the device. A firewall or antivirus gateway that scans FTP (Sophos, Fortinet and
 * others) accepts every connection to port 21 itself and only then calls the real address, so a connect scan, nmap's
 * included, sees FTP open on every device behind it.
 *
 * Two checks catch that. A port open on many devices is tried on a few addresses where nothing answered during discovery:
 * when it opens there too, the network answers it, and a device keeps it only if its own banner differs from what the
 * empty addresses said. And an FTP port that accepts a connection without an FTP greeting has no FTP server behind it.
 */
object Middlebox {
    /** Host.extra key for the ports taken off a device, and why. */
    const val NOTE = "Answered by the network"

    class Result(val results: Map<String, PortScanResult>, val notes: Map<String, String>, val proxied: Set<Int>)

    suspend fun check(
        results: Map<String, PortScanResult>,
        /** Addresses in the scanned range where nothing answered. */
        quiet: List<String>,
        timeoutMs: Int = 800,
        ftpPorts: Set<Int> = setOf(21),
        ftpWaitMs: Int = 3000,
    ): Result = withContext(NET) {
        val counts = HashMap<Int, Int>()
        results.values.forEach { r -> r.open.forEach { counts.merge(it.port, 1, Int::plus) } }
        val suspects = counts.filter { (_, c) -> c >= 3 && c * 5 >= results.size }.keys.sorted()
        val decoys = spread(quiet, 3)
        // Port -> what the empty addresses said on it.
        val proxied: Map<Int, Set<String?>> = if (suspects.isEmpty() || decoys.isEmpty()) emptyMap() else {
            val probe = PortScanner.scanHosts(decoys.map { it to timeoutMs }, suspects, retry = false)
            suspects.mapNotNull { port ->
                val open = decoys.mapNotNull { d -> probe[d]?.open?.firstOrNull { it.port == port }?.let { d to it } }
                if (open.size < minOf(2, decoys.size)) null else port to open.mapTo(HashSet()) { (d, op) -> norm(op.banner, d) }
            }.toMap()
        }

        // An FTP port that did not greet gets a second, longer try: a slow server may take a while.
        val again: Map<Pair<String, Int>, String?> = coroutineScope {
            val sem = Semaphore(32)
            results.values.flatMap { r -> r.open.filter { it.port in ftpPorts && it.port !in proxied && silentFtp(it.banner) }.map { r.ip to it.port } }
                .map { key -> async { sem.withPermit { key to Banner.greeting(key.first, key.second, ftpWaitMs) } } }
                .awaitAll().toMap()
        }

        val notes = HashMap<String, String>()
        val out = results.mapValues { (ip, r) ->
            val gone = ArrayList<Int>()
            val why = ArrayList<String>()
            val open = r.open.mapNotNull { op ->
                val b = op.banner
                when {
                    op.port in proxied -> {
                        val own = b != null && norm(b, ip) !in proxied.getValue(op.port) && (op.port !in ftpPorts || !silentFtp(b))
                        if (own) op else {
                            gone += op.port; why += "${op.port}: a firewall or proxy on the network answers it for every address"; null
                        }
                    }
                    op.port in ftpPorts && silentFtp(b) -> {
                        val said = again[ip to op.port]
                        if (!silentFtp(said)) OpenPort(op.port, Banner.refineService(op.port, said), said) else {
                            gone += op.port
                            why += "${op.port}: the connection was accepted, but no FTP server answered" + ((said ?: b)?.let { " (${it.take(60)})" } ?: "")
                            null
                        }
                    }
                    else -> op
                }
            }
            if (why.isNotEmpty()) notes[ip] = why.joinToString("; ")
            if (gone.isEmpty() && open == r.open) r else r.copy(open = open, filtered = (r.filtered + gone).sorted())
        }
        Result(out, notes, proxied.keys)
    }

    /** Nothing, or an FTP reply that is not a welcome (421 "service not available" is what proxies send). */
    internal fun silentFtp(banner: String?): Boolean {
        val b = banner?.trimStart() ?: return true
        if (b.startsWith("220") || b.startsWith("120")) return false
        return Regex("^[1-5][0-9]{2}[ -]").containsMatchIn(b) // another FTP reply; any other text is some other service
    }

    /** Up to [k] addresses spread over the list, so one busy corner of the range does not decide. */
    internal fun spread(xs: List<String>, k: Int): List<String> =
        if (xs.size <= k) xs else (1..k).map { xs[it * xs.size / (k + 1)] }.distinct()

    private fun norm(banner: String?, ip: String) = banner?.replace(ip, "{ip}")?.trim()?.lowercase()
}
