package com.infrascan.net

import java.util.Locale

/**
 * Scan ranges as people type them: "10.0.0.0-10.0.1.254", "10.0.0.0 to 10.0.1.254", "10.0.0.10-50",
 * "10.0.0.0-1.254", "10.0.0.0/23", "10.0.0.*" or single addresses, several separated by commas or spaces.
 * Only local addresses are scanned: the private ranges, carrier-grade NAT, link-local and the network the phone is on.
 */
object Targets {
    /** Most addresses one scan takes (a /20). */
    const val MAX = 4096

    /** Longest text taken. */
    const val MAX_TEXT = 400

    /** Addresses a phone may scan wherever it is: 10/8, 172.16/12, 192.168/16, 100.64/10 (carrier-grade NAT), 169.254/16. */
    private val LOCAL = listOf("10.0.0.0" to 8, "172.16.0.0" to 12, "192.168.0.0" to 16, "100.64.0.0" to 10, "169.254.0.0" to 16)
        .map { (a, p) -> block(addr(a)!!, p) }

    class Range internal constructor(
        /** What was typed, tidied up: "10.0.0.0-10.0.1.254". */
        val text: String,
        private val blocks: List<LongRange>,
    ) {
        /** How many addresses get scanned. */
        val size: Int = blocks.sumOf { it.last - it.first + 1 }.toInt()

        /** Every address, lowest first. */
        val addresses: List<String> get() = blocks.flatMap { b -> (b.first..b.last).map { ip(it) } }

        /** First and last address: "10.0.0.1 – 10.0.1.254". */
        val span: String get() = ip(blocks.first().first).let { a -> ip(blocks.last().last).let { b -> if (a == b) a else "$a – $b" } }

        /** True when [span] only repeats what was typed. */
        val plain: Boolean get() = blocks.size == 1 && (text == span.replace(" – ", "-") || text == span)
    }

    sealed interface Parsed {
        class Ok(val range: Range) : Parsed
        class Bad(val why: String) : Parsed
    }

    private class Refused(val why: String) : Exception(why)

    /** Checks [text] against the network the phone is on ([net]), which is also allowed when its addresses are not private. */
    fun parse(text: String, net: NetworkSnapshot?): Parsed = try {
        val t = tidy(text)
        if (t.isEmpty()) throw Refused("Type an address or a range")
        if (t.length > MAX_TEXT) throw Refused("Too long: up to $MAX_TEXT characters")
        var blocks = merge(t.split(", ").map { item(it) })
        val here = net?.localIp?.let { addr(it) }?.let { a -> net.prefix.takeIf { it in 16..32 }?.let { p -> block(a, p) } }
        val zones = LOCAL + listOfNotNull(here)
        for (b in blocks) {
            var a = b.first
            while (a <= b.last) {
                val z = zones.filter { a in it }.maxByOrNull { it.last }
                    ?: throw Refused("${ip(a)} is not a local address. Only private ranges and this network can be scanned.")
                a = z.last + 1
            }
        }
        // The network and broadcast addresses of the phone's own subnet are no devices.
        if (here != null && net.prefix <= 30) blocks = blocks.minus(here.first).minus(here.last)
        val n = blocks.sumOf { it.last - it.first + 1 }
        if (n == 0L) throw Refused("No addresses left to scan")
        if (n > MAX) throw Refused("That is ${count(n)} addresses. One scan takes up to ${count(MAX.toLong())}.")
        Parsed.Ok(Range(t, blocks))
    } catch (e: Refused) {
        Parsed.Bad(e.why)
    }

    /** The same addresses give the same key, however they were written: for finding the previous scan of a range. */
    fun key(text: String?): String? = text?.let { t ->
        runCatching { merge(tidy(t).split(", ").map { item(it) }).joinToString(",") { "${it.first}-${it.last}" } }.getOrElse { tidy(t) }
    }

    /** One spelling for dashes, "to", spaces and separators: "10.0.0.0 to 10.0.1.254" becomes "10.0.0.0-10.0.1.254". */
    fun tidy(text: String): String = text.trim()
        .replace(Regex("\\s*[–—]\\s*|\\s+(?i:to)\\s+|\\s*-\\s*"), "-")
        .replace(Regex("\\s*/\\s*"), "/")
        .split(Regex("[\\s,;]+")).filter { it.isNotEmpty() }.joinToString(", ")

    fun count(n: Long): String = String.format(Locale.US, "%,d", n)

    private fun item(s: String): LongRange {
        val bad: () -> Nothing = { throw Refused("\"$s\" is not an address or a range") }
        return when {
            '/' in s -> {
                val base = addr(s.substringBefore('/')) ?: bad()
                val p = s.substringAfter('/').takeIf { it.isNotEmpty() && it.length <= 2 && it.all { c -> c in '0'..'9' } }?.toInt()?.takeIf { it <= 32 } ?: bad()
                val b = block(base, p)
                if (p <= 30) b.first + 1..b.last - 1 else b
            }
            '*' in s -> {
                val parts = s.split('.')
                val star = parts.indexOf("*")
                if (parts.size != 4 || star < 1 || parts.drop(star).any { it != "*" }) bad()
                val base = addr(parts.mapIndexed { i, x -> if (i >= star) "0" else x }.joinToString(".")) ?: bad()
                base..base + (1L shl (8 * (4 - star))) - 1
            }
            '-' in s -> {
                val head = s.substringBefore('-')
                val tail = s.substringAfter('-').split('.')
                val a = addr(head) ?: bad()
                if (tail.size > 4) bad()
                // "10.0.0.10-50" and "10.0.0.0-1.254" take the missing leading parts from the start.
                val b = addr((head.split('.').take(4 - tail.size) + tail).joinToString(".")) ?: bad()
                if (b < a) throw Refused("\"$s\" ends before it starts")
                a..b
            }
            else -> (addr(s) ?: bad()).let { it..it }
        }
    }

    private fun addr(s: String): Long? {
        val p = s.split('.')
        if (p.size != 4) return null
        var v = 0L
        for (x in p) {
            if (x.isEmpty() || x.length > 3 || !x.all { it in '0'..'9' }) return null
            val n = x.toInt()
            if (n > 255) return null
            v = v * 256 + n
        }
        return v
    }

    private fun ip(v: Long): String = "${v ushr 24 and 255}.${v ushr 16 and 255}.${v ushr 8 and 255}.${v and 255}"

    /** Every address of the network [a]/[p] belongs to, network and broadcast addresses included. */
    private fun block(a: Long, p: Int): LongRange {
        val size = 1L shl (32 - p)
        val first = a / size * size
        return first..first + size - 1
    }

    private fun merge(list: List<LongRange>): List<LongRange> {
        val out = ArrayList<LongRange>()
        for (b in list.sortedBy { it.first }) {
            val last = out.lastOrNull()
            if (last != null && b.first <= last.last + 1) out[out.size - 1] = last.first..maxOf(last.last, b.last) else out += b
        }
        return out
    }

    private fun List<LongRange>.minus(x: Long): List<LongRange> = flatMap { b ->
        if (x !in b) listOf(b) else listOf(b.first..x - 1, x + 1..b.last).filter { !it.isEmpty() }
    }
}
