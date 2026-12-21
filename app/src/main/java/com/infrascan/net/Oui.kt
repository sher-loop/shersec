package com.infrascan.net

import android.content.Context

/** MAC prefix -> vendor, from the Wireshark manuf list bundled in assets/oui.tsv. */
object Oui {
    @Volatile private var table: Map<String, String>? = null

    fun load(ctx: Context) {
        if (table != null) return
        synchronized(this) {
            if (table != null) return
            val m = HashMap<String, String>(48_000)
            ctx.assets.open("oui.tsv").bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val tab = line.indexOf('\t')
                    if (tab == 6) m[line.substring(0, 6)] = line.substring(7)
                }
            }
            table = m
        }
    }

    fun vendor(mac: String?): String? {
        if (mac == null) return null
        val key = mac.replace(":", "").replace("-", "").uppercase().take(6)
        if (key == QEMU) return "QEMU / KVM virtual machine"
        if (isRandomized(mac)) return "Private (randomized MAC)"
        return table?.get(key)
    }

    /** QEMU and KVM give virtual machines 52:54:00:…, a locally administered prefix that no maker owns. */
    private const val QEMU = "525400"

    /**
     * False for a MAC no network card has: a globally unique prefix that no maker owns. Samba domain controllers fill the
     * MAC field of their NetBIOS answer with stray memory, such as F0:17:48:BA:C8:7F. True when the list is not loaded.
     */
    fun plausible(mac: String): Boolean = table.let { t -> t == null || plausible(mac) { it in t } }

    internal fun plausible(mac: String, known: (String) -> Boolean): Boolean {
        val key = mac.replace(":", "").replace("-", "").uppercase().take(6)
        return key.length == 6 && (isRandomized(mac) || known(key))
    }

    /** Locally administered bit set: phones' per-network random MACs. */
    fun isRandomized(mac: String): Boolean {
        val first = mac.take(2).toIntOrNull(16) ?: return false
        return first and 0x02 != 0
    }

    /** "AA:BB:CC:DD:EE:FF", or null when this is not the MAC of one device. */
    fun normalize(mac: String): String? {
        val hex = mac.filter { it !in ":-. " }.uppercase()
        if (hex.length != 12 || hex.any { it !in "0123456789ABCDEF" } || hex.all { it == '0' } || hex.all { it == 'F' }) return null
        return hex.chunked(2).joinToString(":")
    }

    /**
     * Each has to stand alone: a letter that is not hex is a typo, and with more hex groups around it, it is something else.
     * "MAC:3C5AB4123456", as printed on labels, and a full stop after it are fine.
     */
    private val NOTATIONS = listOf(
        "[0-9a-f]{1,2}([:-] ?[0-9a-f]{1,2}){5}", // 3C:5A:B4:12:34:56, 3c-5a-b4-12-34-56, and macOS without leading zeros
        "[0-9a-f]{2}( [0-9a-f]{2}){5}", // 3C 5A B4 12 34 56
        "[0-9a-f]{4}([.:-][0-9a-f]{4}){2}", // 3c5a.b412.3456
        "[0-9a-f]{12}", // 3C5AB4123456
    ).map { Regex("(?i)(?<![0-9a-z])(?<!(?<![0-9a-z])[0-9a-f]{1,4}[:.-])$it(?![0-9a-z])(?![:.-][0-9a-z])") }

    /** The MAC in text someone typed or pasted, in any usual notation. */
    fun find(text: String): String? {
        val t = text.filter { Character.getType(it) != Character.FORMAT.toInt() }
        return NOTATIONS.firstNotNullOfOrNull { r -> r.find(t)?.value }?.let { m ->
            normalize(if (m.count { it == ':' || it == '-' } == 5) m.split(':', '-').joinToString("") { it.trim().padStart(2, '0') } else m)
        }
    }
}
