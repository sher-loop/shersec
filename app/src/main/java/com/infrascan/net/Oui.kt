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
        if (isRandomized(mac)) return "Private (randomized MAC)"
        val key = mac.replace(":", "").replace("-", "").uppercase().take(6)
        return table?.get(key)
    }

    /** Locally administered bit set: phones' per-network random MACs. */
    fun isRandomized(mac: String): Boolean {
        val first = mac.take(2).toIntOrNull(16) ?: return false
        return first and 0x02 != 0
    }

    fun normalize(mac: String): String? {
        val hex = mac.filter { it.isLetterOrDigit() }.uppercase()
        if (hex.length != 12 || hex == "000000000000" || hex == "FFFFFFFFFFFF") return null
        return hex.chunked(2).joinToString(":")
    }
}
