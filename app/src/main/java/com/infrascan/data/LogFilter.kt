package com.infrascan.data

import com.infrascan.net.ScanRecord
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Templates

/** What the scan log shows: one network by its Wi-Fi name, one scan type, and words to search for. Null means all. */
data class LogFilter(val query: String = "", val network: String? = null, val type: String? = null) {
    /** This filter without a network or scan type that has no scans left in the log, so that a deleted scan cannot leave it empty. */
    fun on(all: List<ScanRecord>): LogFilter {
        val n = network?.takeIf { n -> all.any { it.network.label == n } }
        return copy(network = n, type = type?.takeIf { t -> all.any { typeOf(it).id == t && (n == null || it.network.label == n) } })
    }

    fun apply(all: List<ScanRecord>): List<ScanRecord> {
        val q = query.trim().lowercase()
        return all.filter { r ->
            (network == null || r.network.label == network) && (type == null || typeOf(r).id == type) &&
                (q.isEmpty() || listOfNotNull(r.network.label, r.network.ssid, r.network.cidr, r.range, typeOf(r).name, Fmt.dateTime(r.startedAt)).any { q in it.lowercase() })
        }
    }

    companion object {
        /** The kind of scan a saved scan was. */
        fun typeOf(r: ScanRecord): ScanTemplate = Templates.byId(r.policy ?: Templates.DISCOVERY.id)

        /** Networks in the log with their number of scans, most scanned first. */
        fun networks(all: List<ScanRecord>): List<Pair<String, Int>> =
            all.groupingBy { it.network.label }.eachCount().toList().sortedWith(compareByDescending<Pair<String, Int>> { it.second }.thenBy { it.first })

        /** Scan types in the log with their number of scans, in the order of the scan menu. */
        fun types(all: List<ScanRecord>): List<Pair<ScanTemplate, Int>> =
            all.groupingBy { typeOf(it).id }.eachCount().let { n -> Templates.ALL_TEMPLATES.mapNotNull { t -> n[t.id]?.let { t to it } } }
    }
}
