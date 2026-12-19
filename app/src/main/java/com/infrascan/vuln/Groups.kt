package com.infrascan.vuln

import com.infrascan.net.CveRef
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.Severity

/** One plugin's findings across all hosts ("by vulnerability" view). */
data class FindingGroup(
    val key: String,
    val title: String,
    val severity: Severity,
    val family: String,
    val priority: Double,
    val cvss: Double?,
    val kev: Boolean,
    val epss: Double?,
    val cves: List<String>,
    val cveDetails: List<CveRef>,
    val detail: String,
    val solution: String?,
    val seeAlso: List<String>,
    val confirmed: Boolean,
    val items: List<Pair<Host, Finding>>,
    val suppressed: Boolean,
) {
    val hostCount: Int get() = items.map { it.first.key }.distinct().size
    val familyLabel: String get() = runCatching { Family.valueOf(family).label }.getOrDefault(family)
}

/** One CVE across hosts ("by CVE" view). */
data class CveGroup(val ref: CveRef, val items: List<Pair<Host, Finding>>) {
    val hostCount: Int get() = items.map { it.first.key }.distinct().size
}

data class FindingFilter(
    val severities: Set<Severity> = Severity.entries.toSet() - Severity.INFO,
    val kevOnly: Boolean = false,
    val confirmedOnly: Boolean = false,
    val family: String? = null,
    val query: String = "",
    val showSuppressed: Boolean = false,
) {
    fun accepts(h: Host, f: Finding): Boolean {
        if (!showSuppressed && !f.active) return false
        if (f.severity !in severities) return false
        if (kevOnly && !f.kev) return false
        if (confirmedOnly && !f.confirmed) return false
        if (family != null && f.family != family) return false
        val q = query.trim().lowercase()
        if (q.isNotEmpty()) {
            val hay = listOfNotNull(f.title, f.pluginId, f.detail, f.evidence, h.ip, h.hostname, h.vendor) + f.cves
            if (hay.none { q in it.lowercase() }) return false
        }
        return true
    }
}

object Groups {
    fun byPlugin(hosts: Collection<Host>, filter: FindingFilter = FindingFilter()): List<FindingGroup> {
        val pairs = hosts.flatMap { h -> h.findings.filter { filter.accepts(h, it) }.map { h to it } }
        return pairs.groupBy { it.second.groupKey }.map { (key, items) ->
            val active = items.filter { it.second.active }.ifEmpty { items }
            val top = active.maxWith(compareBy<Pair<Host, Finding>> { it.second.severity.ordinal }.thenBy { it.second.priority ?: 0.0 }).second
            val titles = items.map { it.second.title }.distinct()
            val refs = items.flatMap { it.second.cveDetails }.groupBy { it.id }.map { (_, l) -> l.first() }
            FindingGroup(
                key = key,
                title = if (titles.size == 1) top.title else top.title + "  (+${titles.size - 1} variant${if (titles.size > 2) "s" else ""})",
                severity = active.maxOf { it.second.severity },
                family = top.family,
                priority = active.mapNotNull { it.second.priority }.maxOrNull() ?: 0.0,
                cvss = active.mapNotNull { it.second.cvss }.maxOrNull(),
                kev = active.any { it.second.kev },
                epss = active.mapNotNull { it.second.epss }.maxOrNull(),
                cves = items.flatMap { it.second.cves }.distinct(),
                cveDetails = refs.sortedByDescending { Vuln.priority(it.cvss, Severity.MEDIUM, it.kev, it.epss, 0.0, true) },
                detail = top.detail, solution = top.solution,
                seeAlso = items.flatMap { it.second.seeAlso }.distinct().take(8),
                confirmed = active.any { it.second.confirmed },
                items = items.sortedBy { it.first.ipSortKey },
                suppressed = items.none { it.second.active },
            )
        }.sortedWith(compareBy<FindingGroup> { it.suppressed }.thenByDescending { it.severity.ordinal }.thenByDescending { it.priority })
    }

    fun byCve(hosts: Collection<Host>, filter: FindingFilter = FindingFilter()): List<CveGroup> {
        val m = LinkedHashMap<String, Pair<CveRef, MutableList<Pair<Host, Finding>>>>()
        hosts.forEach { h ->
            h.findings.filter { filter.accepts(h, it) }.forEach { f ->
                val refs = f.cveDetails.ifEmpty { f.cves.map { CveRef(it) } }
                refs.forEach { r -> m.getOrPut(r.id) { r to mutableListOf() }.second += h to f }
            }
        }
        return m.values.map { (r, items) -> CveGroup(r, items.distinctBy { it.first.key + "|" + it.second.port }) }
            .sortedWith(compareByDescending<CveGroup> { it.ref.kev }.thenByDescending { Vuln.priority(it.ref.cvss, Severity.MEDIUM, it.ref.kev, it.ref.epss, 0.0, true) })
    }

    /** Active finding counts per severity (instances, not groups). */
    fun counts(hosts: Collection<Host>): Map<Severity, Int> =
        Severity.entries.associateWith { s -> hosts.sumOf { h -> h.activeFindings.count { it.severity == s } } }

    /** Weighted exposure score used to rank hosts. */
    fun hostScore(h: Host): Double = h.activeFindings.sumOf {
        when (it.severity) { Severity.CRITICAL -> 10.0; Severity.HIGH -> 5.0; Severity.MEDIUM -> 2.0; Severity.LOW -> 0.5; Severity.INFO -> 0.0 } *
            (if (it.kev) 1.5 else 1.0)
    }
}
