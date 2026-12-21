package com.infrascan.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Glyphs
import com.infrascan.net.Host
import com.infrascan.net.Severity
import com.infrascan.net.forHost
import com.infrascan.vuln.CveGroup
import com.infrascan.vuln.Family
import com.infrascan.vuln.FindingGroup
import com.infrascan.vuln.Groups
import com.infrascan.vuln.Templates
import java.util.Locale

private val TILES = listOf(Severity.CRITICAL to "CRIT", Severity.HIGH to "HIGH", Severity.MEDIUM to "MED", Severity.LOW to "LOW", Severity.INFO to "INFO")

@Composable
fun VulnsScreen(s: UiState, vm: AppViewModel) {
    val f = s.vulnFilter
    val hosts = s.hosts.values
    val counts = remember(s.hosts) { Groups.counts(hosts) }
    val groups = remember(s.hosts, f) { Groups.byPlugin(hosts, f) }
    val cves = remember(s.hosts, f, s.vulnView) { if (s.vulnView == VulnView.CVES) Groups.byCve(hosts, f) else emptyList() }
    val ranked = remember(s.hosts, f, s.vulnView) {
        if (s.vulnView != VulnView.HOSTS) emptyList()
        else hosts.filter { h -> h.findings.any { f.accepts(h, it) } }.sortedByDescending { Groups.hostScore(it) }
    }
    val families = remember(s.hosts) { hosts.flatMap { h -> h.findings.map { it.family } }.distinct() }
    val kev = remember(s.hosts) { hosts.sumOf { h -> h.activeFindings.count { it.kev } } }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Panel("VULNERABILITIES", icon = Glyphs.SHIELD, trailing = {
                Text(Templates.byId(s.policy ?: s.templateId).name.uppercase(), color = C.Mid, fontSize = 10.sp, letterSpacing = 1.sp)
            }) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    TILES.forEach { (sev, label) ->
                        SevTile(label, counts.getValue(sev), sev in f.severities, Modifier.weight(1f), sev = sev) {
                            vm.setVulnFilter(f.copy(severities = if (sev in f.severities) f.severities - sev else f.severities + sev))
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (hosts.isEmpty()) "No scan loaded. Run a scan or open one from the scan log."
                    else "${hosts.size} hosts · ${groups.size} issues shown · $kev known-exploited instance${if (kev != 1) "s" else ""}",
                    color = C.Dim, fontSize = 10.sp,
                )
            }
        }
        item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                VulnView.entries.forEach { v -> Chip(v.label, s.vulnView == v) { vm.setVulnView(v) } }
                Text(" ", color = C.Line2)
                Chip("KEV ONLY", f.kevOnly) { vm.setVulnFilter(f.copy(kevOnly = !f.kevOnly)) }
                Chip("CONFIRMED", f.confirmedOnly) { vm.setVulnFilter(f.copy(confirmedOnly = !f.confirmedOnly)) }
                Chip("HIDDEN", f.showSuppressed) { vm.setVulnFilter(f.copy(showSuppressed = !f.showSuppressed)) }
            }
        }
        if (families.size > 1) item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Chip("ALL", f.family == null) { vm.setVulnFilter(f.copy(family = null)) }
                families.forEach { fam ->
                    val label = runCatching { Family.valueOf(fam).label }.getOrDefault(fam)
                    Chip(label.uppercase(), f.family == fam) { vm.setVulnFilter(f.copy(family = if (f.family == fam) null else fam)) }
                }
            }
        }
        item { TermField(f.query, { vm.setVulnFilter(f.copy(query = it)) }, "Search CVE, title, host or plugin", Modifier.fillMaxWidth(), icon = Glyphs.LENS) }

        when (s.vulnView) {
            VulnView.ISSUES -> {
                items(groups, key = { "g" + it.key }) { g -> GroupRow(g) { vm.openDetail(DetailRef(g.key)) } }
                if (groups.isEmpty() && hosts.isNotEmpty()) item { Empty(f.kevOnly) }
            }
            VulnView.HOSTS -> {
                items(ranked, key = { "h" + it.ip }) { h -> HostVulnRow(h, s.labels.forHost(h)) { vm.select(h.ip) } }
                if (ranked.isEmpty() && hosts.isNotEmpty()) item { Empty(f.kevOnly) }
            }
            VulnView.CVES -> {
                items(cves, key = { "c" + it.ref.id }) { c -> CveRow(c) { vm.openDetail(DetailRef(c.items.first().second.groupKey, c.items.first().first.key)) } }
                if (cves.isEmpty() && hosts.isNotEmpty()) item { Empty(f.kevOnly) }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

@Composable
private fun Empty(kevOnly: Boolean) {
    EmptyState(Glyphs.SHIELD_OK, "NOTHING FOUND", if (kevOnly) "Nothing on the CISA KEV list matches this scan." else "No findings match the filters.")
}

private fun p1(d: Double) = String.format(Locale.US, "%.1f", d)

@Composable
private fun GroupRow(g: FindingGroup, onClick: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().card(if (g.severity >= Severity.HIGH && !g.suppressed) C.sev(g.severity).copy(alpha = 0.7f) else null)
            .clickable(onClick = onClick).padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SevTag(g.severity)
            Text(g.title, fontWeight = FontWeight.Bold, color = if (g.suppressed) C.Dim else C.White, fontSize = 13.sp,
                maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            Text("P ${p1(g.priority)}", color = C.Mid, fontSize = 11.sp)
        }
        Spacer(Modifier.height(4.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            Text("${g.familyLabel} · ${g.hostCount} host${if (g.hostCount != 1) "s" else ""}" +
                (g.cvss?.let { " · CVSS ${p1(it)}" } ?: "") + (if (g.cves.size > 1) " · ${g.cves.size} CVEs" else ""),
                color = C.Dim, fontSize = 10.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (g.kev) Tag("KEV", inverted = true, color = C.sev(Severity.CRITICAL))
            if (!g.confirmed) Tag("VER-ONLY", dim = true)
            if (g.suppressed) Tag("HIDDEN", dim = true)
        }
    }
}

@Composable
private fun HostVulnRow(h: Host, label: String?, onClick: () -> Unit) {
    val a = h.activeFindings
    Column(Modifier.fillMaxWidth().card().clickable(onClick = onClick).padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            DeviceGlyph(h.type, color = C.Accent, size = 22.dp)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(h.nameOrKind(label), fontWeight = FontWeight.Bold, color = C.White, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(h.ip + (h.os?.let { "  ·  $it" } ?: ""), color = C.Mid, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            h.worstSeverity?.let { SevTag(it) }
        }
        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            TILES.take(4).forEach { (sev, l) ->
                val n = a.count { it.severity == sev }
                SevTile(l, n, true, Modifier.weight(1f), sev = sev)
            }
        }
    }
}

@Composable
private fun CveRow(c: CveGroup, onClick: () -> Unit) {
    val r = c.ref
    Column(Modifier.fillMaxWidth().card(if (r.kev) C.sev(Severity.CRITICAL) else null).clickable(onClick = onClick).padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(r.id, fontWeight = FontWeight.Bold, color = C.White, fontSize = 13.sp, fontFamily = Mono, modifier = Modifier.weight(1f))
            if (r.kev) Tag("KEV", inverted = true, color = C.sev(Severity.CRITICAL))
            r.cvss?.let { SevTag(Severity.fromCvss(it)) }
        }
        Text(listOfNotNull(r.cvss?.let { "CVSS ${p1(it)}" }, r.epss?.let { "EPSS ${String.format(Locale.US, "%.1f%%", it * 100)}" },
            r.fix?.let { "fixed in $it" }, "${c.hostCount} host${if (c.hostCount != 1) "s" else ""}").joinToString(" · "),
            color = C.Mid, fontSize = 10.sp)
        r.summary?.takeIf { it.isNotBlank() }?.let { Text(it, color = C.Dim, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis) }
    }
}
