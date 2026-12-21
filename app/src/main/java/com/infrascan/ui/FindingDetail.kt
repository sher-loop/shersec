package com.infrascan.ui

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Glyphs
import com.infrascan.net.Severity
import com.infrascan.net.Verify
import com.infrascan.net.forHost
import com.infrascan.vuln.FindingFilter
import com.infrascan.vuln.Groups
import com.infrascan.vuln.RuleAction
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FindingDetail(ref: DetailRef, s: UiState, vm: AppViewModel) {
    BackHandler { vm.openDetail(null) }
    val ctx = LocalContext.current
    val all = remember(s.hosts) { Groups.byPlugin(s.hosts.values, FindingFilter(severities = Severity.entries.toSet(), showSuppressed = true)) }
    val g = all.firstOrNull { it.key == ref.groupKey }
    if (g == null) {
        LaunchedEffect(ref) { vm.openDetail(null) }
        return
    }
    var scope by remember(ref) { mutableStateOf(ref.hostKey ?: g.items.map { it.first.key }.distinct().singleOrNull()) }
    var showAllCves by remember(ref) { mutableStateOf(false) }
    val rules = s.rules.filter { it.pluginId == g.key }
    val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd", Locale.US) }
    fun open(url: String) = runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    fun p(d: Double) = String.format(Locale.US, "%.1f", d)
    val f0 = (g.items.firstOrNull { it.first.key == ref.hostKey } ?: g.items.first()).second

    LazyColumn(
        Modifier.fillMaxSize().background(C.Bg),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Row { Act("Back", icon = Glyphs.BACK) { vm.openDetail(null) } }
        }
        item {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SevTag(g.severity)
                    if (g.kev) Tag("CISA KEV", inverted = true, color = C.sev(Severity.CRITICAL))
                    if (!g.confirmed) Tag("VERSION-ONLY", dim = true)
                    f0.originalSeverity?.let { Tag("WAS ${it.name}", dim = true) }
                }
                Spacer(Modifier.height(6.dp))
                Text(g.title, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = C.White)
                Text("${g.key} · ${g.familyLabel}", color = C.Dim, fontSize = 11.sp)
                f0.suppressed?.let { Text(it.uppercase(), color = C.Mid, fontSize = 11.sp, letterSpacing = 1.sp, modifier = Modifier.padding(top = 4.dp)) }
            }
        }
        item {
            Panel("RISK", icon = Glyphs.WARN) {
                KV("priority", "${p(g.priority)} / 10")
                KV("cvss", g.cvss?.let { p(it) } ?: "n/a (configuration issue)")
                f0.vector?.let { KV("vector", it) }
                KV("exploited", if (g.kev) "Yes: on the CISA Known Exploited Vulnerabilities list" else "Not on the CISA KEV list")
                g.epss?.let { KV("epss", String.format(Locale.US, "%.2f%% chance of exploitation in 30 days", it * 100)) }
                KV("hosts", g.hostCount.toString())
            }
        }
        item { Panel("DESCRIPTION", icon = Glyphs.DOC) { Text(g.detail, color = C.Fg, fontSize = 12.sp) } }
        g.solution?.let { sol -> item { Panel("SOLUTION", icon = Glyphs.CHECK) { Text(sol, color = C.White, fontSize = 12.sp) } } }
        item {
            Panel("AFFECTED DEVICES AND EVIDENCE · ${g.items.size}", icon = Glyphs.LENS) {
                g.items.forEachIndexed { i, (h, f) ->
                    if (i > 0) Spacer(Modifier.height(8.dp))
                    Column(Modifier.fillMaxWidth().card().clickable { vm.openDetail(null); vm.select(h.ip) }.padding(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            DeviceGlyph(h.type, color = C.Accent, size = 18.dp)
                            Spacer(Modifier.width(8.dp))
                            Column(Modifier.weight(1f)) {
                                Text(h.nameOrKind(s.labels.forHost(h)), color = C.White, fontWeight = FontWeight.Bold, fontSize = 12.sp,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(h.ip + (f.port?.let { ":$it" } ?: ""), color = C.Mid, fontSize = 11.sp, fontFamily = Mono)
                            }
                            Glyph(Glyphs.CHEVRON_RIGHT, color = C.Dim, size = 16.dp)
                        }
                        if (f.title != g.title) Text(f.title, color = C.Mid, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp))
                        f.evidence?.let { Spacer(Modifier.height(6.dp)); Evidence(it) }
                        f.suppressed?.let { Text(it, color = C.Dim, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp)) }
                        // Verify this finding live (non-intrusive re-check) and open a web service in the browser.
                        val vkey = vm.verifyKey(g.key, h)
                        val running = vkey in s.verifying
                        Spacer(Modifier.height(8.dp))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (!h.isSelf) Act(if (running) "Checking…" else "Verify now", icon = Glyphs.SHIELD_OK) {
                                if (!running) vm.verifyFinding(h, f)
                            }
                            Verify.webUrl(h, f.port)?.let { url -> Act("Open in browser", icon = Glyphs.GLOBE) { vm.openUrl(url) } }
                        }
                        s.verifyResults[vkey]?.let { r -> Spacer(Modifier.height(6.dp)); VerifyResultView(r) }
                    }
                }
            }
        }
        if (g.cveDetails.isNotEmpty()) {
            item { SectionLabel("CVES · ${g.cveDetails.size}") }
            items(if (showAllCves) g.cveDetails else g.cveDetails.take(12), key = { "cve" + it.id }) { c ->
                Column(Modifier.fillMaxWidth().card(if (c.kev) C.sev(Severity.CRITICAL) else null).clickable { open("https://nvd.nist.gov/vuln/detail/${c.id}") }.padding(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(c.id, color = C.White, fontWeight = FontWeight.Bold, fontSize = 12.sp, fontFamily = Mono, modifier = Modifier.weight(1f))
                        if (c.kev) Tag("KEV", inverted = true, color = C.sev(Severity.CRITICAL))
                        c.cvss?.let { Tag(p(it), inverted = it >= 9.0, dim = it < 7.0) }
                    }
                    Text(listOfNotNull(c.epss?.let { String.format(Locale.US, "EPSS %.1f%%", it * 100) }, c.fix?.let { "fixed in $it" })
                        .joinToString(" · ").ifEmpty { " " }, color = C.Mid, fontSize = 10.sp)
                    c.summary?.takeIf { it.isNotBlank() }?.let { Text(it, color = C.Dim, fontSize = 10.sp) }
                }
            }
            if (g.cveDetails.size > 12 && !showAllCves) item {
                CyberButton("Show all ${g.cveDetails.size} CVEs", Modifier.fillMaxWidth(), icon = Glyphs.CHEVRON_DOWN) { showAllCves = true }
            }
        }
        if (g.seeAlso.isNotEmpty()) item {
            Panel("SEE ALSO", icon = Glyphs.GLOBE) {
                g.seeAlso.forEach { url ->
                    Text(url, color = C.Accent, fontSize = 11.sp, modifier = Modifier.fillMaxWidth().clickable { open(url) }.padding(vertical = 4.dp))
                }
            }
        }
        item {
            Panel("RULES", icon = Glyphs.FILTER) {
                Text("APPLIES TO", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp)
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Chip("ALL HOSTS", scope == null) { scope = null }
                    g.items.map { it.first }.distinctBy { it.key }.take(8).forEach { h -> Chip(h.ip, scope == h.key) { scope = h.key } }
                }
                Spacer(Modifier.height(10.dp))
                Text("CHANGE SEVERITY", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp)
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Severity.entries.reversed().forEach { sev ->
                        Chip(sev.name.take(4), false) { vm.addRule(g.key, g.title, RuleAction.RECAST, scope, severity = sev) }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text("HIDE", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp)
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Chip("ACCEPT RISK", false) { vm.addRule(g.key, g.title, RuleAction.ACCEPT, scope) }
                    listOf(7, 30, 90).forEach { d -> Chip("SNOOZE ${d}D", false) { vm.addRule(g.key, g.title, RuleAction.SNOOZE, scope, days = d) } }
                }
                if (rules.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text("ACTIVE RULES", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp)
                    rules.forEach { r ->
                        Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                buildString {
                                    append(r.action.label)
                                    r.severity?.let { append(" → ${it.name}") }
                                    r.until?.let { append(" until ${dateFmt.format(Date(it))}") }
                                    append(" · ${r.host ?: "all hosts"}")
                                },
                                color = C.Fg, fontSize = 11.sp, modifier = Modifier.weight(1f),
                            )
                            Act("REMOVE", dim = true) { vm.deleteRule(r.id) }
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(30.dp)) }
    }
}

@Composable
private fun VerifyResultView(r: Verify.Result) {
    val color = when (r.status) {
        Verify.Status.CONFIRMED -> C.sev(Severity.HIGH)
        Verify.Status.VERSION_ONLY, Verify.Status.SUPPRESSED -> C.sev(Severity.MEDIUM)
        Verify.Status.NEEDS_SCAN, Verify.Status.NEEDS_CREDS -> C.sev(Severity.LOW)
        Verify.Status.NOT_CONFIRMED -> C.Mid
    }
    val label = when (r.status) {
        Verify.Status.CONFIRMED -> "CONFIRMED"
        Verify.Status.VERSION_ONLY -> "VERSION ONLY"
        Verify.Status.SUPPRESSED -> "HIDDEN BY RULE"
        Verify.Status.NOT_CONFIRMED -> "NOT CONFIRMED"
        Verify.Status.NEEDS_SCAN -> "SCAN FIRST"
        Verify.Status.NEEDS_CREDS -> "NEEDS SSH LOGIN"
    }
    Column(Modifier.fillMaxWidth().card(color).padding(8.dp)) {
        Tag(label, inverted = r.status == Verify.Status.CONFIRMED, color = color)
        Spacer(Modifier.height(4.dp))
        Text(r.headline, color = C.Fg, fontSize = 11.sp)
        r.evidence?.let { Spacer(Modifier.height(4.dp)); Evidence(it) }
        if (r.facts.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            r.facts.forEach { Text(it, color = C.Dim, fontSize = 10.sp, fontFamily = Mono, maxLines = 2, overflow = TextOverflow.Ellipsis) }
        }
    }
}
