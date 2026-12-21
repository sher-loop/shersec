package com.infrascan.ui

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Glyphs
import com.infrascan.net.Host
import com.infrascan.net.PortProfile
import com.infrascan.net.PortStats
import com.infrascan.net.Ports
import com.infrascan.net.Severity
import com.infrascan.net.forHost
import com.infrascan.net.knows

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeviceScreen(h: Host, s: UiState, vm: AppViewModel, onTool: (ToolKind, String) -> Unit) {
    BackHandler { vm.select(null) }
    val ctx = LocalContext.current
    val clip = LocalClipboardManager.current
    var profile by remember { mutableStateOf(PortProfile.TOP1000) }
    var custom by remember { mutableStateOf("1-1024") }
    var rename by remember { mutableStateOf(false) }
    var showFacts by remember { mutableStateOf(false) }
    val hasSsh = h.openPorts.any { it.banner?.startsWith("SSH-") == true }
    val ps = s.portScan?.takeIf { it.ip == h.ip }
    val known = s.known.knows(h)
    val label = s.labels.forHost(h)
    val name = h.title(label)

    LazyColumn(
        Modifier.fillMaxSize().background(C.Bg),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Act("Back", icon = Glyphs.BACK) { vm.select(null) }
                Spacer(Modifier.weight(1f))
                Act("Rename", dim = true, icon = Glyphs.TAG) { rename = true }
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(64.dp).clip(C.shape).background(C.Panel, C.shape).border(1.dp, if (h.isGateway || h.isSelf) C.Accent else C.Line2, C.shape),
                    contentAlignment = Alignment.Center,
                ) {
                    DeviceGlyph(h.type, color = C.Accent, size = 34.dp)
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(h.nameOrKind(label), fontSize = 19.sp, fontWeight = FontWeight.Bold, color = if (name != null) C.White else C.Mid,
                        maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Text(h.ip, color = C.Mid, fontSize = 14.sp, fontFamily = Mono)
                    Text(listOfNotNull(h.type.label, h.vendor).joinToString(" · "), color = C.Dim, fontSize = 11.sp,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Row(horizontalArrangement = Arrangement.spacedBy(5.dp), modifier = Modifier.padding(top = 5.dp)) {
                        if (h.isGateway) Tag("GATEWAY")
                        if (h.isSelf) Tag("THIS DEVICE")
                        Tag(if (known) "TRUSTED" else "UNTRUSTED", inverted = known, dim = !known)
                        h.worstSeverity?.let { SevTag(it) }
                    }
                }
            }
        }
        item {
            Panel("IDENTITY", icon = Glyphs.CARD) {
                KV("ip", h.ip)
                KV("mac", h.mac ?: "hidden by Android")
                KV("vendor", h.vendor)
                KV("hostname", h.hostname?.let { n -> h.nameSource?.let { "$n  ($it)" } ?: n })
                KV("os", h.os?.let { o -> h.osSource?.let { "$o  (from $it)" } ?: o })
                KV("latency", h.latencyMs?.let { "$it ms" })
                h.extra.forEach { (k, v) -> KV(k, v) }
            }
        }
        item {
            Panel("ACTIONS", icon = Glyphs.TERMINAL) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberButton(if (known) "Untrust" else "Trust", icon = Glyphs.SHIELD_OK) { vm.toggleKnown(h) }
                    CyberButton("Ping", icon = Glyphs.PULSE) { onTool(ToolKind.PING, h.ip) }
                    CyberButton("Trace", icon = Glyphs.ROUTE) { onTool(ToolKind.TRACE, h.ip) }
                    CyberButton("Names", icon = Glyphs.TAG) { onTool(ToolKind.NAMES, h.ip) }
                    if (h.openPorts.isNotEmpty() && !h.isSelf) CyberButton("Safe checks", icon = Glyphs.SHIELD) { onTool(ToolKind.CHECK, h.ip) }
                    CyberButton("Copy IP", icon = Glyphs.COPY) { clip.setText(AnnotatedString(h.ip)) }
                    if (hasSsh && !h.isSelf) {
                        CyberButton(if (s.credAudit == h.ip) "Auditing…" else "SSH audit", enabled = s.credAudit == null, icon = Glyphs.LOCK) { vm.credentialedAudit(h.ip) }
                    }
                    if (!h.isSelf) CyberButton("Wake", icon = Glyphs.POWER) { onTool(ToolKind.WOL, h.mac ?: h.ip) }
                    h.openPorts.firstOrNull { ServiceUi.isTlsPort(it.port, it.banner) }?.let { p ->
                        CyberButton("TLS cert", icon = Glyphs.LOCK) { onTool(ToolKind.TLS, "${h.ip}:${p.port}") }
                    }
                    val web = h.openPorts.firstOrNull { "http" in it.service }
                    web?.let { p ->
                        val scheme = if ("https" in p.service || p.port in setOf(443, 8443, 9443)) "https" else "http"
                        CyberButton("Headers", icon = Glyphs.BROWSER) { onTool(ToolKind.HTTP, "$scheme://${h.ip}:${p.port}/") }
                        CyberButton("Open web", icon = Glyphs.GLOBE) {
                            runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$scheme://${h.ip}:${p.port}/"))) }
                        }
                    }
                }
            }
        }
        item {
            Panel("PORT SCAN", icon = Glyphs.TARGET) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    PortProfile.entries.forEach { p -> Chip(p.label, profile == p) { profile = p } }
                }
                if (profile == PortProfile.CUSTOM) {
                    Spacer(Modifier.height(8.dp))
                    TermField(custom, { custom = it }, "22,80,443,8000-8100")
                }
                Spacer(Modifier.height(10.dp))
                if (ps?.running == true) {
                    BlockProgress(if (ps.total == 0) 0f else ps.done.toFloat() / ps.total)
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${ps.done}/${ps.total} probed · ${h.openPorts.size} open", color = C.Mid, fontSize = 11.sp, modifier = Modifier.weight(1f))
                        BlinkCursor()
                    }
                    Spacer(Modifier.height(8.dp))
                    CyberButton("Stop", Modifier.fillMaxWidth(), icon = Glyphs.STOP) { vm.stopPortScan() }
                } else {
                    CyberButton("Run ${profile.label.substringBefore(" ·").lowercase()}", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.PLAY,
                        enabled = s.portScan?.running != true && !h.isSelf) {
                        vm.scanPorts(h.ip, profile, custom)
                    }
                    if (h.isSelf) Text("This phone can't scan itself over the network.", color = C.Dim, fontSize = 10.sp,
                        modifier = Modifier.padding(top = 4.dp))
                }
                h.portStats?.let { st -> PortStatsBlock(st, h.portsScanned) }
            }
        }
        if (h.openPorts.isNotEmpty()) {
            item { SectionLabel("OPEN PORTS · ${h.openPorts.size}", Modifier.padding(start = 2.dp)) }
            items(h.openPorts, key = { "p${it.port}" }) { p ->
                Column(Modifier.fillMaxWidth().card().padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${p.port}", fontWeight = FontWeight.Bold, color = C.Accent, fontFamily = Mono, fontSize = 14.sp, modifier = Modifier.width(60.dp))
                        Column(Modifier.weight(1f)) {
                            Text(p.service, color = C.White, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            p.product?.let { Text(it, color = C.Mid, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        }
                        Tag("OPEN", color = C.Ok)
                    }
                    p.banner?.let { b ->
                        Spacer(Modifier.height(6.dp))
                        Text(b.replace(" | ", "\n"), color = C.Dim, fontSize = 10.sp, fontFamily = Mono)
                    }
                }
            }
        }
        h.facts["cred.status"]?.let { st ->
            item {
                Panel("CREDENTIALED AUDIT", icon = Glyphs.LOCK) {
                    if (st == "ok") {
                        KV("user", h.facts["cred.user"])
                        KV("os", h.facts["cred.os.pretty"])
                        KV("kernel", h.facts["cred.kernel"])
                        KV("packages", h.facts["cred.pkgs.count"])
                        KV("updates", h.facts["cred.updates.total"]?.let { t -> "$t pending · ${h.facts["cred.updates.security"] ?: "?"} security" })
                        KV("reboot", if (h.facts["cred.rebootRequired"] == "true") "required" else "not required")
                    } else {
                        Text(h.facts["cred.error"] ?: "Audit failed", color = C.White, fontSize = 12.sp)
                    }
                    h.facts["cred.hostkey"]?.let { Text("host key $it", color = C.Dim, fontSize = 9.sp, modifier = Modifier.padding(top = 4.dp)) }
                }
            }
        }
        val visible = h.findings.filter { it.severity != Severity.INFO || !it.active }
        val info = h.findings.filter { it.severity == Severity.INFO && it.active }
        if (h.findings.isNotEmpty()) {
            item { SectionLabel("FINDINGS · ${h.activeFindings.size}", Modifier.padding(start = 2.dp)) }
            items(visible + info, key = { "f${it.pluginId}|${it.title}|${it.port}" }) { f ->
                Column(
                    Modifier.fillMaxWidth().card(if (f.active && f.severity >= Severity.HIGH) C.sev(f.severity) else null)
                        .clickable { vm.openDetail(DetailRef(f.groupKey, h.key)) }.padding(12.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SevTag(f.severity)
                        Text(f.title, fontWeight = FontWeight.Bold, color = if (f.active) C.White else C.Dim, fontSize = 13.sp, modifier = Modifier.weight(1f))
                        f.port?.let { Text(":$it", color = C.Mid, fontSize = 11.sp, fontFamily = Mono) }
                    }
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(listOfNotNull(f.priority?.let { String.format(java.util.Locale.US, "Priority %.1f", it) },
                            f.cvss?.let { String.format(java.util.Locale.US, "CVSS %.1f", it) }, f.suppressed).joinToString(" · ").ifEmpty { f.pluginId },
                            color = C.Mid, fontSize = 10.sp, modifier = Modifier.weight(1f))
                        if (f.kev) Tag("KEV", inverted = true, color = C.sev(Severity.CRITICAL))
                        if (!f.confirmed) Tag("VER-ONLY", dim = true)
                    }
                    Text(f.detail, color = C.Dim, fontSize = 11.sp, maxLines = 3, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 4.dp))
                    f.evidence?.let { ev ->
                        Spacer(Modifier.height(6.dp))
                        Evidence(ev, maxLines = 3)
                    }
                }
            }
        }
        if (h.facts.isNotEmpty()) item {
            Panel("COLLECTED EVIDENCE · ${h.facts.size}", icon = Glyphs.LENS, trailing = {
                Act(if (showFacts) "Hide" else "Show", dim = true) { showFacts = !showFacts }
            }) {
                if (showFacts) h.facts.toSortedMap().forEach { (k, v) ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 1.dp)) {
                        Text(k, color = C.Dim, fontSize = 10.sp, fontFamily = Mono, modifier = Modifier.weight(0.45f))
                        Text(v.take(160), color = C.Fg, fontSize = 10.sp, fontFamily = Mono, modifier = Modifier.weight(0.55f))
                    }
                }
            }
        }
        item { Spacer(Modifier.height(30.dp)) }
    }

    if (rename) {
        var text by remember { mutableStateOf(name ?: "") }
        AlertDialog(
            onDismissRequest = { rename = false },
            containerColor = C.Panel,
            shape = C.shape,
            title = { Text("Label this device", color = C.White, fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = { TermField(text, { text = it }, "e.g. Living-room TV", icon = Glyphs.TAG) },
            confirmButton = { Act("Save", icon = Glyphs.CHECK) { vm.setLabel(h, text); rename = false } },
            dismissButton = { Act("Clear", dim = true) { vm.setLabel(h, ""); rename = false } },
        )
    }
}

/** The proof behind a finding, in a monospace box. */
@Composable
fun Evidence(text: String, maxLines: Int = Int.MAX_VALUE) {
    Column(Modifier.fillMaxWidth().clip(C.small).background(C.Bg, C.small).border(1.dp, C.Line, C.small).padding(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Glyph(Glyphs.LENS, color = C.Accent, size = 12.dp)
            Spacer(Modifier.width(5.dp))
            Text("EVIDENCE", color = C.Accent, fontSize = 9.sp, letterSpacing = 1.sp, fontWeight = FontWeight.Bold)
        }
        Text(text, color = C.Fg, fontSize = 10.sp, fontFamily = Mono, maxLines = maxLines, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(top = 3.dp))
    }
}

/** Small helpers shared by the device page. */
object ServiceUi {
    private val TLS_PORTS = setOf(443, 8443, 9443, 993, 995, 465, 636, 990, 5986, 3389)
    fun isTlsPort(port: Int, banner: String?) = port in TLS_PORTS || banner?.startsWith("TLS:") == true
}

/** nmap-style summary of the last scan, with the reason ports can be missing. */
@Composable
private fun PortStatsBlock(st: PortStats, deep: Boolean) {
    Spacer(Modifier.height(12.dp))
    SectionLabel("LAST SCAN · ${st.label.uppercase()}")
    Spacer(Modifier.height(6.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        StatCell("OPEN", st.open, Modifier.weight(1f), bright = st.open > 0)
        StatCell("CLOSED", st.closed, Modifier.weight(1f))
        StatCell("FILTERED", st.filtered, Modifier.weight(1f))
    }
    Spacer(Modifier.height(6.dp))
    fun list(l: List<Int>) = l.joinToString(", ") { "$it/${Ports.name(it)}" }
    if (st.filteredPorts.isNotEmpty() && st.filtered <= 30) Text("filtered: ${list(st.filteredPorts)}", color = C.Mid, fontSize = 10.sp)
    if (st.closedPorts.isNotEmpty() && st.closed <= 30) Text("closed: ${list(st.closedPorts)}", color = C.Mid, fontSize = 10.sp)
    if (st.filtered > 0) {
        Text("Filtered = no reply (a firewall dropped the probe).", color = C.Dim, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp))
    }
    if (!deep) {
        Text("Discovery checked ${st.scanned} common ports.", color = C.Dim, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp))
    }
}

@Composable
private fun StatCell(label: String, n: Int, modifier: Modifier, bright: Boolean = false) {
    Column(
        modifier.clip(C.small).background(if (bright) C.Accent else C.Bg, C.small).border(1.dp, if (bright) C.Accent else C.Line2, C.small)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("$n", color = if (bright) C.OnAccent else C.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Text(label, color = if (bright) C.OnAccent else C.Dim, fontSize = 9.sp, letterSpacing = 1.sp)
    }
}
