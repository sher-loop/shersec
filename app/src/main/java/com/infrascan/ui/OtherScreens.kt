package com.infrascan.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.infrascan.data.ExportFormat
import com.infrascan.data.ListFormat
import com.infrascan.data.Fmt
import com.infrascan.data.Glyphs
import com.infrascan.data.Palettes
import com.infrascan.net.Host
import com.infrascan.net.NetInfo
import com.infrascan.net.Oui
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.delay

// ============================== TOOLS ==============================

@Composable
fun ToolsScreen(s: UiState, vm: AppViewModel) {
    var picker by remember { mutableStateOf(false) }
    val kind = s.toolKind
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Panel("TOOLKIT", icon = Glyphs.TERMINAL) {
                ToolKind.entries.chunked(3).forEach { row ->
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        row.forEach { k -> ToolTile(k, k == kind, Modifier.weight(1f)) { vm.setToolKind(k) } }
                        repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                    }
                }
            }
        }
        item {
            Panel(kind.title.uppercase(), icon = kind.icon) {
                Text(kind.about, color = C.Dim, fontSize = 12.sp)
                Spacer(Modifier.height(10.dp))
                TermField(s.toolInput, vm::setToolInput, kind.hint, Modifier.fillMaxWidth(), onDone = { vm.runTool() })
                Spacer(Modifier.height(8.dp))
                QuickTargets(s, vm) { picker = true }
                PortChips(s, vm)
                Spacer(Modifier.height(10.dp))
                if (s.toolRunning) CyberButton("Stop", Modifier.fillMaxWidth(), icon = Glyphs.STOP) { vm.stopTool() }
                else CyberButton("Run ${kind.title.lowercase()}", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.PLAY) { vm.runTool() }
            }
        }
        item {
            val text = s.toolLines.joinToString("\n")
            Panel("OUTPUT", icon = Glyphs.DOC, trailing = {
                if (s.toolLines.isNotEmpty()) {
                    Act("Copy", icon = Glyphs.COPY) { clipboard.setText(AnnotatedString(text)) }
                    Act("Share", icon = Glyphs.SHARE) { shareText(ctx, "SherSec ${kind.title}", text) }
                    Act("Clear", dim = true, icon = Glyphs.TRASH) { vm.clearTool() }
                }
            }) {
                Console(s)
            }
        }
        if (s.toolRecent.isNotEmpty()) item {
            Panel("RECENT", icon = Glyphs.CLOCK) {
                s.toolRecent.forEach { r ->
                    Row(
                        Modifier.fillMaxWidth().clip(C.small).clickable { vm.runTool(r.kind, r.arg) }.padding(vertical = 7.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Glyph(r.kind.icon, color = C.Accent, size = 16.dp)
                        Spacer(Modifier.width(10.dp))
                        Text(r.kind.title, color = C.White, fontSize = 12.sp, modifier = Modifier.width(96.dp), maxLines = 1)
                        Text(r.arg, color = C.Mid, fontSize = 12.sp, fontFamily = Mono, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(Fmt.time(r.at).take(5), color = C.Dim, fontSize = 10.sp)
                    }
                }
            }
        }
        item { WifiPanel(s) }
        item { Spacer(Modifier.height(24.dp)) }
    }

    if (picker) HostPicker(s, kind, onDismiss = { picker = false }) { h, port -> vm.pickToolHost(h, port); picker = false }
}

@Composable
private fun ToolTile(k: ToolKind, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier.height(64.dp).clip(C.small).background(if (selected) C.Accent else C.Bg, C.small)
            .border(1.dp, if (selected) C.Accent else C.Line, C.small).clickable(onClick = onClick).padding(6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Glyph(k.icon, color = if (selected) C.OnAccent else C.Accent, size = 20.dp)
        Spacer(Modifier.height(5.dp))
        Text(k.title, color = if (selected) C.OnAccent else C.Fg, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal)
    }
}

@Composable
private fun QuickTargets(s: UiState, vm: AppViewModel, openPicker: () -> Unit) {
    val n = s.network
    val k = s.toolKind
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        if (k.target != ToolTarget.NONE && k.target != ToolTarget.NAME) {
            Chip("Pick device", false, icon = Glyphs.TARGET, count = s.hosts.size.takeIf { it > 0 }) { openPicker() }
        }
        when (k.target) {
            ToolTarget.HOST, ToolTarget.HOST_PORT -> {
                n?.gateway?.let { gw -> Chip("Gateway", false, icon = Glyphs.ROUTER) { s.hosts[gw]?.let { vm.pickToolHost(it) } ?: vm.setToolInput(gw) } }
                n?.localIp?.let { me -> Chip("This phone", false, icon = Glyphs.SELF) { vm.setToolInput(me) } }
            }
            ToolTarget.NAME -> {
                n?.dns?.firstOrNull()?.let { d -> Chip("DNS server", false, icon = Glyphs.GLOBE) { vm.setToolInput(d) } }
                n?.gateway?.let { gw -> Chip("Gateway", false, icon = Glyphs.ROUTER) { vm.setToolInput(gw) } }
            }
            ToolTarget.MAC -> {
                s.hosts.values.firstOrNull { it.isGateway }?.mac?.let { m -> Chip("Gateway MAC", false, icon = Glyphs.ROUTER) { vm.setToolInput(m) } }
            }
            ToolTarget.NONE -> {
                n?.localIp?.let { ip -> Chip("This network", false, icon = Glyphs.SUBNET) { vm.setToolInput("$ip/${n.prefix}") } }
            }
        }
    }
}

/** For host:port tools, the open ports of the device in the input box. */
@Composable
private fun PortChips(s: UiState, vm: AppViewModel) {
    if (s.toolKind.target != ToolTarget.HOST_PORT) return
    val ip = s.toolInput.substringAfter("://").substringBefore('/').substringBefore(':')
    val h = s.hosts[ip] ?: return
    if (h.openPorts.isEmpty()) return
    Spacer(Modifier.height(8.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("PORTS", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, modifier = Modifier.width(48.dp))
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            h.openPorts.forEach { p -> Chip("${p.port} ${p.service}", false) { vm.pickToolHost(h, p.port) } }
        }
    }
}

@Composable
private fun Console(s: UiState) {
    val scroll = rememberScrollState()
    LaunchedEffect(s.toolLines.size) { scroll.animateScrollTo(scroll.maxValue) }
    Column(
        Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 380.dp).clip(C.small).background(C.Bg, C.small)
            .border(1.dp, C.Line, C.small).verticalScroll(scroll).padding(10.dp),
    ) {
        if (s.toolLines.isEmpty()) Text("Pick a tool, enter a target and run it. Output appears here.", color = C.Dim, fontSize = 12.sp)
        s.toolLines.forEach { line -> Text(line, fontSize = 11.sp, fontFamily = Mono, color = lineColor(line), lineHeight = 15.sp) }
        if (s.toolRunning) BlinkCursor()
    }
}

private fun lineColor(line: String): Color {
    val t = line.trimStart()
    return when {
        line.startsWith(">") -> C.Accent
        t.startsWith("[miss]") || "ACCEPTED" in line || "EXPIRED" in line || t.startsWith("error") -> C.sev(Severity.HIGH)
        t.startsWith("[ok]") || t.startsWith("found ") -> C.Ok
        t.startsWith("[CRITICAL") -> C.sev(Severity.CRITICAL)
        t.startsWith("[HIGH") -> C.sev(Severity.HIGH)
        t.startsWith("[MEDIUM") -> C.sev(Severity.MEDIUM)
        t.startsWith("[LOW") -> C.sev(Severity.LOW)
        line.isNotEmpty() && line == line.uppercase() && line.any { it.isLetter() } && line.length < 40 -> C.White
        else -> C.Mid
    }
}

fun shareText(ctx: Context, subject: String, text: String) {
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, text)
    }
    ctx.startActivity(Intent.createChooser(send, "Share").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}

@Composable
private fun HostPicker(s: UiState, kind: ToolKind, onDismiss: () -> Unit, onPick: (Host, Int?) -> Unit) {
    var q by remember { mutableStateOf("") }
    Dialog(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().heightIn(max = 600.dp).clip(C.shape).background(C.Bg, C.shape).border(1.dp, C.Line2, C.shape).padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Glyph(Glyphs.TARGET, color = C.Accent, size = 18.dp)
                Spacer(Modifier.width(8.dp))
                Text("Pick a device", color = C.White, fontWeight = FontWeight.Bold, fontSize = 15.sp, modifier = Modifier.weight(1f))
                Box(Modifier.size(32.dp).clip(CircleShape).clickable(onClick = onDismiss), contentAlignment = Alignment.Center) {
                    Glyph(Glyphs.CLOSE, color = C.Mid, size = 18.dp)
                }
            }
            Text("for ${kind.title}", color = C.Dim, fontSize = 11.sp)
            Spacer(Modifier.height(10.dp))
            if (s.hosts.isEmpty()) {
                EmptyState(Glyphs.SCAN, "NO DEVICES", "Scan the network first, then pick a device here.")
            } else {
                TermField(q, { q = it }, "Search name or IP", Modifier.fillMaxWidth(), icon = Glyphs.LENS)
                Spacer(Modifier.height(8.dp))
                val ql = q.trim().lowercase()
                val list = s.hostList.filter { h ->
                    ql.isEmpty() || listOfNotNull(h.ip, h.hostname, h.vendor, s.labels[h.key], h.mac).any { ql in it.lowercase() }
                }
                LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(list, key = { it.ip }) { h ->
                        Column(Modifier.fillMaxWidth().card().clickable { onPick(h, null) }.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                DeviceGlyph(h.type, color = if (h.isGateway || h.isSelf) C.Accent else C.Fg, size = 20.dp)
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(h.title(s.labels[h.key]) ?: h.vendor ?: "Unknown device", color = C.White, fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(h.ip + (if (kind.target == ToolTarget.MAC) h.mac?.let { "  ·  $it" } ?: "  ·  no MAC" else ""),
                                        color = C.Mid, fontSize = 11.sp, fontFamily = Mono)
                                }
                                Text("${h.openPorts.size} ports", color = C.Dim, fontSize = 10.sp)
                            }
                            if (kind.target == ToolTarget.HOST_PORT && h.openPorts.isNotEmpty()) {
                                Spacer(Modifier.height(6.dp))
                                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    h.openPorts.forEach { p -> Chip("${p.port}", false) { onPick(h, p.port) } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun WifiPanel(s: UiState) {
    val n = s.network ?: return
    var open by remember { mutableStateOf(false) }
    Panel("WI-FI LINK", icon = Glyphs.WIFI, trailing = {
        SignalBars(n.rssi)
        Spacer(Modifier.width(8.dp))
        Act(if (open) "Hide" else "Show", dim = true, icon = if (open) Glyphs.CHEVRON_DOWN else Glyphs.CHEVRON_RIGHT) { open = !open }
    }) {
        Text(n.ssid ?: if (n.isWifi) "SSID hidden (location permission)" else "Not Wi-Fi", color = C.White, fontWeight = FontWeight.Bold)
        if (n.security != null && listOf("OPEN", "WEP", "WPA (legacy").any { it in n.security }) {
            Text("Weak Wi-Fi security: traffic can be sniffed or the key cracked", color = C.sev(Severity.HIGH), fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
        if (open) {
            Spacer(Modifier.height(6.dp))
            KV("bssid", n.bssid?.let { b -> Oui.vendor(b)?.let { "$b\n$it" } ?: b })
            KV("security", n.security)
            KV("band", n.band?.let { "$it · channel ${n.channel ?: "?"} · ${n.frequencyMhz} MHz" })
            KV("rssi", n.rssi?.let { "$it dBm · ${NetInfo.signalQuality(it)}" })
            KV("link", n.linkSpeedMbps?.let { "$it Mbps" })
            KV("ip", n.localIp?.let { "$it/${n.prefix}" })
            KV("gateway", n.gateway)
            KV("dns", n.dns.joinToString(", ").ifEmpty { null })
        }
    }
}

// ============================== LOG ==============================

@Composable
fun HistoryScreen(s: UiState, vm: AppViewModel) {
    var exportFor by remember { mutableStateOf<Long?>(null) }
    var q by remember { mutableStateOf("") }
    val ql = q.trim().lowercase()
    val list = s.history.filter { r ->
        ql.isEmpty() || listOfNotNull(r.network.ssid, r.network.cidr, r.network.mode, Templates.byId(r.policy ?: "discovery").name, Fmt.dateTime(r.startedAt))
            .any { ql in it.lowercase() }
    }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (s.history.isNotEmpty()) item {
            val networks = s.history.map { it.network.networkKey }.distinct().size
            val last = s.history.first()
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                StatTile("SCANS", "${s.history.size}", Modifier.weight(1f))
                StatTile("NETWORKS", "$networks", Modifier.weight(1f))
                StatTile("LAST SCAN", Fmt.ago(last.startedAt).replace(" ago", ""), Modifier.weight(1.3f))
                StatTile("TOTAL TIME", Fmt.duration(s.history.sumOf { it.durationMs }), Modifier.weight(1.3f))
            }
        }
        if (s.history.size > 3) item { TermField(q, { q = it }, "Search network, policy or date", Modifier.fillMaxWidth(), icon = Glyphs.LENS) }
        if (s.history.isEmpty()) item { EmptyState(Glyphs.CLOCK, "NO SAVED SCANS", "Finished scans appear here.") }
        var lastDay: String? = null
        list.forEach { r ->
            val day = Fmt.dayLabel(r.startedAt)
            if (day != lastDay) {
                lastDay = day
                item(key = "day-$day-${r.id}") { SectionLabel(day.uppercase(), Modifier.padding(top = 6.dp, start = 2.dp)) }
            }
            item(key = r.id) { ScanCard(r, s, vm, exportFor == r.id) { exportFor = if (exportFor == r.id) null else r.id } }
        }
        item { Spacer(Modifier.height(30.dp)) }
    }

    s.compare?.let { CompareDialog(it, s) { vm.closeCompare() } }
}

@Composable
private fun ScanCard(r: ScanRecord, s: UiState, vm: AppViewModel, exporting: Boolean, onExport: () -> Unit) {
    var confirmDelete by remember { mutableStateOf(false) }
    LaunchedEffect(confirmDelete) { if (confirmDelete) { delay(4000); confirmDelete = false } }
    val count = { sev: Severity -> r.hosts.sumOf { h -> h.activeFindings.count { it.severity == sev } } }
    val worst = Severity.entries.reversed().firstOrNull { count(it) > 0 }
    val onScreen = s.lastScanAt == r.id
    Column(Modifier.fillMaxWidth().card(if (onScreen) C.Accent else null).padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(38.dp).clip(C.small).background(C.Bg, C.small).border(1.dp, C.Line2, C.small), contentAlignment = Alignment.Center) {
                Glyph(if (r.network.mode != null) Glyphs.SELF else Glyphs.WIFI, color = C.Accent, size = 20.dp)
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(r.network.mode?.let { "$it · this phone" } ?: r.network.ssid ?: r.network.cidr ?: "Network", fontWeight = FontWeight.Bold,
                    color = C.White, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${Templates.byId(r.policy ?: "discovery").name} · ${r.network.cidr ?: "—"}", color = C.Dim, fontSize = 11.sp,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Column(Modifier.width(56.dp), horizontalAlignment = Alignment.End) {
                if (worst != null) SevTag(worst) else Tag("CLEAN", color = C.Ok)
                if (onScreen) { Spacer(Modifier.height(4.dp)); Text("ON SCREEN", color = C.Accent, fontSize = 8.sp, letterSpacing = 1.sp) }
            }
        }
        Spacer(Modifier.height(10.dp))
        TimeRow(Glyphs.PLAY, "Started", Fmt.dateTime(r.startedAt))
        TimeRow(Glyphs.CHECK, "Completed", r.finishedAt?.let { Fmt.dateTime(it) } ?: "not recorded")
        TimeRow(Glyphs.CLOCK, "Duration", Fmt.duration(r.durationMs))
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("${r.hosts.size} devices · ${r.hosts.sumOf { it.openPorts.size }} ports", color = C.Mid, fontSize = 11.sp, modifier = Modifier.weight(1f))
            listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW).forEach { sev ->
                val n = count(sev)
                if (n > 0) { Spacer(Modifier.width(4.dp)); Tag("${sevLabel(sev)} $n", inverted = true, color = C.sev(sev)) }
            }
            if (r.rulesVersion != null && r.rulesVersion != Vuln.revision) { Spacer(Modifier.width(4.dp)); Tag("RE-RATE", dim = true) }
        }
        Spacer(Modifier.height(6.dp))
        Rule()
        Row(Modifier.fillMaxWidth().padding(top = 2.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Act("Open", icon = Glyphs.CHEVRON_RIGHT) { vm.openHistory(r) }
            Act("Export", icon = Glyphs.DOWNLOAD) { onExport() }
            Act("Compare", icon = Glyphs.COMPARE) { vm.compare(r) }
            if (confirmDelete) Act("Confirm", icon = Glyphs.TRASH) { vm.deleteHistory(r); confirmDelete = false }
            else Act("Delete", dim = true, icon = Glyphs.TRASH) { confirmDelete = true }
        }
        if (exporting) {
            Spacer(Modifier.height(8.dp))
            ExportChoices(onDevices = { vm.exportDevices(it, r); onExport() }, onReport = { vm.export(it, r); onExport() })
        }
    }
}

@Composable
private fun TimeRow(icon: String, k: String, v: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Glyph(icon, color = C.Dim, size = 13.dp)
        Spacer(Modifier.width(8.dp))
        Text(k.uppercase(), color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, modifier = Modifier.width(84.dp))
        Text(v, color = C.Fg, fontSize = 12.sp, fontFamily = Mono)
    }
}

/**
 * Export choices in two aligned rows: the device list (IP, hostname, MAC, vendor, OS, ports...)
 * and the full report.
 */
@Composable
fun ExportChoices(onDevices: (ListFormat) -> Unit, onReport: (ExportFormat) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        ExportLine("DEVICES", ListFormat.entries.map { f -> f.name to { onDevices(f) } })
        ExportLine("REPORT", ExportFormat.entries.map { f -> f.name to { onReport(f) } })
    }
}

/** A label column, then [SLOTS] equal button slots, so the rows line up whatever their button count. */
@Composable
private fun ExportLine(label: String, buttons: List<Pair<String, () -> Unit>>) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, fontWeight = FontWeight.Bold, modifier = Modifier.width(60.dp))
        buttons.forEachIndexed { i, (text, onClick) -> FormatButton(text, Modifier.weight(1f), primary = i == 0, onClick = onClick) }
        repeat(SLOTS - buttons.size) { Spacer(Modifier.weight(1f)) }
    }
}

private const val SLOTS = 4

@Composable
private fun FormatButton(text: String, modifier: Modifier, primary: Boolean, onClick: () -> Unit) {
    Box(
        modifier.clip(C.small).background(if (primary) C.Accent else Color.Transparent, C.small)
            .border(1.dp, if (primary || C.cyber) C.Accent else C.Accent.copy(alpha = 0.55f), C.small)
            .clickable(onClick = onClick).padding(vertical = 9.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = if (primary) C.OnAccent else if (C.cyber) C.White else C.Accent, fontWeight = FontWeight.Bold,
            fontSize = 12.sp, letterSpacing = 0.5.sp, maxLines = 1)
    }
}

@Composable
private fun CompareDialog(c: CompareResult, s: UiState, onClose: () -> Unit) {
    Dialog(onDismissRequest = onClose) {
        Column(Modifier.fillMaxWidth().heightIn(max = 640.dp).clip(C.shape).background(C.Bg, C.shape).border(1.dp, C.Line2, C.shape).padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Glyph(Glyphs.COMPARE, color = C.Accent, size = 18.dp)
                Spacer(Modifier.width(8.dp))
                Text("What changed", color = C.White, fontWeight = FontWeight.Bold, fontSize = 16.sp, modifier = Modifier.weight(1f))
                Box(Modifier.size(32.dp).clip(CircleShape).clickable(onClick = onClose), contentAlignment = Alignment.Center) {
                    Glyph(Glyphs.CLOSE, color = C.Mid, size = 18.dp)
                }
            }
            Text("${Fmt.dateTimeShort(c.now.startedAt)}  vs  ${c.before?.let { Fmt.dateTimeShort(it.startedAt) } ?: "nothing earlier"}",
                color = C.Dim, fontSize = 11.sp, fontFamily = Mono)
            Spacer(Modifier.height(12.dp))
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                if (c.before == null) {
                    Text("There is no earlier scan of this network with the ${Templates.byId(c.now.policy ?: "discovery").name} policy to compare with.",
                        color = C.Mid, fontSize = 12.sp)
                } else {
                    val d = c.diff
                    val nothing = (d == null || d.isEmpty) && c.newFindings.isEmpty() && c.fixed.isEmpty()
                    if (nothing) Text("No changes: same devices, ports and findings.", color = C.Ok, fontSize = 13.sp)
                    d?.added?.takeIf { it.isNotEmpty() }?.let { l -> CompareSection("NEW DEVICES · ${l.size}") { l.forEach { h -> CompareHost("+", h, s, C.Accent, null) } } }
                    d?.removed?.takeIf { it.isNotEmpty() }?.let { l -> CompareSection("GONE · ${l.size}") { l.forEach { h -> CompareHost("−", h, s, C.Dim, null) } } }
                    d?.portChanges?.takeIf { it.isNotEmpty() }?.let { l -> CompareSection("PORT CHANGES · ${l.size}") { l.forEach { (h, ch) -> CompareHost("~", h, s, C.Mid, ch) } } }
                    if (c.newFindings.isNotEmpty()) CompareSection("NEW FINDINGS · ${c.newFindings.size}") {
                        c.newFindings.sortedByDescending { it.second.severity.ordinal }.forEach { (h, f) -> FindingLine(h, f.severity, f.title, s) }
                    }
                    if (c.fixed.isNotEmpty()) CompareSection("FIXED · ${c.fixed.size}") {
                        c.fixed.sortedByDescending { it.second.severity.ordinal }.forEach { (h, f) -> FindingLine(h, f.severity, f.title, s, fixed = true) }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            CyberButton("Close", Modifier.fillMaxWidth(), onClick = onClose)
        }
    }
}

@Composable
private fun CompareSection(title: String, content: @Composable () -> Unit) {
    SectionLabel(title, Modifier.padding(top = 8.dp, bottom = 4.dp))
    content()
}

@Composable
private fun CompareHost(mark: String, h: Host, s: UiState, color: Color, note: String?) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(mark, color = color, fontWeight = FontWeight.Bold, modifier = Modifier.width(16.dp))
        DeviceGlyph(h.type, color = color, size = 16.dp)
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Text(h.title(s.labels[h.key]) ?: h.vendor ?: "Unknown device", color = C.White, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(h.ip + (note?.let { "  ·  $it" } ?: ""), color = C.Dim, fontSize = 11.sp, fontFamily = Mono, maxLines = 2)
        }
    }
}

@Composable
private fun FindingLine(h: Host, sev: Severity, title: String, s: UiState, fixed: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        SevTag(sev)
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = if (fixed) C.Dim else C.White, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text("${h.title(s.labels[h.key]) ?: h.vendor ?: "device"} · ${h.ip}", color = C.Dim, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (fixed) Glyph(Glyphs.CHECK, color = C.Ok, size = 16.dp)
    }
}

// ============================== THEMES ==============================

/** Round swatches for the app themes: background with the accent inside. */
@Composable
fun ThemeSwatches(selected: String, onPick: (String) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Palettes.APP.forEach { p ->
            val on = p.id == selected
            Box(
                Modifier.size(34.dp).clip(CircleShape).background(Color(p.bg)).border(if (on) 3.dp else 1.dp, if (on) C.Accent else C.Line2, CircleShape)
                    .clickable { onPick(p.id) },
                contentAlignment = Alignment.Center,
            ) {
                Box(Modifier.size(14.dp).clip(CircleShape).background(Color(p.accent)))
            }
        }
    }
}
