package com.infrascan.ui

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Fmt
import com.infrascan.data.Glyphs
import com.infrascan.net.DeviceType
import com.infrascan.net.Host
import com.infrascan.net.NetInfo
import com.infrascan.net.Severity
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Templates

@Composable
fun ScanScreen(s: UiState, vm: AppViewModel) {
    val list = s.visibleHosts
    val newKeys = s.diff?.added?.map { it.key }?.toSet().orEmpty()

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item { NetworkHeader(s, vm) }
        item { Stats(s, vm) }
        if (s.hosts.isNotEmpty() && !s.scanning) item {
            Panel("EXPORT RESULTS", icon = Glyphs.DOWNLOAD) {
                ExportChoices(onDevices = { vm.exportDevices(it) }, onReport = { vm.export(it) })
            }
        }
        s.diff?.takeIf { !it.isEmpty }?.let { d ->
            item {
                Panel("CHANGES SINCE LAST SCAN", icon = Glyphs.COMPARE) {
                    d.added.forEach { DiffLine("+", it, s.labels[it.key], C.Accent, "new") }
                    d.removed.forEach { DiffLine("−", it, s.labels[it.key], C.Dim, "gone") }
                    d.portChanges.forEach { (h, c) -> DiffLine("~", h, s.labels[h.key], C.Mid, c) }
                }
            }
        }
        if (s.hosts.isNotEmpty()) {
            item { FilterBar(s, vm) }
            item {
                Text(
                    if (list.size == s.hosts.size) "${list.size} device${if (list.size != 1) "s" else ""}"
                    else "${list.size} of ${s.hosts.size} devices",
                    color = C.Dim, fontSize = 11.sp, letterSpacing = 1.sp, modifier = Modifier.padding(start = 2.dp),
                )
            }
        }
        items(list, key = { it.ip }) { h ->
            HostRow(h, s.labels[h.key], isNew = h.key in newKeys, unknown = s.known.isNotEmpty() && h.key !in s.known && !h.isSelf) {
                vm.select(h.ip)
            }
        }
        if (s.hosts.isNotEmpty() && list.isEmpty()) item {
            EmptyState(Glyphs.FILTER, "NO MATCHES", "Nothing matches the search or device filter.")
        }
        if (s.hosts.isEmpty() && !s.scanning) item {
            EmptyState(Glyphs.LENS, "NO DEVICES YET", "Ready to scan ${s.network?.cidr ?: "the local network"}.")
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

@Composable
private fun DiffLine(mark: String, h: Host, label: String?, color: Color, note: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(mark, color = color, fontWeight = FontWeight.Bold, fontSize = 14.sp, modifier = Modifier.width(18.dp))
        DeviceGlyph(h.type, color = color, size = 16.dp)
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Text(h.title(label) ?: h.vendor ?: "Unknown device", color = C.White, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(h.ip, color = C.Dim, fontSize = 11.sp, fontFamily = Mono)
        }
        Text(note, color = color, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = 8.dp))
    }
}

@Composable
private fun NetworkHeader(s: UiState, vm: AppViewModel) {
    val n = s.network
    Panel(
        if (s.viewingHistory != null) "SAVED SCAN" else "TARGET NETWORK",
        icon = if (s.viewingHistory != null) Glyphs.CLOCK else Glyphs.WIFI,
        trailing = { if (n?.isWifi == true && s.viewingHistory == null) SignalBars(n.rssi) },
    ) {
        val title = when {
            n?.mode != null -> "${n.mode} · this phone"
            n?.ssid != null -> n.ssid
            n?.isWifi == true -> "Wi-Fi (SSID hidden: grant location)"
            n?.localIp != null -> "Wired / other LAN"
            else -> "Not connected"
        }
        Text(title, fontSize = 18.sp, fontWeight = FontWeight.Bold, color = C.White, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(6.dp))
        KV("subnet", n?.cidr)
        KV("this ip", n?.localIp)
        KV("gateway", if (n?.mode != null) "${n.gateway} (this phone)" else n?.gateway)
        if (n?.isWifi == true && s.viewingHistory == null) {
            KV("security", n.security)
            KV("signal", n.rssi?.let { "$it dBm · ${NetInfo.signalQuality(it)}" + (n.band?.let { b -> " · $b ch ${n.channel ?: "?"}" } ?: "") })
        }
        s.lastScanAt?.let { start ->
            Spacer(Modifier.height(4.dp))
            Rule()
            Spacer(Modifier.height(4.dp))
            KV("started", Fmt.dateTime(start))
            if (s.scanning) KV("elapsed", Fmt.duration(System.currentTimeMillis() - start))
            else {
                KV("completed", s.finishedAt?.let { Fmt.dateTime(it) } ?: "—")
                s.finishedAt?.let { KV("duration", Fmt.duration(it - start)) }
            }
            KV("policy", Templates.byId(s.policy ?: Templates.DISCOVERY.id).name + if (s.scanSource == "web") " · started from web panel" else "")
        }
        Spacer(Modifier.height(10.dp))
        if (s.scanning) {
            BlockProgress(s.progress)
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(s.phase, color = C.Mid, fontSize = 11.sp, letterSpacing = 1.sp, modifier = Modifier.weight(1f),
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${(s.progress * 100).toInt()}%", color = C.Accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(8.dp))
            CyberButton("Stop scan", Modifier.fillMaxWidth(), icon = Glyphs.STOP) { vm.stopScan() }
        } else {
            PolicyPicker(s, vm)
            Spacer(Modifier.height(8.dp))
            CyberButton(if (s.viewingHistory != null) "New scan" else "Scan network", Modifier.fillMaxWidth(), filled = true,
                enabled = s.acceptedTerms, icon = Glyphs.PLAY) { vm.startScan() }
        }
    }
}

/** Scan policy chooser: the template decides ports, checks and what is reported. */
@Composable
private fun PolicyPicker(s: UiState, vm: AppViewModel) {
    var open by remember { mutableStateOf(false) }
    val t = Templates.byId(s.templateId)
    Row(
        Modifier.fillMaxWidth().clip(C.small).border(1.dp, C.Line2, C.small).clickable { open = !open }.padding(horizontal = 10.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Glyph(Glyphs.SLIDERS, color = C.Dim, size = 16.dp)
        Spacer(Modifier.width(8.dp))
        Text("POLICY", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, modifier = Modifier.width(52.dp))
        Text(t.name, color = C.White, fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
        Glyph(if (open) Glyphs.CHEVRON_DOWN else Glyphs.CHEVRON_RIGHT, color = C.Mid, size = 16.dp)
    }
    if (open) {
        Column(Modifier.fillMaxWidth().padding(top = 6.dp).clip(C.small).border(1.dp, C.Line, C.small).padding(6.dp)) {
            SectionLabel("SCANS", Modifier.padding(4.dp))
            listOf(Templates.DISCOVERY, Templates.BASIC, Templates.ADVANCED, Templates.FULL).forEach { PolicyRow(it, s.templateId == it.id) { vm.setTemplate(it.id); open = false } }
            SectionLabel("EXPOSURE CHECKS", Modifier.padding(4.dp))
            Templates.EXPOSURE.forEach { PolicyRow(it, s.templateId == it.id) { vm.setTemplate(it.id); open = false } }
        }
    } else {
        Text(t.description, color = C.Dim, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp))
    }
}

@Composable
private fun PolicyRow(t: ScanTemplate, selected: Boolean, onClick: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().clip(C.small).background(if (selected) C.Accent else Color.Transparent)
            .clickable(onClick = onClick).padding(horizontal = 8.dp, vertical = 7.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(t.name, color = if (selected) C.OnAccent else C.White, fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.weight(1f))
            Text(t.ports?.let { if (it.isEmpty()) "no ports" else "${it.size} ports" } ?: "your depth",
                color = if (selected) C.OnAccent else C.Dim, fontSize = 10.sp)
        }
        Text(t.description, color = if (selected) C.OnAccent.copy(alpha = 0.8f) else C.Dim, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun Stats(s: UiState, vm: AppViewModel) {
    val hosts = s.hosts.values
    val ports = hosts.sumOf { it.openPorts.size }
    val crit = hosts.sumOf { h -> h.activeFindings.count { it.severity == Severity.CRITICAL } }
    val high = hosts.sumOf { h -> h.activeFindings.count { it.severity == Severity.HIGH } }
    val unknown = if (s.known.isEmpty()) "—" else hosts.count { it.key !in s.known && !it.isSelf }.toString()
    val toVulns = { vm.setTab(Tab.VULNS) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        StatTile("DEVICES", hosts.size.toString(), Modifier.weight(1f))
        StatTile("PORTS", ports.toString(), Modifier.weight(1f))
        StatTile("CRIT", crit.toString(), Modifier.weight(1f), if (crit > 0) C.sev(Severity.CRITICAL) else null, toVulns)
        StatTile("HIGH", high.toString(), Modifier.weight(1f), if (high > 0) C.sev(Severity.HIGH) else null, toVulns)
        StatTile("UNKNOWN", unknown, Modifier.weight(1f))
    }
}

@Composable
fun StatTile(label: String, value: String, modifier: Modifier = Modifier, band: Color? = null, onClick: (() -> Unit)? = null) {
    Column(
        modifier.clip(C.small).background(C.Panel, C.small).border(1.dp, band ?: C.Line, C.small)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(Modifier.fillMaxWidth().height(3.dp).background(band ?: C.Line))
        Text(value, fontSize = 18.sp, fontWeight = FontWeight.Bold, color = if (band != null) C.White else C.Fg, modifier = Modifier.padding(top = 5.dp))
        Text(label, fontSize = 8.sp, letterSpacing = 1.sp, color = C.Dim, modifier = Modifier.padding(bottom = 7.dp), maxLines = 1)
    }
}

/** Search box, sort order and device-type chips; the map uses the same type filter. */
@Composable
private fun FilterBar(s: UiState, vm: AppViewModel) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TermField(s.query, vm::setQuery, "Search name, IP, MAC, vendor or port", Modifier.fillMaxWidth(), icon = Glyphs.LENS)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Glyph(Glyphs.SORT, color = C.Dim, size = 15.dp)
            Spacer(Modifier.width(6.dp))
            Text("SORT", color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, modifier = Modifier.width(40.dp))
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                HostSort.entries.forEach { o -> Chip(o.label, s.sort == o) { vm.setSort(o) } }
            }
        }
        TypeChips(s, vm)
    }
}

@Composable
fun TypeChips(s: UiState, vm: AppViewModel) {
    val counts = s.typeCounts
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        Chip("All", s.typeFilter == null, icon = Glyphs.GRID, count = s.hosts.size) { vm.setTypeFilter(null) }
        DeviceType.entries.filter { it != DeviceType.SELF && (counts[it] ?: 0) > 0 }.forEach { t ->
            Chip(t.plural, s.typeFilter == t, icon = Glyphs.device(t), count = counts[t] ?: 0) {
                vm.setTypeFilter(if (s.typeFilter == t) null else t)
            }
        }
    }
}

/**
 * One device: icon, then the name on the first line and the IP under it, then vendor and OS.
 * The right column (severity, port count) has a fixed width so rows line up.
 */
@Composable
fun HostRow(h: Host, label: String?, isNew: Boolean, unknown: Boolean, onClick: () -> Unit) {
    val worst = h.worstSeverity
    val risky = worst != null && worst >= Severity.HIGH
    val name = h.title(label)
    Row(
        Modifier.fillMaxWidth().card(if (risky) C.sev(worst!!).copy(alpha = 0.7f) else null).clickable(onClick = onClick).padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.size(44.dp).clip(C.small).background(C.Bg, C.small)
                .border(1.dp, if (h.isGateway || h.isSelf) C.Accent else C.Line2, C.small),
            contentAlignment = Alignment.Center,
        ) {
            DeviceGlyph(h.type, color = if (h.isGateway || h.isSelf) C.Accent else C.Fg, size = 24.dp)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(name ?: h.vendor ?: "Unknown device", fontWeight = FontWeight.Bold, color = if (name != null) C.White else C.Mid, fontSize = 14.sp,
                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                if (h.isGateway) Tag("GW")
                if (h.isSelf) Tag("YOU")
                if (isNew) Tag("NEW", inverted = true)
                else if (unknown) Tag("?", dim = true)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(h.ip, color = C.Mid, fontSize = 12.sp, fontFamily = Mono)
                h.latencyMs?.let { Text("  ·  ${it} ms", color = C.Dim, fontSize = 11.sp) }
            }
            val sub = listOfNotNull(h.vendor?.takeIf { name != null }, h.os, h.type.label.takeIf { h.os == null && (name != null || h.vendor == null) })
            if (sub.isNotEmpty()) {
                Text(sub.joinToString(" · "), color = C.Dim, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (h.openPorts.isNotEmpty()) {
                Text(h.openPorts.take(8).joinToString(" ") { "${it.port}" } + if (h.openPorts.size > 8) " +${h.openPorts.size - 8}" else "",
                    color = C.Fg, fontSize = 10.sp, fontFamily = Mono, maxLines = 1, modifier = Modifier.padding(top = 2.dp))
            }
        }
        Spacer(Modifier.width(8.dp))
        Column(Modifier.width(52.dp), horizontalAlignment = Alignment.End) {
            if (worst != null) SevTag(worst)
            else Text("—", color = C.Line2, fontSize = 12.sp)
            Spacer(Modifier.height(5.dp))
            Text(if (h.openPorts.isEmpty()) "no ports" else "${h.openPorts.size} port${if (h.openPorts.size != 1) "s" else ""}",
                color = C.Dim, fontSize = 10.sp, maxLines = 1, modifier = Modifier.alpha(if (h.openPorts.isEmpty()) 0.7f else 1f))
        }
    }
}
