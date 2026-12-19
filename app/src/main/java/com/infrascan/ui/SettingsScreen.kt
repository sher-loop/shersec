package com.infrascan.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.BuildConfig
import com.infrascan.data.Fmt
import com.infrascan.data.Frequency
import com.infrascan.data.Glyphs
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.net.DiscoveryDepth
import com.infrascan.net.Severity
import com.infrascan.vuln.Family
import com.infrascan.vuln.Templates
import com.infrascan.vuln.VulnUpdater
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val sliderColors @Composable get() = SliderDefaults.colors(thumbColor = C.Accent, activeTrackColor = C.Accent, inactiveTrackColor = C.Line2)

@Composable
private fun Label(text: String) = Text(text, color = C.Mid, fontSize = 11.sp, letterSpacing = 1.sp, modifier = Modifier.padding(top = 10.dp, bottom = 6.dp))

@Composable
private fun Note(text: String) = Text(text, color = C.Dim, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp))

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    s: UiState,
    vm: AppViewModel,
    requestNotifications: () -> Unit,
    requestBackgroundLocation: () -> Unit = {},
    openWeb: () -> Unit = {},
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {

        // ------------------------------------------------ appearance
        Panel("APPEARANCE", icon = Glyphs.PALETTE) {
            Palettes.APP.chunked(2).forEach { row ->
                Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    row.forEach { p -> ThemeCard(p, p.id == s.themeId, Modifier.weight(1f)) { vm.setTheme(p.id) } }
                    if (row.size == 1) Spacer(Modifier.weight(1f))
                }
            }
            Label("FONT")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("auto" to "Theme default", "sans" to "Sans", "mono" to "Monospace").forEach { (id, name) ->
                    Chip(name, s.fontMode == id) { vm.setFontMode(id) }
                }
            }
        }

        // ------------------------------------------------ web panel
        Panel("WEB PANEL", icon = Glyphs.GLOBE, trailing = {
            if (s.web.running) Tag("ON", inverted = true, color = C.Ok) else Tag("OFF", dim = true)
        }) {
            KV("address", s.web.url ?: s.web.status ?: "off")
            KV("password", if (s.webPasswordSet) "set" else "not set")
            Spacer(Modifier.height(8.dp))
            CyberButton("Open web panel settings", Modifier.fillMaxWidth(), icon = Glyphs.CHEVRON_RIGHT, onClick = openWeb)
        }

        // ------------------------------------------------ policy
        Panel("SCAN POLICY", icon = Glyphs.SLIDERS) {
            KV("selected", Templates.byId(s.templateId).name)
            Label("ADVANCED · PORTS ON EVERY HOST")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                DiscoveryDepth.entries.forEach { d -> Chip(d.label, s.depth == d) { vm.setDepth(d) } }
            }
            Note(
                when (s.depth) {
                    DiscoveryDepth.OFF -> "Hosts are found but not port-scanned."
                    DiscoveryDepth.TOP100 -> "nmap's 100 most common ports + IoT/phone ports (${s.depth.ports().size} total)."
                    DiscoveryDepth.TOP1000 -> "Same 1000 ports as a default nmap scan. Slower on big networks."
                }
            )
            Label("ADVANCED · CHECK FAMILIES")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Family.entries.forEach { f ->
                    val on = f in s.advanced.families
                    Chip(f.label, on) { vm.setAdvanced(s.advanced.copy(families = if (on) s.advanced.families - f else s.advanced.families + f)) }
                }
            }
            Spacer(Modifier.height(8.dp))
            Toggle("Service checks", "SSH algorithms, TLS certificates, SMB, RDP, VNC, databases.", s.advanced.serviceChecks) {
                vm.setAdvanced(s.advanced.copy(serviceChecks = it))
            }
            Toggle("Web checks", "Security headers, methods, directory listing, exposed .git / status pages (read-only GETs).", s.advanced.webChecks) {
                vm.setAdvanced(s.advanced.copy(webChecks = it))
            }
            Toggle("Credentialed checks", "Log in over SSH with saved credentials and read package versions.", s.advanced.credentialed) {
                vm.setAdvanced(s.advanced.copy(credentialed = it))
            }
            Label("PORT TIMEOUT · ${s.portTimeout} ms")
            Slider(
                value = s.portTimeout.toFloat(), onValueChange = { vm.setPortTimeout(it.toInt() / 50 * 50) },
                valueRange = 150f..1500f, colors = sliderColors,
            )
        }

        // ------------------------------------------------ vulnerability data
        Panel("VULNERABILITY DATA", icon = Glyphs.SHIELD) {
            val ri = s.rulesInfo
            KV("database", ri?.revision)
            KV("cves", ri?.cves?.toString())
            KV("cisa kev", ri?.let { "${it.kev} exploited" + (it.kevVersion?.let { v -> " · catalog $v" } ?: "") })
            KV("epss", ri?.epssDate)
            KV("updated", ri?.lastUpdate?.takeIf { it > 0 }?.let { Fmt.dateTimeShort(it) } ?: "built-in data only")
            ri?.status?.let { Note(it) }
            Spacer(Modifier.height(8.dp))
            if (s.rulesUpdating) {
                BlockProgress(s.rulesFraction)
                Spacer(Modifier.height(4.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text((s.rulesProgress ?: "").uppercase(), color = C.Mid, fontSize = 10.sp, modifier = Modifier.weight(1f))
                    BlinkCursor()
                }
                Spacer(Modifier.height(6.dp))
                CyberButton("STOP", Modifier.fillMaxWidth()) { vm.stopRulesUpdate() }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberButton("EXPLOIT DATA", Modifier.weight(1f)) { vm.updateRules(VulnUpdater.Mode.QUICK) }
                    CyberButton("FULL UPDATE", Modifier.weight(1f), filled = true) { vm.updateRules(VulnUpdater.Mode.FULL) }
                }
                Note("Exploit data ≈ 1 min · full update ≈ ${if (ri?.hasApiKey == true) "1" else "5"} min")
            }
            Spacer(Modifier.height(6.dp))
            Toggle("Weekly automatic update", "Full update on Wi-Fi, then re-rates saved scans.", s.autoUpdate) {
                if (it) requestNotifications()
                vm.setAutoUpdate(it)
            }
            Label("NVD API KEY (OPTIONAL)")
            var key by remember { mutableStateOf("") }
            TermField(key, { key = it }, if (ri?.hasApiKey == true) "saved · enter a new one to replace" else "paste key from nvd.nist.gov", password = true)
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CyberButton("SAVE KEY", Modifier.weight(1f), enabled = key.isNotBlank()) { vm.setNvdKey(key); key = "" }
                CyberButton("REMOVE", Modifier.weight(1f), enabled = ri?.hasApiKey == true) { vm.setNvdKey(null) }
            }
        }

        // ------------------------------------------------ schedule
        Panel("SCHEDULED SCANS", icon = Glyphs.CLOCK) {
            val sch = s.schedule
            Toggle("Scheduled scan", "Runs only on the network below.", sch.enabled) {
                if (it) { requestNotifications(); requestBackgroundLocation() }
                vm.setSchedule(sch.copy(enabled = it))
            }
            KV("network", sch.networkLabel ?: "not set")
            s.scheduleStatus?.let { Note(it) }
            CyberButton("USE CURRENT NETWORK", Modifier.fillMaxWidth().padding(top = 6.dp)) { vm.bindScheduleHere() }
            Label("FREQUENCY")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Frequency.entries.forEach { f -> Chip(f.label.uppercase(), sch.frequency == f) { vm.setSchedule(sch.copy(frequency = f)) } }
            }
            var hour by remember(sch.hour) { mutableIntStateOf(sch.hour) }
            Label("START HOUR · ${"%02d".format(hour)}:00")
            Slider(
                value = hour.toFloat(), onValueChange = { hour = it.toInt() }, onValueChangeFinished = { vm.setSchedule(sch.copy(hour = hour)) },
                valueRange = 0f..23f, steps = 22, colors = sliderColors,
            )
            Label("POLICY")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Templates.ALL_TEMPLATES.forEach { t -> Chip(t.name, sch.templateId == t.id) { vm.setSchedule(sch.copy(templateId = t.id)) } }
            }
            Note("Needs location access set to 'Allow all the time'.")
        }

        // ------------------------------------------------ alerts
        Panel("ALERTS", icon = Glyphs.WARN) {
            Toggle("New-device alerts", "Background sweep every 15 min on Wi-Fi; notifies when an untrusted device joins.", s.monitor) {
                if (it) requestNotifications()
                vm.setMonitor(it)
            }
            Toggle("Scan finished", "Notify when a scan ends in the background.", s.notifyFinish) {
                if (it) requestNotifications()
                vm.setNotifyFinish(it)
            }
            Spacer(Modifier.height(8.dp))
            CyberButton("TRUST ALL CURRENT DEVICES", Modifier.fillMaxWidth(), enabled = s.hosts.isNotEmpty()) { vm.markAllKnown() }
        }

        CredentialsPanel(s, vm)

        // ------------------------------------------------ rules
        Panel("FINDING RULES · ${s.rules.size}", icon = Glyphs.FILTER) {
            if (s.rules.isEmpty()) Note("None.")
            val day = remember { SimpleDateFormat("yyyy-MM-dd", Locale.US) }
            s.rules.sortedByDescending { it.id }.forEach { r ->
                Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(r.title, color = C.White, fontSize = 12.sp, maxLines = 1)
                        Text(buildString {
                            append(r.action.label); r.severity?.let { append(" → ${it.name}") }
                            r.until?.let { append(" until ${day.format(Date(it))}") }
                            append(" · ${r.host ?: "all hosts"}")
                        }, color = C.Dim, fontSize = 10.sp)
                    }
                    Act("REMOVE", dim = true) { vm.deleteRule(r.id) }
                }
            }
        }

        ReportPanel(s, vm)

        Text("SHERSEC v${BuildConfig.VERSION_NAME} · authorized use only · data stays on device", color = C.Line2, fontSize = 10.sp,
            modifier = Modifier.padding(vertical = 20.dp))
    }
}

@Composable
private fun CredentialsPanel(s: UiState, vm: AppViewModel) {
    var adding by remember { mutableStateOf(false) }
    Panel("SSH CREDENTIALS · ${s.credentials.size}", icon = Glyphs.LOCK) {
        Note("Read-only SSH checks. Stored encrypted with the Android Keystore.")
        s.credentials.forEach { c ->
            Row(Modifier.fillMaxWidth().padding(top = 6.dp).card().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("${c.label} · ${c.username}", color = C.White, fontSize = 12.sp)
                    Text("scope ${c.scope} · " + listOfNotNull(if (c.hasPassword) "password" else null, if (c.hasKey) "private key" else null).joinToString(" + "),
                        color = C.Dim, fontSize = 10.sp)
                }
                Act("DELETE", dim = true) { vm.deleteCredential(c.id) }
            }
        }
        Spacer(Modifier.height(8.dp))
        if (!adding) CyberButton("ADD CREDENTIAL", Modifier.fillMaxWidth()) { adding = true }
        else {
            var label by remember { mutableStateOf("") }
            var user by remember { mutableStateOf("") }
            var pass by remember { mutableStateOf("") }
            var key by remember { mutableStateOf("") }
            var phrase by remember { mutableStateOf("") }
            var scope by remember { mutableStateOf("") }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                TermField(label, { label = it }, "label, e.g. lab servers")
                TermField(user, { user = it }, "username")
                TermField(pass, { pass = it }, "password (or use a key)", password = true)
                TermField(key, { key = it }, "private key (OpenSSH / PEM), optional", lines = 3)
                if (key.isNotBlank()) TermField(phrase, { phrase = it }, "key passphrase, if any", password = true)
                TermField(scope, { scope = it }, "scope: * or 192.168.1.10 or 192.168.1. or 10.0.0.0/24")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberButton("SAVE", Modifier.weight(1f), filled = true) {
                        vm.addCredential(label, user, pass, key, phrase, scope.ifBlank { "*" })
                        adding = false
                    }
                    CyberButton("CANCEL", Modifier.weight(1f)) { adding = false }
                }
            }
        }
        if (s.pins.isNotEmpty()) {
            Label("PINNED HOST KEYS")
            Note("A changed host key blocks the login until you forget the old one.")
            s.pins.forEach { (host, fp) ->
                Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(host, color = C.White, fontSize = 12.sp)
                        Text(fp, color = C.Dim, fontSize = 9.sp, maxLines = 1)
                    }
                    Spacer(Modifier.width(6.dp))
                    Act("FORGET", dim = true) { vm.unpin(host) }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReportPanel(s: UiState, vm: AppViewModel) {
    val o = s.report
    var title by remember(o.title) { mutableStateOf(o.title) }
    var org by remember(o.org) { mutableStateOf(o.org) }
    var author by remember(o.author) { mutableStateOf(o.author) }
    Panel("REPORTS", icon = Glyphs.DOC) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            TermField(title, { title = it }, "report title")
            TermField(org, { org = it }, "organisation (client) name")
            TermField(author, { author = it }, "prepared by")
            CyberButton("SAVE BRANDING", Modifier.fillMaxWidth(), enabled = title != o.title || org != o.org || author != o.author) {
                vm.setReport(o.copy(title = title.ifBlank { o.title }, org = org.trim(), author = author.trim()))
            }
        }
        Label("REPORT THEME (PDF AND HTML)")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Palettes.REPORT.forEach { p -> Chip(p.name, o.theme == p.id) { vm.setReport(o.copy(theme = p.id)) } }
        }
        Label("SECTIONS")
        Toggle("Executive summary", "Severity totals, top risks, most exposed devices.", o.execSummary) { vm.setReport(o.copy(execSummary = it)) }
        Toggle("Remediation plan", "Fixes ordered by priority.", o.remediation) { vm.setReport(o.copy(remediation = it)) }
        Toggle("Findings by vulnerability", "Each issue with CVEs, solution and affected hosts.", o.byVuln) { vm.setReport(o.copy(byVuln = it)) }
        Toggle("Findings by host", "", o.byHost) { vm.setReport(o.copy(byHost = it)) }
        Toggle("Device inventory", "IP, MAC, vendor, OS, open ports.", o.inventory) { vm.setReport(o.copy(inventory = it)) }
        Label("MINIMUM SEVERITY")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Severity.entries.forEach { sev -> Chip(sev.name, o.minSeverity == sev) { vm.setReport(o.copy(minSeverity = sev)) } }
        }
        Spacer(Modifier.height(6.dp))
        Toggle("Include version-only matches", "CVE matches a distribution may have patched.", o.includeUnconfirmed) { vm.setReport(o.copy(includeUnconfirmed = it)) }
        Toggle("Include accepted / snoozed", "", o.includeSuppressed) { vm.setReport(o.copy(includeSuppressed = it)) }
    }
}

/** A theme preview: its background, accent, a panel and the severity colours. */
@Composable
private fun ThemeCard(p: Palette, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier.clip(C.small).background(Color(p.bg)).border(if (selected) 2.dp else 1.dp, if (selected) C.Accent else C.Line2, C.small)
            .clickable(onClick = onClick).padding(10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(12.dp).clip(CircleShape).background(Color(p.accent)))
            Spacer(Modifier.width(6.dp))
            Text(p.name, color = Color(p.strong), fontWeight = FontWeight.Bold, fontSize = 12.sp, maxLines = 1,
                overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            if (selected) Glyph(Glyphs.CHECK, color = Color(p.accent), size = 14.dp)
        }
        Spacer(Modifier.height(6.dp))
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)).background(Color(p.panel)).padding(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.width(28.dp).height(8.dp).clip(RoundedCornerShape(2.dp)).background(Color(p.accent)))
            Spacer(Modifier.weight(1f))
            listOf(p.crit, p.high, p.med, p.low).forEach { c ->
                Box(Modifier.padding(start = 3.dp).size(8.dp).clip(CircleShape).background(Color(c)))
            }
        }
        Text(p.note, color = Color(p.dim), fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 5.dp))
    }
}
