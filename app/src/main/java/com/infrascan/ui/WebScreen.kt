package com.infrascan.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.infrascan.data.Fmt
import com.infrascan.data.Glyphs
import com.infrascan.net.Severity
import com.infrascan.web.PasswordHash
import com.infrascan.web.Power
import com.infrascan.web.WebPanel

/** The LAN web panel: a dashboard on this phone that a laptop opens in its browser. */
@Composable
fun WebScreen(s: UiState, vm: AppViewModel, requestNotifications: () -> Unit) {
    val w = s.web
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current
    var editing by remember { mutableStateOf(false) }
    var startAfterSave by remember { mutableStateOf(false) }
    var unrestricted by remember { mutableStateOf(Power.unrestricted(ctx)) }
    var restricted by remember { mutableStateOf(Power.restricted(ctx)) }
    // Back from the system battery dialog or settings: read them again.
    LifecycleResumeEffect(Unit) {
        unrestricted = Power.unrestricted(ctx)
        restricted = Power.restricted(ctx)
        onPauseOrDispose { }
    }
    val start: () -> Unit = {
        requestNotifications()
        if (!s.webPasswordSet) {
            startAfterSave = true
            editing = true
        } else {
            if (!unrestricted && !s.webBatteryAsked) { vm.markBatteryAsked(); Power.askUnrestricted(ctx) }
            vm.startWeb()
        }
    }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Panel("WEB PANEL", icon = Glyphs.GLOBE, trailing = {
                when {
                    w.running && w.url != null -> Tag("ON", inverted = true, color = C.Ok)
                    w.running -> Tag("PAUSED", inverted = true, color = C.sev(Severity.MEDIUM))
                    w.starting -> Tag("STARTING", dim = true)
                    else -> Tag("OFF", dim = true)
                }
            }) {
                if (w.running && w.url != null) {
                    Text(w.url, color = C.Accent, fontWeight = FontWeight.Bold, fontSize = 22.sp, fontFamily = Mono, modifier = Modifier.padding(bottom = 4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Act("Copy", icon = Glyphs.COPY) { clipboard.setText(AnnotatedString(w.url)) }
                        Act("Share link", icon = Glyphs.SHARE) { shareText(ctx, "SherSec web panel", w.url) }
                    }
                } else if (w.running) {
                    Text(w.status ?: "Starting…", color = C.Fg, fontSize = 13.sp)
                } else {
                    w.error?.let { Text(it, color = C.sev(Severity.HIGH), fontSize = 12.sp) }
                }
                if (w.running) {
                    Spacer(Modifier.height(10.dp))
                    KV("browsers", if (w.sessions == 0) "none logged in" else "${w.sessions} logged in")
                    KV("last visit", w.lastAccess?.let { Fmt.ago(it) } ?: "—")
                    if (w.blocked) {
                        Spacer(Modifier.height(6.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Logins blocked after too many wrong passwords", color = C.sev(Severity.HIGH), fontSize = 12.sp,
                                fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                            Act("Allow again", icon = Glyphs.CHECK) { vm.unblockWeb() }
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    CyberButton("Stop web panel", Modifier.fillMaxWidth(), icon = Glyphs.STOP) { vm.stopWeb() }
                } else {
                    Spacer(Modifier.height(if (w.error != null) 10.dp else 2.dp))
                    CyberButton(if (w.starting) "Starting…" else "Start web panel", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.PLAY,
                        enabled = !w.starting && s.acceptedTerms) { start() }
                }
            }
        }
        item {
            Panel("PASSWORD", icon = Glyphs.LOCK, trailing = {
                if (s.webPasswordSet) Tag("SET", inverted = true, color = C.Ok) else Tag("NOT SET", dim = true)
            }) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberButton(if (s.webPasswordSet) "Change password" else "Set password", Modifier.weight(1f),
                        filled = !s.webPasswordSet, icon = Glyphs.LOCK) { startAfterSave = false; editing = true }
                    if (w.running && w.sessions > 0) {
                        CyberButton("Log out browsers", Modifier.weight(1f), icon = Glyphs.POWER) { vm.logoutWebBrowsers() }
                    }
                }
            }
        }
        item {
            Panel("KEEP RUNNING", icon = Glyphs.POWER) {
                val ok = unrestricted && !restricted
                KV("screen off", if (ok) "keeps running" else "battery saving may pause it")
                if (!ok) {
                    Spacer(Modifier.height(8.dp))
                    CyberButton("Allow background use", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.CHECK) { Power.askUnrestricted(ctx) }
                }
                Row(Modifier.padding(top = 6.dp)) {
                    Act("Battery settings", dim = true, icon = Glyphs.SLIDERS) { Power.openAppSettings(ctx) }
                }
                SectionLabel("AUTO STOP", Modifier.padding(top = 10.dp, bottom = 6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    WebPanel.AUTO_STOP.forEach { m ->
                        Chip(when (m) { 0 -> "Never"; 60 -> "1 hour idle"; else -> "${m / 60} hours idle" }, s.webAutoStop == m) { vm.setWebAutoStop(m) }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }

    if (editing) {
        PasswordDialog(change = s.webPasswordSet, onSave = { pw, again -> vm.setWebPassword(pw, again, startAfterSave) }) {
            editing = false
            startAfterSave = false
        }
    }
}

/** New password twice; [onSave] returns why it was refused, or null when saved. */
@Composable
private fun PasswordDialog(change: Boolean, onSave: (String, String) -> String?, onDismiss: () -> Unit) {
    var pw by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var show by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val save: () -> Unit = {
        val e = onSave(pw, again)
        if (e == null) onDismiss() else error = e
    }
    Dialog(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().clip(C.shape).background(C.Bg, C.shape).border(1.dp, C.Line2, C.shape).padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Glyph(Glyphs.LOCK, color = C.Accent, size = 18.dp)
                Spacer(Modifier.width(8.dp))
                Text(if (change) "Change web panel password" else "Set web panel password", color = C.White, fontWeight = FontWeight.Bold,
                    fontSize = 16.sp, modifier = Modifier.weight(1f))
                Box(Modifier.size(32.dp).clip(CircleShape).clickable(onClick = onDismiss), contentAlignment = Alignment.Center) {
                    Glyph(Glyphs.CLOSE, color = C.Mid, size = 18.dp)
                }
            }
            Spacer(Modifier.height(12.dp))
            TermField(pw, { pw = it; error = null }, "New password", Modifier.fillMaxWidth(), password = !show, icon = Glyphs.LOCK)
            Spacer(Modifier.height(8.dp))
            TermField(again, { again = it; error = null }, "Repeat it", Modifier.fillMaxWidth(), password = !show, icon = Glyphs.LOCK,
                onDone = { save() })
            Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Act(if (show) "Hide" else "Show", dim = true) { show = !show }
                Spacer(Modifier.weight(1f))
                Text(if (pw.isEmpty()) "at least ${PasswordHash.MIN_LENGTH} characters" else "${pw.length} characters",
                    color = if (pw.isNotEmpty() && pw.length < PasswordHash.MIN_LENGTH) C.sev(Severity.HIGH) else C.Dim, fontSize = 11.sp)
            }
            error?.let { Text(it, color = C.sev(Severity.HIGH), fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 6.dp)) }
            if (change) Text("Logged-in browsers will have to log in again.", color = C.Dim, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
            Spacer(Modifier.height(12.dp))
            CyberButton("Save password", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.CHECK,
                enabled = pw.isNotEmpty() && again.isNotEmpty()) { save() }
        }
    }
}
