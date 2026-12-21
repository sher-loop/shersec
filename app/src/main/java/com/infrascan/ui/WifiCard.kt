package com.infrascan.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Glyphs
import com.infrascan.net.Severity
import com.infrascan.net.WifiAudit

/** The Wi-Fi around the phone, in one line; tap for the issues and the access points of this network. */
@Composable
fun WifiCard(w: WifiAudit) {
    var open by remember(w.at) { mutableStateOf(false) }
    val issues = w.active.filter { it.severity != Severity.INFO }
    val worst = issues.maxByOrNull { it.severity.ordinal }?.severity
    Column(Modifier.fillMaxWidth().card(worst?.let { C.sev(it) }).clickable { open = !open }.padding(horizontal = 12.dp, vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Glyph(Glyphs.WIFI, color = C.Accent, size = 16.dp)
            Spacer(Modifier.width(9.dp))
            Column(Modifier.weight(1f)) {
                Text(listOfNotNull(w.ssid ?: "Wi-Fi", w.connected?.security).joinToString(" · "), color = C.Fg, fontSize = 13.sp,
                    fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    if (w.networks.isEmpty()) "No Wi-Fi scan list from Android"
                    else "${w.own.size} access point${if (w.own.size != 1) "s" else ""} · ${w.networks.size} networks heard",
                    color = C.Dim, fontSize = 10.sp, letterSpacing = 1.sp, maxLines = 1,
                )
            }
            if (worst != null) {
                SevTag(worst)
                if (issues.size > 1) Text(" ×${issues.size}", color = C.Dim, fontSize = 10.sp)
            } else if (w.networks.isNotEmpty()) Tag("OK")
            Spacer(Modifier.width(6.dp))
            Glyph(if (open) Glyphs.CHEVRON_DOWN else Glyphs.CHEVRON_RIGHT, color = C.Dim, size = 14.dp)
        }
        if (open) {
            Spacer(Modifier.height(8.dp))
            w.active.forEach { f ->
                Row(Modifier.padding(vertical = 3.dp), verticalAlignment = Alignment.Top) {
                    SevTag(f.severity)
                    Spacer(Modifier.width(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(f.title, color = C.Fg, fontSize = 12.sp)
                        f.evidence?.let { Text(it, color = C.Dim, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis) }
                        f.solution?.let { Text("Fix: $it", color = C.Mid, fontSize = 10.sp) }
                    }
                }
            }
            if (w.active.isEmpty() && w.networks.isNotEmpty()) Text("No Wi-Fi issues found.", color = C.Dim, fontSize = 11.sp)
            if (w.own.isNotEmpty()) {
                Spacer(Modifier.height(6.dp)); Rule(); Spacer(Modifier.height(6.dp))
                w.own.take(8).forEach { n ->
                    Row(Modifier.padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                        SignalBars(n.rssi)
                        Spacer(Modifier.width(8.dp))
                        Text(n.bssid.uppercase(), color = if (n.connected) C.Accent else C.Fg, fontSize = 11.sp, modifier = Modifier.weight(1f),
                            maxLines = 1)
                        Text(listOfNotNull(n.band.ifEmpty { null }, n.standard, "WPS".takeIf { n.wps }).joinToString(" · "), color = C.Dim, fontSize = 10.sp)
                    }
                }
                if (w.own.size > 8) Text("+${w.own.size - 8} more", color = C.Dim, fontSize = 10.sp)
            }
        }
    }
}
