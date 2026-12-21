package com.infrascan.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.ExportFormat
import com.infrascan.data.Glyphs
import com.infrascan.data.ListFormat

/** Dropdown in the app's style; [content] gets a function that closes it. */
@Composable
private fun Menu(button: @Composable (open: () -> Unit) -> Unit, modifier: Modifier = Modifier, content: @Composable ColumnScope.(close: () -> Unit) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(modifier) {
        button { open = true }
        DropdownMenu(
            expanded = open, onDismissRequest = { open = false }, modifier = Modifier.widthIn(min = 172.dp),
            shape = C.small, containerColor = C.Panel, border = BorderStroke(1.dp, C.Line2),
        ) { content { open = false } }
    }
}

@Composable
private fun MenuItem(text: String, icon: String? = null, count: Int? = null, selected: Boolean = false, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(if (selected) C.Accent.copy(alpha = 0.14f) else Color.Transparent).clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) { Glyph(icon, color = C.Accent, size = 16.dp); Spacer(Modifier.width(10.dp)) }
        Text(text, color = if (selected) C.Accent else C.White, fontSize = 13.sp, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        if (count != null) { Spacer(Modifier.width(14.dp)); Text("$count", color = C.Dim, fontSize = 11.sp, fontWeight = FontWeight.Bold) }
    }
}

private val FILE_ICONS = mapOf("PDF" to Glyphs.DOC, "HTML" to Glyphs.BROWSER, "CSV" to Glyphs.GRID, "JSON" to Glyphs.TERMINAL, "TXT" to Glyphs.DOC)

/** One button for every export; the formats are in its menu. */
@Composable
fun ExportMenu(onReport: (ExportFormat) -> Unit, onDevices: (ListFormat) -> Unit, button: @Composable (open: () -> Unit) -> Unit) = Menu(button) { close ->
    SectionLabel("REPORT", Modifier.padding(start = 14.dp, top = 6.dp, bottom = 2.dp))
    ExportFormat.entries.forEach { f -> MenuItem(f.name, FILE_ICONS[f.name]) { close(); onReport(f) } }
    Rule(Modifier.padding(vertical = 4.dp))
    SectionLabel("DEVICE LIST", Modifier.padding(start = 14.dp, top = 6.dp, bottom = 2.dp))
    ListFormat.entries.forEach { f -> MenuItem(f.name, FILE_ICONS[f.name]) { close(); onDevices(f) } }
}

/** One choice of a [Selector]. */
data class Option(val id: String, val label: String, val count: Int, val icon: String? = null)

/** Compact filter: shows the current choice and opens the list of options. Null means no filter. */
@Composable
fun Selector(icon: String, all: String, options: List<Option>, selected: String?, modifier: Modifier = Modifier, onSelect: (String?) -> Unit) {
    val current = options.firstOrNull { it.id == selected }
    Menu(
        modifier = modifier,
        button = { open ->
            Row(
                Modifier.fillMaxWidth().clip(C.small).background(C.Panel, C.small).border(1.dp, if (current != null) C.Accent else C.Line2, C.small)
                    .clickable(onClick = open).padding(horizontal = 10.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Glyph(current?.icon ?: icon, color = if (current != null) C.Accent else C.Dim, size = 15.dp)
                Spacer(Modifier.width(8.dp))
                Text(current?.label ?: all, color = if (current != null) C.White else C.Mid, fontSize = 12.sp, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                Glyph(Glyphs.CHEVRON_DOWN, color = C.Dim, size = 14.dp)
            }
        },
    ) { close ->
        MenuItem(all, icon, options.sumOf { it.count }, current == null) { close(); onSelect(null) }
        options.forEach { o -> MenuItem(o.label, o.icon ?: icon, o.count, o == current) { close(); onSelect(o.id) } }
    }
}
