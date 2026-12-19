package com.infrascan.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Glyphs
import com.infrascan.net.Host
import com.infrascan.net.Severity
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

@Composable
fun MapScreen(s: UiState, vm: AppViewModel) {
    val measurer = rememberTextMeasurer()
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    val inf = rememberInfiniteTransition(label = "map")
    val dash by inf.animateFloat(0f, 40f, infiniteRepeatable(tween(1400, easing = LinearEasing)), label = "dash")
    val sweep by inf.animateFloat(0f, 360f, infiniteRepeatable(tween(2600, easing = LinearEasing)), label = "sweep")
    val pulse by inf.animateFloat(0.3f, 1f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "pulse")

    val gw = s.hostList.firstOrNull { it.isGateway }
    // Devices matching the type filter, grouped by type around the ring so similar devices cluster.
    val others = s.hostList.filter { !it.isGateway && s.matchesType(it) }.sortedWith(compareBy({ it.type.ordinal }, { it.ipSortKey }))
    val newKeys = s.diff?.added?.map { it.key }?.toSet().orEmpty()
    var nodes by remember { mutableStateOf(emptyList<Pair<Host, Offset>>()) }
    var center by remember { mutableStateOf(Offset.Zero) }

    // Theme colours, read once per frame.
    val bg = C.Bg; val panel = C.Panel; val line = C.Line; val line2 = C.Line2; val accent = C.Accent
    val fg = C.Fg; val strong = C.White; val dim = C.Dim

    Box(Modifier.fillMaxSize()) {
        Canvas(
            Modifier.fillMaxSize()
                .pointerInput(Unit) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        scale = (scale * zoom).coerceIn(0.4f, 4f)
                        offset += pan
                    }
                }
                .pointerInput(Unit) {
                    detectTapGestures(onDoubleTap = { scale = 1f; offset = Offset.Zero }) { p ->
                        val world = center + (p - offset - center) / scale
                        nodes.minByOrNull { (it.second - world).getDistance() }
                            ?.takeIf { (it.second - world).getDistance() < 34.dp.toPx() / scale.coerceAtMost(1f) }
                            ?.let { vm.select(it.first.ip) }
                    }
                },
        ) {
            center = Offset(size.width / 2, size.height / 2)
            val c = center
            val baseR = min(size.width, size.height) * 0.34f

            // Layout: rings of 10, 16, 22... devices.
            val placed = mutableListOf<Pair<Host, Offset>>()
            gw?.let { placed += it to c }
            var idx = 0
            var ring = 0
            while (idx < others.size) {
                val cap = 10 + ring * 6
                val count = min(cap, others.size - idx)
                val r = baseR * (0.66f + ring * 0.46f)
                for (k in 0 until count) {
                    val a = (2 * PI * k / count - PI / 2 + ring * 0.3).toFloat()
                    placed += others[idx + k] to Offset(c.x + r * cos(a), c.y + r * sin(a))
                }
                idx += count; ring++
            }
            nodes = placed

            withTransform({ translate(offset.x, offset.y); scale(scale, scale, c) }) {
                // grid + range rings
                val step = 48f
                var x = c.x % step
                while (x < size.width) { drawLine(line.copy(alpha = 0.35f), Offset(x, -2000f), Offset(x, size.height + 2000f), 1f); x += step }
                var y = c.y % step
                while (y < size.height) { drawLine(line.copy(alpha = 0.35f), Offset(-2000f, y), Offset(size.width + 2000f, y), 1f); y += step }
                for (i in 1..(ring.coerceAtLeast(1))) {
                    drawCircle(line2, baseR * (0.66f + (i - 1) * 0.46f), c, style = Stroke(1f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(4f, 8f))))
                }
                if (s.scanning) {
                    rotate(sweep, c) {
                        drawCircle(Brush.sweepGradient(listOf(Color.Transparent, Color.Transparent, accent.copy(alpha = 0.22f)), c), baseR * 1.6f, c)
                        drawLine(accent.copy(alpha = 0.6f), c, Offset(c.x + baseR * 1.6f, c.y), 1.5f)
                    }
                }

                // links from the gateway
                placed.forEach { (h, p) ->
                    if (h.isGateway) return@forEach
                    drawLine(
                        if (h.isSelf) accent else line2, c, p, if (h.isSelf) 2f else 1f,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 10f), -dash),
                    )
                }

                // nodes: device icon in a ring coloured by the worst finding
                val nodeR = 21.dp.toPx()
                val nameStyle = TextStyle(color = strong, fontSize = 10.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                val ipStyle = TextStyle(color = dim, fontSize = 9.sp, fontFamily = Mono, textAlign = TextAlign.Center)
                placed.forEach { (h, p) ->
                    val worst = h.worstSeverity
                    val sevC = worst?.takeIf { it >= Severity.LOW }?.let { C.sev(it) }
                    val r = if (h.isGateway) nodeR * 1.35f else nodeR
                    if (worst != null && worst >= Severity.HIGH) drawCircle(sevC!!.copy(alpha = 0.18f + 0.12f * pulse), r + 9f, p)
                    drawCircle(panel, r, p)
                    drawCircle(bg, r - 3f, p)
                    val ringC = when {
                        h.isGateway || h.isSelf -> accent
                        sevC != null -> sevC
                        else -> line2
                    }
                    drawCircle(ringC, r, p, style = Stroke(if (h.isGateway || h.isSelf || sevC != null) 2.6f else 1.4f))
                    if (h.key in newKeys) drawCircle(accent.copy(alpha = pulse), r + 7f, p, style = Stroke(2f))
                    if (s.selectedIp == h.ip) drawCircle(accent, r + 13f, p, style = Stroke(1.2f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))))
                    drawGlyph(Glyphs.device(h.type), p, r * 1.05f, if (h.isGateway || h.isSelf) accent else fg, 1.9f)

                    // name on top, IP under it
                    val maxW = (nodeR * 5.4f).toInt()
                    val name = (s.labels[h.key] ?: h.hostname ?: h.vendor?.substringBefore(' ') ?: h.type.label)
                    val n1 = measurer.measure(name, nameStyle, overflow = TextOverflow.Ellipsis, maxLines = 1, constraints = Constraints(maxWidth = maxW))
                    val n2 = measurer.measure(h.ip, ipStyle, maxLines = 1, constraints = Constraints(maxWidth = maxW))
                    val top = p.y + r + 5f
                    drawText(n1, topLeft = Offset(p.x - n1.size.width / 2, top))
                    drawText(n2, topLeft = Offset(p.x - n2.size.width / 2, top + n1.size.height))
                }
            }
        }

        // HUD
        Column(Modifier.fillMaxWidth().align(Alignment.TopStart).padding(12.dp)) {
            SectionLabel("TOPOLOGY")
            val shown = others.size + if (gw != null) 1 else 0
            Text(
                (if (s.typeFilter == null) "${s.hosts.size} devices" else "$shown of ${s.hosts.size} devices") + " · ${s.network?.cidr ?: "no network"}",
                color = C.White, fontSize = 13.sp,
            )
            if (s.scanning) Text(s.phase, color = C.Accent, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (s.hosts.isNotEmpty()) {
                Spacer(Modifier.size(8.dp))
                TypeChips(s, vm)
            }
        }
        Row(
            Modifier.fillMaxWidth().align(Alignment.BottomStart).background(C.Bg.copy(alpha = 0.82f)).padding(horizontal = 12.dp, vertical = 8.dp)
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Legend(Glyphs.ROUTER, "gateway", C.Accent)
            Legend(Glyphs.SELF, "this phone", C.Accent)
            Row(verticalAlignment = Alignment.CenterVertically) {
                listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW).forEach {
                    Box(Modifier.size(9.dp).clip(CircleShape).background(C.sev(it)))
                    Spacer(Modifier.width(2.dp))
                }
                Spacer(Modifier.width(3.dp))
                Text("ring = worst finding", color = C.Dim, fontSize = 10.sp)
            }
        }
        if (s.hosts.isEmpty()) {
            EmptyState(Glyphs.MAP, "NO MAP YET", "Run a scan to draw the network.", Modifier.align(Alignment.Center))
        } else if (others.isEmpty() && s.typeFilter != null) {
            Text("No ${s.typeFilter.plural.lowercase()} on this network", color = C.Dim, modifier = Modifier.align(Alignment.Center).padding(top = 90.dp))
        }
    }
}

@Composable
private fun Legend(icon: String, text: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Glyph(icon, color = color, size = 14.dp)
        Spacer(Modifier.width(4.dp))
        Text(text, color = C.Dim, fontSize = 10.sp)
    }
}
