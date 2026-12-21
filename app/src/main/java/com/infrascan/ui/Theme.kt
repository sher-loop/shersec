package com.infrascan.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.net.Severity

/** The active theme. Snapshot state, so every screen redraws when it changes. */
object AppTheme {
    var palette: Palette by mutableStateOf(Palettes.NOIR)
    /** "auto" (theme decides), "mono" or "sans". */
    var fontMode: String by mutableStateOf("auto")
    val mono: Boolean get() = when (fontMode) { "mono" -> true; "sans" -> false; else -> palette.cyber }
}

/** Theme colours. Names kept from the original black-and-white palette: White = strongest text. */
object C {
    private val p get() = AppTheme.palette
    val Bg: Color get() = Color(p.bg)
    val Panel: Color get() = Color(p.panel)
    val Line: Color get() = Color(p.line)
    val Line2: Color get() = Color(p.line2)
    val Dim: Color get() = Color(p.dim)
    val Mid: Color get() = Color(p.mid)
    val Fg: Color get() = Color(p.fg)
    val White: Color get() = Color(p.strong)
    val Accent: Color get() = Color(p.accent)
    val OnAccent: Color get() = Color(p.onAccent)
    val Ok: Color get() = Color(p.ok)
    val cyber: Boolean get() = p.cyber
    fun sev(s: Severity): Color = Color(p.sev(s))
    val shape: Shape get() = if (p.cyber) RectangleShape else RoundedCornerShape(10.dp)
    val small: Shape get() = if (p.cyber) RectangleShape else RoundedCornerShape(6.dp)
}

/** Black or white text, whichever reads on [c]. */
fun onColor(c: Color): Color = if (c.luminance() > 0.42f) Color(0xFF111111) else Color.White

val Mono = FontFamily.Monospace
val UiFont: FontFamily get() = if (AppTheme.mono) FontFamily.Monospace else FontFamily.SansSerif

@Composable
fun SherTheme(content: @Composable () -> Unit) {
    val p = AppTheme.palette
    val base = TextStyle(fontFamily = UiFont, color = C.Fg)
    val scheme = if (p.dark) darkColorScheme(
        primary = C.Accent, onPrimary = C.OnAccent, secondary = C.Accent, onSecondary = C.OnAccent,
        background = C.Bg, onBackground = C.Fg, surface = C.Panel, onSurface = C.Fg, surfaceVariant = C.Panel,
        onSurfaceVariant = C.Mid, outline = C.Line2, surfaceContainerLow = C.Panel, surfaceContainer = C.Panel,
    ) else lightColorScheme(
        primary = C.Accent, onPrimary = C.OnAccent, secondary = C.Accent, onSecondary = C.OnAccent,
        background = C.Bg, onBackground = C.Fg, surface = C.Panel, onSurface = C.Fg, surfaceVariant = C.Panel,
        onSurfaceVariant = C.Mid, outline = C.Line2, surfaceContainerLow = C.Panel, surfaceContainer = C.Panel,
    )
    MaterialTheme(
        colorScheme = scheme,
        typography = Typography(
            bodyLarge = base.copy(fontSize = 14.sp), bodyMedium = base.copy(fontSize = 13.sp),
            bodySmall = base.copy(fontSize = 11.sp), labelSmall = base.copy(fontSize = 10.sp),
            titleLarge = base.copy(fontSize = 20.sp, fontWeight = FontWeight.Bold),
            titleMedium = base.copy(fontSize = 15.sp, fontWeight = FontWeight.Bold),
        ),
        content = content,
    )
}

/** Faint CRT scanlines, terminal themes only. */
fun Modifier.scanlines(): Modifier = if (!C.cyber) this else {
    val c = C.White.copy(alpha = 0.025f)
    drawWithContent {
        drawContent()
        var y = 0f
        while (y < size.height) {
            drawLine(c, Offset(0f, y), Offset(size.width, y), 1f)
            y += 4f
        }
    }
}

/** Card outline: hairline with bright corner brackets on terminal themes, rounded elsewhere. */
fun Modifier.bracketed(bright: Color = C.Accent, line: Color = C.Line, len: Dp = 10.dp): Modifier =
    if (!C.cyber) border(1.dp, line, C.shape)
    else border(1.dp, line).drawBehind {
        val l = len.toPx(); val s = 2.dp.toPx(); val w = size.width; val h = size.height
        listOf(
            Offset(0f, 0f) to Offset(l, 0f), Offset(0f, 0f) to Offset(0f, l),
            Offset(w, 0f) to Offset(w - l, 0f), Offset(w, 0f) to Offset(w, l),
            Offset(0f, h) to Offset(l, h), Offset(0f, h) to Offset(0f, h - l),
            Offset(w, h) to Offset(w - l, h), Offset(w, h) to Offset(w, h - l),
        ).forEach { (a, b) -> drawLine(bright, a, b, s) }
    }

/** Plain card background + outline used by list rows. */
fun Modifier.card(highlight: Color? = null): Modifier =
    clip(C.shape).background(C.Panel, C.shape).border(1.dp, highlight ?: C.Line, C.shape)

@Composable
fun Panel(
    title: String? = null,
    modifier: Modifier = Modifier,
    icon: String? = null,
    trailing: @Composable RowScope.() -> Unit = {},
    content: @Composable () -> Unit,
) {
    Column(modifier.fillMaxWidth().clip(C.shape).background(C.Panel).bracketed().padding(12.dp)) {
        if (title != null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (icon != null) { Glyph(icon, color = C.Accent, size = 15.dp); Spacer(Modifier.width(7.dp)) }
                SectionLabel(title, Modifier.weight(1f))
                trailing()
            }
            Spacer(Modifier.height(10.dp))
        }
        content()
    }
}

@Composable
fun CyberButton(
    text: String,
    modifier: Modifier = Modifier,
    filled: Boolean = false,
    enabled: Boolean = true,
    icon: String? = null,
    onClick: () -> Unit,
) {
    val shape = C.small
    Row(
        modifier
            .alpha(if (enabled) 1f else 0.35f)
            .clip(shape)
            .background(if (filled) C.Accent else Color.Transparent, shape)
            .border(1.dp, if (filled || C.cyber) C.Accent else C.Accent.copy(alpha = 0.55f), shape)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val fg = if (filled) C.OnAccent else if (C.cyber) C.White else C.Accent
        if (icon != null) { Glyph(icon, color = fg, size = 16.dp); Spacer(Modifier.width(7.dp)) }
        Text(if (C.cyber) "[ $text ]" else text, color = fg, fontWeight = FontWeight.Bold, fontSize = 13.sp,
            letterSpacing = 1.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun Chip(text: String, selected: Boolean, icon: String? = null, count: Int? = null, onClick: () -> Unit) {
    val shape = C.small
    Row(
        Modifier
            .clip(shape)
            .background(if (selected) C.Accent else Color.Transparent, shape)
            .border(1.dp, if (selected) C.Accent else C.Line2, shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) { Glyph(icon, color = if (selected) C.OnAccent else C.Mid, size = 14.dp); Spacer(Modifier.width(5.dp)) }
        Text(text, color = if (selected) C.OnAccent else C.Mid, fontSize = 11.sp, letterSpacing = 1.sp, maxLines = 1)
        if (count != null) {
            Spacer(Modifier.width(6.dp))
            Text("$count", color = if (selected) C.OnAccent else C.Dim, fontSize = 10.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
fun Tag(text: String, inverted: Boolean = false, dim: Boolean = false, color: Color? = null) {
    val c = color ?: if (dim) C.Line2 else C.Accent
    val shape = if (C.cyber) RectangleShape else RoundedCornerShape(4.dp)
    Text(
        text,
        modifier = Modifier
            .clip(shape)
            .background(if (inverted) c else Color.Transparent, shape)
            .border(1.dp, c, shape)
            .padding(horizontal = 5.dp, vertical = 1.dp),
        color = if (inverted) onColor(c) else if (dim) C.Dim else c,
        fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp, maxLines = 1,
    )
}

fun sevLabel(s: Severity) = when (s) {
    Severity.CRITICAL -> "CRIT"
    Severity.HIGH -> "HIGH"
    Severity.MEDIUM -> "MED"
    Severity.LOW -> "LOW"
    Severity.INFO -> "INFO"
}

/** Fixed-width severity badge, so badges line up down a list. */
@Composable
fun SevTag(s: Severity, modifier: Modifier = Modifier) {
    val c = C.sev(s)
    val shape = if (C.cyber) RectangleShape else RoundedCornerShape(4.dp)
    Text(
        sevLabel(s),
        modifier = modifier.width(42.dp).clip(shape).background(c, shape).padding(vertical = 2.dp),
        color = onColor(c), textAlign = TextAlign.Center,
        fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp, maxLines = 1,
    )
}

/** Progress: segmented blocks on terminal themes, a smooth bar elsewhere. */
@Composable
fun BlockProgress(fraction: Float, modifier: Modifier = Modifier, blocks: Int = 32) {
    val f = fraction.coerceIn(0f, 1f)
    if (C.cyber) {
        val filled = (f * blocks).toInt()
        Row(modifier.fillMaxWidth().height(10.dp), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
            repeat(blocks) { i -> Box(Modifier.weight(1f).height(10.dp).background(if (i < filled) C.Accent else C.Line)) }
        }
    } else {
        Box(modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)).background(C.Line)) {
            Box(Modifier.fillMaxWidth(f).fillMaxHeight().clip(RoundedCornerShape(4.dp)).background(C.Accent))
        }
    }
}

@Composable
fun BlinkCursor() {
    val t = rememberInfiniteTransition(label = "cursor")
    val a by t.animateFloat(1f, 0f, infiniteRepeatable(tween(530, easing = LinearEasing), RepeatMode.Reverse), label = "a")
    Text("█", color = C.Accent, modifier = Modifier.alpha(if (a > 0.5f) 1f else 0f))
}

@Composable
fun KV(k: String, v: String?, modifier: Modifier = Modifier, keyWidth: Dp = 104.dp) {
    Row(modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text(k.uppercase(), color = C.Dim, fontSize = 11.sp, modifier = Modifier.width(keyWidth), letterSpacing = 1.sp)
        Text(v ?: "—", color = C.Fg, fontSize = 12.sp, modifier = Modifier.weight(1f))
    }
}

@Composable
fun TermField(
    value: String,
    onChange: (String) -> Unit,
    hint: String,
    modifier: Modifier = Modifier,
    onDone: () -> Unit = {},
    numeric: Boolean = false,
    password: Boolean = false,
    lines: Int = 1,
    icon: String? = null,
) {
    val single = lines <= 1
    Row(
        modifier.clip(C.small).background(C.Bg, C.small).border(1.dp, C.Line2, C.small).padding(horizontal = 10.dp, vertical = 10.dp),
        verticalAlignment = if (single) Alignment.CenterVertically else Alignment.Top,
    ) {
        when {
            icon != null -> { Glyph(icon, color = C.Dim, size = 16.dp); Spacer(Modifier.width(8.dp)) }
            C.cyber -> Text("> ", color = C.Accent, fontWeight = FontWeight.Bold)
        }
        Box(Modifier.weight(1f)) {
            if (value.isEmpty()) Text(hint, color = C.Dim, fontSize = 13.sp, maxLines = lines.coerceAtLeast(1), overflow = TextOverflow.Ellipsis)
            BasicTextField(
                value, onChange, singleLine = single,
                minLines = lines.coerceAtLeast(1), maxLines = if (single) 1 else lines + 3,
                textStyle = TextStyle(color = C.White, fontFamily = if (single) UiFont else Mono, fontSize = if (single) 13.sp else 10.sp),
                cursorBrush = SolidColor(C.Accent),
                visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
                keyboardOptions = KeyboardOptions(
                    keyboardType = when {
                        password -> KeyboardType.Password
                        numeric -> KeyboardType.Number
                        !single -> KeyboardType.Ascii
                        else -> KeyboardType.Uri
                    },
                    imeAction = if (single) ImeAction.Go else ImeAction.Default,
                    autoCorrectEnabled = false,
                ),
                keyboardActions = KeyboardActions(onGo = { onDone() }),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/** On/off switch: text brackets on terminal themes, a pill switch elsewhere. */
@Composable
fun OnOffSwitch(on: Boolean) {
    if (C.cyber) {
        Text(if (on) "[■ ON ]" else "[ OFF□]", color = if (on) C.Accent else C.Dim, fontWeight = FontWeight.Bold)
    } else {
        Box(
            Modifier.width(40.dp).height(22.dp).clip(RoundedCornerShape(11.dp)).background(if (on) C.Accent else C.Line2),
            contentAlignment = Alignment.CenterStart,
        ) {
            Box(Modifier.offset(x = if (on) 20.dp else 2.dp).size(18.dp).clip(CircleShape).background(if (on) C.OnAccent else C.Mid))
        }
    }
}

@Composable
fun Toggle(title: String, sub: String, on: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!on) }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, color = C.White, fontSize = 13.sp)
            if (sub.isNotEmpty()) Text(sub, color = C.Dim, fontSize = 10.sp)
        }
        Spacer(Modifier.width(12.dp))
        OnOffSwitch(on)
    }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) = Text(
    if (C.cyber) "// $text" else text, color = C.Dim, fontSize = 11.sp,
    letterSpacing = if (C.cyber) 2.sp else 1.sp, fontWeight = if (C.cyber) FontWeight.Normal else FontWeight.SemiBold,
    modifier = modifier, maxLines = 1, overflow = TextOverflow.Ellipsis,
)

/** Small inline action like "OPEN" / "DELETE". */
@Composable
fun Act(text: String, dim: Boolean = false, icon: String? = null, onClick: () -> Unit) {
    Row(Modifier.clip(C.small).clickable(onClick = onClick).padding(vertical = 6.dp, horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        val c = if (dim) C.Dim else C.Accent
        if (icon != null) { Glyph(icon, color = c, size = 14.dp); Spacer(Modifier.width(4.dp)) }
        Text(text, color = c, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp, maxLines = 1, softWrap = false)
    }
}

/** Count tile per severity; outlined in the accent when it is a filter that is switched on. */
@Composable
fun SevTile(label: String, n: Int, on: Boolean, modifier: Modifier = Modifier, sev: Severity? = null, onClick: (() -> Unit)? = null) {
    val c = sev?.let { C.sev(it) } ?: C.Accent
    Column(
        modifier.alpha(if (on || onClick == null) 1f else 0.45f).clip(C.small).background(C.Panel, C.small)
            .border(1.dp, if (on && onClick != null) c else C.Line, C.small)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(Modifier.fillMaxWidth().height(3.dp).background(if (n > 0) c else C.Line))
        Text("$n", fontSize = 17.sp, fontWeight = FontWeight.Bold, color = if (n > 0) C.White else C.Dim, modifier = Modifier.padding(top = 4.dp))
        Text(label, fontSize = 8.sp, letterSpacing = 1.sp, color = C.Dim, modifier = Modifier.padding(bottom = 6.dp), maxLines = 1)
    }
}

@Composable
fun SignalBars(rssi: Int?) {
    val level = when {
        rssi == null -> 0
        rssi >= -55 -> 4
        rssi >= -67 -> 3
        rssi >= -75 -> 2
        rssi >= -85 -> 1
        else -> 0
    }
    Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(2.dp)) {
        (1..4).forEach { i -> Box(Modifier.width(4.dp).height((4 * i + 2).dp).background(if (i <= level) C.Accent else C.Line2)) }
    }
}

/** Thin horizontal rule. */
@Composable
fun Rule(modifier: Modifier = Modifier) = Box(modifier.fillMaxWidth().height(1.dp).background(C.Line))

/** Empty-state block with an icon. */
@Composable
fun EmptyState(icon: String, title: String, sub: String, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth().padding(vertical = 36.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Glyph(icon, color = C.Line2, size = 44.dp)
        Spacer(Modifier.height(12.dp))
        Text(title, color = C.Mid, fontSize = 14.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp, textAlign = TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Text(sub, color = C.Dim, fontSize = 12.sp, textAlign = TextAlign.Center)
    }
}
