package com.infrascan.data

import com.infrascan.net.Severity
import org.json.JSONObject

/**
 * One colour theme, shared by the app, the PDF/HTML reports and the web panel.
 * Colours are ARGB longs so non-Compose code (PdfDocument, CSS) can use them too.
 */
data class Palette(
    val id: String,
    val name: String,
    val note: String,
    val dark: Boolean,
    val bg: Long,
    val panel: Long,
    val line: Long,
    val line2: Long,
    val dim: Long,
    val mid: Long,
    val fg: Long,
    /** Titles and emphasised text. */
    val strong: Long,
    /** Buttons, selection, progress, links. */
    val accent: Long,
    /** Text drawn on an accent fill. */
    val onAccent: Long,
    val crit: Long,
    val high: Long,
    val med: Long,
    val low: Long,
    val info: Long,
    val ok: Long,
    /** Monospace UI, square corners, corner brackets and scanlines: the original terminal look. */
    val cyber: Boolean = false,
) {
    fun sev(s: Severity): Long = when (s) {
        Severity.CRITICAL -> crit
        Severity.HIGH -> high
        Severity.MEDIUM -> med
        Severity.LOW -> low
        Severity.INFO -> info
    }

    fun toJson() = JSONObject().apply {
        put("id", id); put("name", name); put("note", note); put("dark", dark); put("cyber", cyber)
        listOf(
            "bg" to bg, "panel" to panel, "line" to line, "line2" to line2, "dim" to dim, "mid" to mid, "fg" to fg,
            "strong" to strong, "accent" to accent, "onAccent" to onAccent, "crit" to crit, "high" to high,
            "med" to med, "low" to low, "info" to info, "ok" to ok,
        ).forEach { (k, v) -> put(k, hex(v)) }
    }

    companion object {
        /** "#RRGGBB" for CSS. */
        fun hex(c: Long) = "#%06X".format(c and 0xFFFFFF)

        /** Relative luminance (sRGB), 0 = black, 1 = white. */
        fun luminance(c: Long): Double {
            fun ch(v: Long): Double {
                val s = (v and 0xFF) / 255.0
                return if (s <= 0.03928) s / 12.92 else Math.pow((s + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * ch(c shr 16) + 0.7152 * ch(c shr 8) + 0.0722 * ch(c)
        }

        /** Black or white, whichever reads better on [c]. */
        fun textOn(c: Long): Long = if (luminance(c) > 0.42) 0xFF111111 else 0xFFFFFFFF
    }
}

object Palettes {
    val NOIR = Palette(
        "noir", "Noir", "The original black-and-white terminal", true,
        bg = 0xFF000000, panel = 0xFF0A0A0A, line = 0xFF262626, line2 = 0xFF424242, dim = 0xFF7C7C7C, mid = 0xFFB0B0B0,
        fg = 0xFFE6E6E6, strong = 0xFFFFFFFF, accent = 0xFFFFFFFF, onAccent = 0xFF000000,
        crit = 0xFFFFFFFF, high = 0xFFC4C4C4, med = 0xFF8A8A8A, low = 0xFF5A5A5A, info = 0xFF383838, ok = 0xFFC4C4C4,
        cyber = true,
    )
    val BAKER = Palette(
        "baker", "Baker Street", "Walnut and brass, for the detective", true,
        bg = 0xFF15110D, panel = 0xFF1E1813, line = 0xFF372D23, line2 = 0xFF56473A, dim = 0xFF9C8B76, mid = 0xFFCDBBA4,
        fg = 0xFFE9DFD0, strong = 0xFFF7EFE3, accent = 0xFFD9A441, onAccent = 0xFF15110D,
        crit = 0xFFE5484D, high = 0xFFEE8A3C, med = 0xFFE2C044, low = 0xFF7FA7D9, info = 0xFF8C7F70, ok = 0xFF7FB77E,
    )
    val SCARLET = Palette(
        "scarlet", "A Study in Scarlet", "Ink black with crimson", true,
        bg = 0xFF100A0C, panel = 0xFF191013, line = 0xFF33222A, line2 = 0xFF52353F, dim = 0xFFA0808A, mid = 0xFFD3BAC2,
        fg = 0xFFEDE1E5, strong = 0xFFFFF4F7, accent = 0xFFE0475B, onAccent = 0xFFFFFFFF,
        crit = 0xFFFF5A6E, high = 0xFFF59E4C, med = 0xFFE8C35A, low = 0xFF7AA8E0, info = 0xFF8E7E84, ok = 0xFF79C29A,
    )
    val MIDNIGHT = Palette(
        "midnight", "Midnight", "Deep navy with cyan", true,
        bg = 0xFF0A0F1F, panel = 0xFF10172D, line = 0xFF202B4A, line2 = 0xFF33406A, dim = 0xFF7884A6, mid = 0xFFB2BCD6,
        fg = 0xFFE0E6F2, strong = 0xFFF5F8FF, accent = 0xFF4CC9F0, onAccent = 0xFF06101F,
        crit = 0xFFFF5D73, high = 0xFFFF9F43, med = 0xFFFECA57, low = 0xFF54A0FF, info = 0xFF8395A7, ok = 0xFF1DD1A1,
    )
    val TERMINAL = Palette(
        "terminal", "Terminal", "Green phosphor on black", true,
        bg = 0xFF030703, panel = 0xFF081008, line = 0xFF163016, line2 = 0xFF225022, dim = 0xFF4E8A4E, mid = 0xFF8FD18F,
        fg = 0xFFBDF0BD, strong = 0xFFE2FFE2, accent = 0xFF39FF6A, onAccent = 0xFF031003,
        crit = 0xFFFF5555, high = 0xFFFFB86C, med = 0xFFF1FA8C, low = 0xFF8BE9FD, info = 0xFF6E8B6E, ok = 0xFF39FF6A,
        cyber = true,
    )
    val SLATE = Palette(
        "slate", "Slate", "Graphite with teal", true,
        bg = 0xFF111417, panel = 0xFF191D21, line = 0xFF2B3137, line2 = 0xFF404851, dim = 0xFF8A939D, mid = 0xFFBAC2CB,
        fg = 0xFFE2E7EC, strong = 0xFFF8FAFC, accent = 0xFF2DD4BF, onAccent = 0xFF062723,
        crit = 0xFFF87171, high = 0xFFFB923C, med = 0xFFFACC15, low = 0xFF60A5FA, info = 0xFF94A3B8, ok = 0xFF4ADE80,
    )
    val DAYLIGHT = Palette(
        "daylight", "Daylight", "Light theme for bright rooms", false,
        bg = 0xFFF4F3EF, panel = 0xFFFFFFFF, line = 0xFFE3E0D9, line2 = 0xFFC9C5BC, dim = 0xFF746F67, mid = 0xFF4A463F,
        fg = 0xFF26241F, strong = 0xFF0F0E0C, accent = 0xFF1F4FD8, onAccent = 0xFFFFFFFF,
        crit = 0xFFC62828, high = 0xFFD9480F, med = 0xFFB7791F, low = 0xFF1565C0, info = 0xFF78716C, ok = 0xFF2E7D32,
    )

    /** Report-only: white paper, conventional severity colours, prints well. */
    val CLASSIC = Palette(
        "classic", "Classic (print)", "White paper, prints well", false,
        bg = 0xFFFFFFFF, panel = 0xFFF3F4F6, line = 0xFFD9DCE1, line2 = 0xFFB8BEC6, dim = 0xFF6B7280, mid = 0xFF374151,
        fg = 0xFF1F2937, strong = 0xFF0B0F17, accent = 0xFF1F2937, onAccent = 0xFFFFFFFF,
        crit = 0xFFB42318, high = 0xFFDC6803, med = 0xFFCA8A04, low = 0xFF2563EB, info = 0xFF6B7280, ok = 0xFF15803D,
    )

    val APP: List<Palette> = listOf(NOIR, BAKER, SCARLET, MIDNIGHT, TERMINAL, SLATE, DAYLIGHT)
    val REPORT: List<Palette> = listOf(CLASSIC) + APP

    fun byId(id: String?): Palette = REPORT.firstOrNull { it.id == id } ?: NOIR

    /** App themes only (Classic is for reports). */
    fun app(id: String?): Palette = APP.firstOrNull { it.id == id } ?: NOIR
}
