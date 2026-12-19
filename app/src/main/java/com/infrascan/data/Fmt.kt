package com.infrascan.data

import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/** Date and duration formatting shared by the app, reports and the web panel. */
object Fmt {
    private fun f(p: String) = SimpleDateFormat(p, Locale.US)

    /** 19 Dec 2026, 12:31:05 */
    fun dateTime(t: Long): String = f("dd MMM yyyy, HH:mm:ss").format(Date(t))

    /** 19 Dec 2026 12:31 */
    fun dateTimeShort(t: Long): String = f("dd MMM yyyy HH:mm").format(Date(t))

    fun time(t: Long): String = f("HH:mm:ss").format(Date(t))

    /** Fri 19 Dec 2026 */
    fun day(t: Long): String = f("EEE dd MMM yyyy").format(Date(t))

    /** 2026-12-19 12:31:05 */
    fun iso(t: Long): String = f("yyyy-MM-dd HH:mm:ss").format(Date(t))

    /** 20261219-1231: a short case number for reports. */
    fun caseId(t: Long): String = f("yyyyMMdd-HHmm").format(Date(t))

    fun file(t: Long): String = f("yyyyMMdd_HHmmss").format(Date(t))

    /** 42s, 2m 41s, 1h 05m */
    fun duration(ms: Long): String {
        if (ms <= 0) return "—"
        val s = ms / 1000
        return when {
            s < 60 -> "${s}s"
            s < 3600 -> "${s / 60}m ${"%02d".format(s % 60)}s"
            else -> "${s / 3600}h ${"%02d".format((s % 3600) / 60)}m"
        }
    }

    /** TODAY / YESTERDAY / Fri 19 Dec 2026, for grouping lists by day. */
    fun dayLabel(t: Long, now: Long = System.currentTimeMillis()): String {
        fun key(x: Long) = Calendar.getInstance().apply { timeInMillis = x }.let { it.get(Calendar.YEAR) * 1000 + it.get(Calendar.DAY_OF_YEAR) }
        val d = key(t)
        return when (d) {
            key(now) -> "Today"
            key(now - 86_400_000L) -> "Yesterday"
            else -> day(t)
        }
    }

    fun ago(t: Long, now: Long = System.currentTimeMillis()): String {
        val s = (now - t) / 1000
        return when {
            s < 60 -> "just now"
            s < 3600 -> "${s / 60} min ago"
            s < 86_400 -> "${s / 3600} h ago"
            else -> "${s / 86_400} d ago"
        }
    }
}
