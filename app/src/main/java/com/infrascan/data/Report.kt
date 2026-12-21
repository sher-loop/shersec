package com.infrascan.data

import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import androidx.compose.ui.graphics.asAndroidPath
import androidx.compose.ui.graphics.vector.PathParser
import androidx.core.content.FileProvider
import com.infrascan.net.WifiAudit
import com.infrascan.net.Subnet
import com.infrascan.BuildConfig
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.forHost
import com.infrascan.vuln.FindingFilter
import com.infrascan.vuln.FindingGroup
import com.infrascan.vuln.Groups
import com.infrascan.vuln.Templates
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

enum class ExportFormat(val ext: String, val mime: String) {
    PDF("pdf", "application/pdf"),
    HTML("html", "text/html"),
    CSV("csv", "text/csv"),
    JSON("json", "application/json"),
}

/** What goes into a report, and the branding on it. */
data class ReportOptions(
    val title: String = "Network vulnerability assessment",
    val org: String = "",
    val author: String = "",
    val execSummary: Boolean = true,
    val remediation: Boolean = true,
    val byVuln: Boolean = true,
    val byHost: Boolean = true,
    val inventory: Boolean = true,
    val minSeverity: Severity = Severity.LOW,
    val includeUnconfirmed: Boolean = true,
    val includeSuppressed: Boolean = false,
    /** Palette id for PDF/HTML: "classic" (white paper) or one of the app themes. */
    val theme: String = Palettes.CLASSIC.id,
) {
    val filter: FindingFilter
        get() = FindingFilter(
            severities = Severity.entries.filter { it.ordinal >= minSeverity.ordinal }.toSet(),
            confirmedOnly = !includeUnconfirmed, showSuppressed = includeSuppressed,
        )

    fun toJson() = JSONObject().apply {
        put("title", title); put("org", org); put("author", author)
        put("exec", execSummary); put("remediation", remediation); put("byVuln", byVuln); put("byHost", byHost); put("inventory", inventory)
        put("minSeverity", minSeverity.name); put("unconfirmed", includeUnconfirmed); put("suppressed", includeSuppressed)
        put("theme", theme)
    }

    companion object {
        fun fromJson(o: JSONObject) = ReportOptions(
            title = o.optString("title").ifBlank { ReportOptions().title }, org = o.optString("org"), author = o.optString("author"),
            execSummary = o.optBoolean("exec", true), remediation = o.optBoolean("remediation", true),
            byVuln = o.optBoolean("byVuln", true), byHost = o.optBoolean("byHost", true), inventory = o.optBoolean("inventory", true),
            minSeverity = runCatching { Severity.valueOf(o.optString("minSeverity")) }.getOrDefault(Severity.LOW),
            includeUnconfirmed = o.optBoolean("unconfirmed", true), includeSuppressed = o.optBoolean("suppressed", false),
            theme = o.optString("theme").ifBlank { Palettes.CLASSIC.id },
        )
    }
}

/** Everything a report needs, computed once and shared by the HTML, PDF and CSV writers. */
class ReportModel(
    val r: ScanRecord,
    val labels: Map<String, String>,
    val o: ReportOptions,
    val generatedAt: Long = System.currentTimeMillis(),
) {
    val palette: Palette = Palettes.REPORT.firstOrNull { it.id == o.theme } ?: Palettes.CLASSIC
    val hosts: List<Host> = r.hosts.sortedBy { it.ipSortKey }
    val groups: List<FindingGroup> = Groups.byPlugin(hosts, o.filter)
    val instances: List<Pair<Host, Finding>> = groups.flatMap { it.items }
    val counts: Map<Severity, Int> = Severity.entries.associateWith { s -> instances.count { it.second.severity == s && it.second.active } }
    val kevCount: Int = groups.count { it.kev && !it.suppressed }
    val exposedHosts: List<Pair<Host, Double>> = hosts.map { it to Groups.hostScore(it) }.filter { it.second > 0 }.sortedByDescending { it.second }
    val rating: String = when {
        counts.getValue(Severity.CRITICAL) > 0 -> "CRITICAL"
        counts.getValue(Severity.HIGH) > 0 -> "HIGH"
        counts.getValue(Severity.MEDIUM) > 0 -> "MEDIUM"
        counts.getValue(Severity.LOW) > 0 -> "LOW"
        else -> "NO SIGNIFICANT FINDINGS"
    }
    val ratingColor: Long = when (rating) {
        "CRITICAL" -> palette.crit; "HIGH" -> palette.high; "MEDIUM" -> palette.med; "LOW" -> palette.low
        else -> palette.ok
    }
    val policy: String = r.policy?.let { Templates.byId(it).name } ?: "Discovery"
    val caseId: String = Fmt.caseId(r.startedAt)
    val networkName: String = r.network.label

    /** The range scanned when it was not the whole network. */
    val range: String? = r.range

    /** What was scanned: the range typed in, or the block of the network the phone was on. */
    val scope: String = r.range ?: r.network.localIp?.let { Subnet.scanned(it, r.network.prefix) } ?: "—"

    /** Header facts: case number, scope and the scan's start and completion times. */
    val facts: List<Pair<String, String>> = listOf(
        "Case" to caseId,
        "Network" to networkName,
        "Subnet" to (r.network.cidr ?: "—"),
    ) + listOfNotNull(r.range?.let { "Range" to it }) + listOf(
        "Scan started" to Fmt.dateTime(r.startedAt),
        "Scan completed" to (r.finishedAt?.let { Fmt.dateTime(it) } ?: "—"),
        "Duration" to Fmt.duration(r.durationMs),
        "Policy" to policy,
        "Devices" to "${hosts.size} found · ${exposedHosts.size} with findings",
        "Report generated" to Fmt.dateTime(generatedAt),
    )

    /** Distinct fixes, ordered by the priority of what they fix. */
    data class Fix(val solution: String, val severity: Severity, val priority: Double, val titles: List<String>, val hosts: Int)

    val fixes: List<Fix> = groups.filter { !it.suppressed && it.severity >= Severity.LOW && it.solution != null }
        .groupBy { it.solution!!.substringBefore(" Some matched").substringBefore(" If this is a distribution") }
        .map { (sol, gs) ->
            Fix(sol, gs.maxOf { it.severity }, gs.maxOf { it.priority }, gs.map { it.title }, gs.flatMap { g -> g.items.map { it.first.key } }.distinct().size)
        }.sortedWith(compareByDescending<Fix> { it.priority }.thenByDescending { it.severity.ordinal })

    /** Name column for CSV ("-" when nothing is known). */
    fun name(h: Host) = h.title(labels.forHost(h)) ?: h.vendor ?: "-"

    /** First line of a device cell: label, hostname, or what it looks like. The IP goes underneath. */
    fun title(h: Host) = h.nameOrKind(labels.forHost(h))

    fun count(h: Host, s: Severity) = h.activeFindings.count { it.severity == s }
}

object Report {
    private val SEV = listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    private val SHORT = mapOf(
        Severity.CRITICAL to "CRIT", Severity.HIGH to "HIGH", Severity.MEDIUM to "MED", Severity.LOW to "LOW", Severity.INFO to "INFO",
    )

    fun fileName(r: ScanRecord, f: ExportFormat) = "shersec_${Fmt.file(r.startedAt)}.${f.ext}"

    /** The report as bytes (the web panel serves these directly). */
    fun render(r: ScanRecord, f: ExportFormat, labels: Map<String, String>, o: ReportOptions): ByteArray = when (f) {
        ExportFormat.JSON -> r.toJson().toString(2).toByteArray()
        // The byte-order mark makes Excel open the file as UTF-8.
        ExportFormat.CSV -> ("\uFEFF" + csv(ReportModel(r, labels, o))).toByteArray()
        ExportFormat.HTML -> html(ReportModel(r, labels, o)).toByteArray()
        ExportFormat.PDF -> ByteArrayOutputStream().also { pdf(ReportModel(r, labels, o), it) }.toByteArray()
    }

    /** Writes [bytes] to the app's export cache (files over a day old are cleared) and returns the file. */
    fun cacheFile(ctx: Context, name: String, bytes: ByteArray): File {
        val dir = File(ctx.cacheDir, "exports").apply { mkdirs() }
        dir.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 86_400_000L }?.forEach { it.delete() }
        return File(dir, name).apply { writeBytes(bytes) }
    }

    /** Opens the share sheet for an exported file. */
    fun shareFile(ctx: Context, file: File, mime: String, subject: String, chooser: String) {
        val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, subject)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        ctx.startActivity(Intent.createChooser(send, chooser).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    /** Writes the report to the app's export cache and returns the file. */
    fun write(ctx: Context, r: ScanRecord, f: ExportFormat, labels: Map<String, String>, o: ReportOptions): File =
        cacheFile(ctx, fileName(r, f), render(r, f, labels, o))

    fun share(ctx: Context, r: ScanRecord, f: ExportFormat, labels: Map<String, String>, o: ReportOptions) =
        shareFile(ctx, write(ctx, r, f, labels, o), f.mime, "${o.title} · ${Fmt.dateTimeShort(r.startedAt)}", "Export report")

    /** The device list (IP, hostname, MAC, vendor, OS, ports...) through the share sheet. */
    fun shareDevices(ctx: Context, r: ScanRecord, f: ListFormat, labels: Map<String, String>, known: Set<String>) =
        shareFile(
            ctx, cacheFile(ctx, DeviceList.fileName(r, f), DeviceList.render(r, f, labels, known)), f.mime,
            "SherSec devices · ${Fmt.dateTimeShort(r.startedAt)}", "Export device list",
        )

    // ================================================================== CSV

    /** Quoted CSV cell; network-supplied text that a spreadsheet would run as a formula is defused. */
    private fun q(s: String?) = DeviceList.cell(s)

    /** One row per finding, in the column order of a Nessus CSV export plus priority, threat data and scan times. */
    fun csv(m: ReportModel): String = buildString {
        val started = Fmt.iso(m.r.startedAt)
        val finished = m.r.finishedAt?.let { Fmt.iso(it) } ?: ""
        appendLine(listOf("Plugin ID", "CVE", "CVSS", "Risk", "Host", "Protocol", "Port", "Name", "Synopsis", "Solution", "See Also",
            "Plugin Output", "Priority", "Known Exploited", "EPSS", "Confirmed", "Family", "Hostname", "MAC", "OS", "Status",
            "Device Type", "Scan Started", "Scan Completed").joinToString(","))
        m.instances.forEach { (h, f) ->
            appendLine(listOf(
                f.pluginId, f.cves.take(40).joinToString(" "), f.cvss?.toString(), f.severity.name.lowercase().replaceFirstChar { it.uppercase() },
                h.ip, "tcp", (f.port ?: 0).toString(), f.title, f.detail, f.solution, f.seeAlso.joinToString(" "), f.evidence,
                f.priority?.toString(), if (f.kev) "yes" else "no", f.epss?.let { "%.4f".format(Locale.US, it) }, if (f.confirmed) "yes" else "version-only",
                f.family, m.name(h), h.mac, h.os, f.suppressed ?: "open", h.type.label, started, finished,
            ).joinToString(",") { q(it) })
        }
    }

    // ================================================================== HTML

    private fun h(s: String?) = (s ?: "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("\"", "&quot;").replace("'", "&#39;")

    private fun pct(e: Double?) = e?.let { "%.1f%%".format(Locale.US, it * 100) } ?: "—"
    private fun one(d: Double) = "%.1f".format(Locale.US, d)

    /** Mixes two ARGB colours, t = 0 gives [a]. */
    private fun blend(a: Long, b: Long, t: Double): Long {
        fun ch(c: Long, s: Int) = ((c shr s) and 0xFF).toDouble()
        fun mix(s: Int) = (ch(a, s) * (1 - t) + ch(b, s) * t).toLong().coerceIn(0, 255) shl s
        return 0xFF000000L or mix(16) or mix(8) or mix(0)
    }

    private const val SANS = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    private const val MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Roboto Mono',monospace"

    private fun css(p: Palette): String {
        val v = StringBuilder()
        fun put(k: String, c: Long) { v.append("--").append(k).append(':').append(Palette.hex(c)).append(';') }
        put("bg", p.bg); put("panel", p.panel); put("line", p.line); put("line2", p.line2); put("dim", p.dim); put("mid", p.mid)
        put("fg", p.fg); put("strong", p.strong); put("accent", p.accent); put("on-accent", p.onAccent)
        put("zebra", blend(p.bg, p.panel, 0.55))
        listOf("crit" to p.crit, "high" to p.high, "med" to p.med, "low" to p.low, "info" to p.info, "ok" to p.ok).forEach { (k, c) ->
            put(k, c); put("on-$k", Palette.textOn(c))
        }
        v.append("--r:").append(if (p.cyber) "0px" else "8px").append(';')
        v.append("--head:").append(if (p.cyber) MONO else SANS).append(';')
        v.append("color-scheme:").append(if (p.dark) "dark" else "light").append(';')
        return ":root{$v}$CSS"
    }

    private val CSS = """
*{box-sizing:border-box}html{background:var(--bg)}
body{margin:0 auto;max-width:1120px;padding:32px 28px 48px;background:var(--bg);color:var(--fg);font:14px/1.55 $SANS;-webkit-print-color-adjust:exact;print-color-adjust:exact}
a{color:var(--accent)}.mono,code{font-family:$MONO;font-size:12.5px}
.small{font-size:12px;color:var(--dim)}.dim{color:var(--dim)}
.hero{background:var(--panel);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:var(--r);padding:22px 24px}
.brand{display:flex;align-items:center;gap:9px;color:var(--accent);font:800 13px/1 var(--head);letter-spacing:.2em;text-transform:uppercase}
.brand small{color:var(--dim);font-weight:600;letter-spacing:.1em;font-size:11px;margin-left:6px}
h1{font:700 26px/1.25 var(--head);color:var(--strong);margin:14px 0 4px}
.meta{color:var(--dim)}
.facts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 24px;margin:18px 0 0}
.facts div{min-width:0}.facts dt{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--dim)}
.facts dd{margin:2px 0 0;color:var(--strong);font-weight:600;overflow-wrap:anywhere}
h2{display:flex;align-items:center;gap:10px;font:700 18px/1.3 var(--head);color:var(--strong);margin:38px 0 12px;padding-bottom:8px;border-bottom:2px solid var(--line)}
h2 svg{color:var(--accent);flex:none}
h3{font-size:15px;color:var(--strong);margin:22px 0 8px}
table{width:100%;border-collapse:collapse;table-layout:fixed;margin:8px 0 4px;font-size:13px}
th,td{padding:7px 9px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line);overflow-wrap:anywhere;word-break:break-word}
thead th{background:var(--panel);color:var(--dim);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;border-bottom:2px solid var(--line2)}
tbody tr:nth-child(even) td{background:var(--zebra)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.kv th{width:190px;background:var(--panel);color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.sev{display:inline-block;width:62px;text-align:center;font-weight:800;font-size:10.5px;letter-spacing:.06em;padding:2px 0;border-radius:4px;white-space:nowrap}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:800;font-size:11px;letter-spacing:.06em;white-space:nowrap}
.CRITICAL{--c:var(--crit);--o:var(--on-crit)}.HIGH{--c:var(--high);--o:var(--on-high)}.MEDIUM{--c:var(--med);--o:var(--on-med)}
.LOW{--c:var(--low);--o:var(--on-low)}.INFO{--c:var(--info);--o:var(--on-info)}.NO{--c:var(--ok);--o:var(--on-ok)}.KEV{--c:var(--accent);--o:var(--on-accent)}
.sev,.pill{background:var(--c);color:var(--o)}
.cards{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;margin:16px 0}
.card{background:var(--panel);border:1px solid var(--line);border-top:4px solid var(--c);border-radius:var(--r);padding:10px 6px;text-align:center}
.card.zero{border-top-color:var(--line2)}.card b{display:block;font-size:26px;line-height:1.2;color:var(--strong)}.card.zero b{color:var(--dim)}
.card span{font-size:10.5px;font-weight:700;letter-spacing:.08em;color:var(--dim)}
.vuln{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:var(--r);padding:14px 16px;margin:14px 0;break-inside:avoid}
.vhead{display:flex;gap:10px;align-items:flex-start}.vhead .sev{margin-top:2px;flex:none}
.vhead b{flex:1;min-width:0;color:var(--strong);font-size:15px}
.tags{display:inline-flex;gap:6px;flex-wrap:wrap;flex:none}
.tag{font-size:10.5px;font-weight:700;letter-spacing:.05em;border:1px solid var(--line2);color:var(--mid);padding:1px 6px;border-radius:4px;white-space:nowrap}
.tag.kev{background:var(--crit);border-color:var(--crit);color:var(--on-crit)}
.label{font-size:11px;font-weight:800;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);margin:14px 0 4px}
.vuln table td,.vuln table th{background:transparent}
.ev{font-family:$MONO;font-size:12px;white-space:pre-wrap}
.dev{display:flex;align-items:flex-start;gap:8px;min-width:0}.dev svg{flex:none;color:var(--accent);margin-top:2px}
.dev div{min-width:0}.dev b{display:block;color:var(--strong);font-weight:600}
.host{border:1px solid var(--line);border-radius:var(--r);padding:12px 14px;margin:12px 0;break-inside:avoid}
.hhead{display:flex;align-items:center;gap:12px}
.ico{width:38px;height:38px;flex:none;border-radius:var(--r);background:var(--bg);border:1px solid var(--line);display:flex;align-items:center;justify-content:center;color:var(--accent)}
.hhead .t{flex:1;min-width:0}.hhead .t b{display:block;color:var(--strong);font-size:15px}
.hhead .r{text-align:right;max-width:45%}
.ports{margin:8px 0 2px}
footer{margin-top:42px;padding-top:12px;border-top:1px solid var(--line);color:var(--dim);font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
@media (max-width:760px){body{padding:18px 14px}.facts{grid-template-columns:repeat(2,minmax(0,1fr))}.cards{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media print{body{max-width:none;padding:0}h2{break-after:avoid}thead{display:table-header-group}tr{break-inside:avoid}a{text-decoration:none}}
@page{margin:14mm}
""".trimIndent()

    private fun cols(vararg w: String) = "<colgroup>" + w.joinToString("") { if (it == "*") "<col>" else "<col style=\"width:$it\">" } + "</colgroup>"

    private fun head(vararg t: String) = "<thead><tr>" + t.joinToString("") {
        if (it.startsWith("#")) "<th class=num>${it.drop(1)}</th>" else "<th>$it</th>"
    } + "</tr></thead>"

    private fun sev(s: Severity) = "<span class=\"sev ${s.name}\">${s.name}</span>"

    private fun device(m: ReportModel, x: Host, size: Int = 18) =
        "<div class=dev>${Glyphs.svg(Glyphs.device(x.type), size)}<div><b>${h(m.title(x))}</b><span class=\"small mono\">${h(x.ip)}</span></div></div>"

    private fun wifiFacts(w: WifiAudit): List<Pair<String, String>> = listOf(
        "Network" to (w.ssid ?: "—"), "Security" to (w.connected?.security ?: "—"),
        "Access points" to w.own.size.toString(), "Networks heard" to w.networks.size.toString(),
    )

    private fun wifiFindings(w: WifiAudit, o: ReportOptions) = w.active.filter { it.severity.ordinal >= o.minSeverity.ordinal }

    private fun section(sb: StringBuilder, title: String, icon: String) = sb.append("<h2>${Glyphs.svg(icon, 20)}${h(title)}</h2>")

    fun html(m: ReportModel): String = buildString {
        val r = m.r; val n = r.network; val o = m.o
        append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
        append("<title>${h(o.title)} · ${h(Fmt.dateTimeShort(r.startedAt))}</title><style>").append(css(m.palette)).append("</style></head><body>")

        append("<header class=hero><div class=brand>${Glyphs.svg(Glyphs.LENS, 20)}SherSec<small>Network vulnerability assessment</small></div>")
        append("<h1>${h(o.title)}</h1>")
        val meta = listOfNotNull(o.org.takeIf { it.isNotBlank() }?.let { h(it) }, o.author.takeIf { it.isNotBlank() }?.let { "Prepared by ${h(it)}" })
        if (meta.isNotEmpty()) append("<div class=meta>${meta.joinToString(" &middot; ")}</div>")
        append("<dl class=facts>")
        m.facts.forEach { (k, v) -> append("<div><dt>${h(k)}</dt><dd>${h(v)}</dd></div>") }
        append("</dl></header>")

        if (o.execSummary) {
            section(this, "Executive summary", Glyphs.SHIELD)
            append("<p>SherSec examined <b>${m.hosts.size}</b> device${if (m.hosts.size != 1) "s" else ""} on <b>${h(m.networkName)}</b>")
            (m.range ?: n.cidr)?.let { append(" (${h(it)})") }
            append(" with the <b>${h(m.policy)}</b> policy. Overall rating: <span class=\"pill ${m.rating.substringBefore(' ')}\">${h(m.rating)}</span></p>")
            append("<div class=cards>")
            SEV.forEach { s ->
                val c = m.counts.getValue(s)
                append("<div class=\"card ${s.name}${if (c == 0) " zero" else ""}\"><b>$c</b><span>${s.name}</span></div>")
            }
            append("<div class=\"card KEV${if (m.kevCount == 0) " zero" else ""}\"><b>${m.kevCount}</b><span>KNOWN EXPLOITED</span></div></div>")
            if (m.kevCount > 0) {
                append("<p class=small>${m.kevCount} issue${if (m.kevCount > 1) "s are" else " is"} on the CISA Known Exploited Vulnerabilities list: fix ${if (m.kevCount > 1) "these" else "it"} first.</p>")
            }
            val top = m.groups.filter { !it.suppressed }.take(10)
            if (top.isNotEmpty()) {
                append("<h3>Top risks</h3><table>${cols("86px", "*", "64px", "72px", "150px")}${head("Severity", "Issue", "#Hosts", "#Priority", "Threat")}<tbody>")
                top.forEach { g ->
                    append("<tr><td>${sev(g.severity)}</td><td>${h(g.title)}</td><td class=num>${g.hostCount}</td><td class=num>${one(g.priority)}</td><td>")
                    if (g.kev) append("<span class=\"tag kev\">CISA KEV</span> ")
                    g.epss?.let { append("<span class=small>EPSS ${pct(it)}</span>") }
                    append("</td></tr>")
                }
                append("</tbody></table>")
            }
            if (m.exposedHosts.isNotEmpty()) {
                append("<h3>Most exposed devices</h3><table>${cols("*", "28%", "70px", "70px", "70px")}${head("Device", "OS", "#Critical", "#High", "#Medium")}<tbody>")
                m.exposedHosts.take(8).forEach { (x, _) ->
                    append("<tr><td>${device(m, x)}</td><td>${h(x.os ?: "—")}</td>")
                    append("<td class=num>${m.count(x, Severity.CRITICAL)}</td><td class=num>${m.count(x, Severity.HIGH)}</td><td class=num>${m.count(x, Severity.MEDIUM)}</td></tr>")
                }
                append("</tbody></table>")
            }
        }

        if (o.remediation && m.fixes.isNotEmpty()) {
            section(this, "Remediation plan", Glyphs.CHECK)
            append("<table>${cols("40px", "86px", "*", "30%", "64px")}${head("#", "Severity", "Action", "Resolves", "#Hosts")}<tbody>")
            m.fixes.take(25).forEachIndexed { i, f ->
                append("<tr><td class=num>${i + 1}</td><td>${sev(f.severity)}</td><td>${h(f.solution)}</td>")
                append("<td class=small>${f.titles.take(3).joinToString("<br>") { h(it) }}${if (f.titles.size > 3) "<br>+${f.titles.size - 3} more" else ""}</td>")
                append("<td class=num>${f.hosts}</td></tr>")
            }
            append("</tbody></table>")
        }

        if (o.byVuln && m.groups.isNotEmpty()) {
            section(this, "Findings by vulnerability", Glyphs.LENS)
            m.groups.forEach { g ->
                append("<div class=\"vuln ${g.severity.name}\"><div class=vhead>${sev(g.severity)}<b>${h(g.title)}</b><span class=tags>")
                if (g.kev) append("<span class=\"tag kev\">CISA KEV</span>")
                if (!g.confirmed) append("<span class=tag>VERSION-ONLY</span>")
                if (g.suppressed) append("<span class=tag>${h(g.items.first().second.suppressed)}</span>")
                append("</span></div><div class=\"small mono\">${h(g.key)} &middot; ${h(g.familyLabel)}")
                g.cvss?.let { append(" &middot; CVSS ${one(it)}") }
                append(" &middot; Priority ${one(g.priority)}")
                g.epss?.let { append(" &middot; EPSS ${pct(it)}") }
                append("</div><p>${h(g.detail)}</p>")
                g.solution?.let { append("<div class=label>Solution</div><p>${h(it)}</p>") }
                if (g.cveDetails.isNotEmpty()) {
                    append("<div class=label>CVEs</div><table>${cols("150px", "64px", "70px", "120px", "*")}${head("CVE", "#CVSS", "#EPSS", "Fixed in", "Summary")}<tbody>")
                    g.cveDetails.take(15).forEach { c ->
                        append("<tr><td class=mono><a href=\"https://nvd.nist.gov/vuln/detail/${h(c.id)}\">${h(c.id)}</a>${if (c.kev) " <span class=\"tag kev\">KEV</span>" else ""}</td>")
                        append("<td class=num>${c.cvss?.let { one(it) } ?: "—"}</td><td class=num>${pct(c.epss)}</td><td class=mono>${h(c.fix ?: "—")}</td><td class=small>${h(c.summary)}</td></tr>")
                    }
                    append("</tbody></table>")
                    if (g.cveDetails.size > 15) append("<div class=small>+${g.cveDetails.size - 15} more CVEs (see the CSV or JSON export).</div>")
                }
                append("<div class=label>Evidence</div><table>${cols("32%", "64px", "*")}${head("Device", "#Port", "What was observed")}<tbody>")
                g.items.forEach { (x, f) ->
                    append("<tr><td>${device(m, x, 16)}</td><td class=num>${f.port ?: "—"}</td><td class=ev>${h(f.evidence ?: "—")}</td></tr>")
                }
                append("</tbody></table>")
                if (g.seeAlso.isNotEmpty()) append("<div class=small>See also: ${g.seeAlso.joinToString(" &middot; ") { "<a href=\"${h(it)}\">${h(it)}</a>" }}</div>")
                append("</div>")
            }
        }

        if (o.byHost) {
            section(this, "Findings by device", Glyphs.COMPUTER)
            m.hosts.sortedByDescending { Groups.hostScore(it) }.forEach { x ->
                val fs = x.findings.filter { o.filter.accepts(x, it) }
                append("<div class=host><div class=hhead><span class=ico>${Glyphs.svg(Glyphs.device(x.type), 20)}</span>")
                append("<div class=t><b>${h(m.title(x))}</b><span class=\"small mono\">${h(x.ip)}${x.mac?.let { " &middot; ${h(it)}" } ?: ""}</span></div>")
                append("<div class=\"small r\">${h(x.type.label)}${x.vendor?.let { " &middot; ${h(it)}" } ?: ""}<br>${h(x.os?.let { o2 -> "OS $o2" + (x.osSource?.let { s -> " ($s)" } ?: "") } ?: "OS unknown")}</div></div>")
                append("<div class=\"small mono ports\">Open ports: ${if (x.openPorts.isEmpty()) "none found" else x.openPorts.joinToString(", ") { "${it.port}/${h(it.service)}" }}")
                x.portStats?.let { append(" &middot; ${h(it.label)}: ${h(it.summary())}") }
                append("</div>")
                if (fs.isEmpty()) append("<p class=small>No findings at the selected severity.</p>")
                else {
                    append("<table>${cols("86px", "*", "64px", "72px")}${head("Severity", "Issue", "#Port", "#Priority")}<tbody>")
                    fs.forEach { f ->
                        append("<tr><td>${sev(f.severity)}</td><td>${h(f.title)}${if (!f.confirmed) " <span class=tag>VERSION-ONLY</span>" else ""}${if (f.kev) " <span class=\"tag kev\">KEV</span>" else ""}</td>")
                        append("<td class=num>${f.port ?: "—"}</td><td class=num>${f.priority?.let { one(it) } ?: "—"}</td></tr>")
                    }
                    append("</tbody></table>")
                }
                append("</div>")
            }
        }

        if (o.inventory) {
            section(this, "Device inventory", Glyphs.GRID)
            append("<table>${cols("*", "24%", "20%", "12%", "18%")}${head("Device", "MAC / vendor", "OS", "Type", "Open ports")}<tbody>")
            m.hosts.forEach { x ->
                append("<tr><td>${device(m, x)}${if (x.isGateway) "<span class=tag>GATEWAY</span>" else ""}</td>")
                append("<td><span class=mono>${h(x.mac ?: "—")}</span><br><span class=small>${h(x.vendor ?: "")}</span></td><td>${h(x.os ?: "—")}</td>")
                append("<td>${h(x.type.label)}</td><td class=mono>${x.openPorts.joinToString(" ") { it.port.toString() }.ifEmpty { "—" }}</td></tr>")
            }
            append("</tbody></table>")
        }

        r.wifi?.let { w ->
            section(this, "Wi-Fi", Glyphs.WIFI)
            append("<table class=kv><tbody>")
            wifiFacts(w).forEach { (k, v) -> append("<tr><th>$k</th><td>${h(v)}</td></tr>") }
            append("</tbody></table>")
            val fs = wifiFindings(w, o)
            if (fs.isEmpty()) append("<p class=small>No Wi-Fi issues at the selected severity.</p>")
            else {
                append("<table>${cols("86px", "*")}${head("Severity", "Issue")}<tbody>")
                fs.forEach { f ->
                    append("<tr><td>${sev(f.severity)}</td><td><b>${h(f.title)}</b><br><span class=small>${h(f.detail)}</span>")
                    f.evidence?.let { append("<br><span class=mono>${h(it)}</span>") }
                    f.solution?.let { append("<br><span class=small>Fix: ${h(it)}</span>") }
                    append("</td></tr>")
                }
                append("</tbody></table>")
            }
            if (w.own.isNotEmpty()) {
                append("<table>${cols("*", "22%", "14%", "26%")}${head("Access point", "Band", "#Signal", "Security")}<tbody>")
                w.own.forEach { a ->
                    append("<tr><td><span class=mono>${h(a.bssid.uppercase())}</span>${if (a.connected) " <span class=tag>CONNECTED</span>" else ""}<br><span class=small>${h(a.vendor ?: "")}</span></td>")
                    append("<td>${h(listOf(a.band, a.standard.orEmpty()).filter { it.isNotEmpty() }.joinToString(" · "))}</td><td class=num>${a.rssi} dBm</td>")
                    append("<td>${h(a.security)}${if (a.wps) " <span class=tag>WPS</span>" else ""}</td></tr>")
                }
                append("</tbody></table>")
            }
        }

        section(this, "Scope and method", Glyphs.SLIDERS)
        append("<table class=kv><tbody>")
        listOf(
            "Network" to m.networkName, "Subnet" to (n.cidr ?: "—"), "Range scanned" to m.scope, "Gateway" to (n.gateway ?: "—"),
            "Mode" to (n.mode?.let { "$it (the scanning phone is the router)" } ?: "Wi-Fi / LAN client"),
            "Policy" to m.policy,
            "Scan started" to Fmt.dateTime(r.startedAt), "Scan completed" to (r.finishedAt?.let { Fmt.dateTime(it) } ?: "—"),
            "Duration" to Fmt.duration(r.durationMs),
            "Rules" to (r.rulesVersion ?: "—"),
            "Evaluated" to Fmt.dateTime(r.evaluatedAt ?: r.startedAt),
            "Filter" to "Severity ${o.minSeverity.name} and above" + if (!o.includeUnconfirmed) ", confirmed only" else "",
        ).forEach { (k, v) -> append("<tr><th>$k</th><td>${h(v)}</td></tr>") }
        append("</tbody></table><p class=small>Checks are non-intrusive: TCP connect scans, service banners, protocol handshakes (SSH, TLS, SMB, RDP, VNC) and read-only HTTP requests; credentialed checks run read-only commands. CVE matches use the version a service reports, so distribution packages with backported fixes can show as VERSION-ONLY until confirmed. CVE data: NVD; exploitation data: CISA KEV and FIRST EPSS.</p>")
        append("<footer><span>Generated by SherSec ${h(BuildConfig.VERSION_NAME)} &middot; Case ${h(m.caseId)}</span><span>${h(Fmt.dateTime(m.generatedAt))}</span></footer>")
        append("</body></html>")
    }

    // ================================================================== PDF

    private val PATHS = ConcurrentHashMap<String, Path>()

    private fun androidPath(d: String): Path = PATHS.getOrPut(d) { PathParser().parsePathString(d).toPath().asAndroidPath() }

    private class Col(val title: String, val w: Float, val right: Boolean = false)

    private class Cell(
        val text: String = "",
        val font: Paint? = null,
        val sev: Severity? = null,
        val icon: String? = null,
        val sub: String? = null,
    )

    /** Lays out pages top-down. Run twice: the first pass counts pages for "page X of Y". */
    private class PdfWriter(val m: ReportModel, val total: Int?) {
        val p = m.palette
        val doc = PdfDocument()
        val pw = 595f; val ph = 842f; val mg = 36f; val cw = pw - 2 * mg
        val bottom = ph - mg - 18f
        var page: PdfDocument.Page? = null
        var pages = 0
        var y = 0f
        val cv: Canvas get() = page!!.canvas

        val sans: Typeface = Typeface.SANS_SERIF
        val bold: Typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        fun font(size: Float, color: Long, tf: Typeface = sans, spacing: Float = 0f) =
            Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = size; this.color = color.toInt(); typeface = tf; letterSpacing = spacing }

        val body = font(8.4f, p.fg)
        val bodyB = font(8.4f, p.strong, bold)
        val small = font(7.2f, p.dim)
        val mono = font(7.4f, p.fg, Typeface.MONOSPACE)
        val monoSmall = font(6.9f, p.dim, Typeface.MONOSPACE)
        val h1 = font(19f, p.strong, bold)
        val h2 = font(12.5f, p.strong, bold)
        val h3 = font(9.6f, p.strong, bold)
        val label = font(6.4f, p.dim, bold, 0.08f)
        val brand = font(9.5f, p.accent, bold, 0.2f)
        val badgeFont = font(6.1f, 0, bold, 0.06f)
        val big = font(16f, p.strong, bold)
        val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
        val rule = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 0.6f; color = p.line.toInt() }
        val rule2 = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 1f; color = p.line2.toInt() }
        val zebra = blend(p.bg, p.panel, 0.55)
        val radius = if (p.cyber) 0f else 4f

        fun lh(f: Paint) = f.textSize * 1.36f

        fun rect(l: Float, t: Float, r: Float, b: Float, color: Long, rad: Float = 0f) {
            fill.color = color.toInt()
            if (rad > 0f) cv.drawRoundRect(RectF(l, t, r, b), rad, rad, fill) else cv.drawRect(l, t, r, b, fill)
        }

        fun outline(l: Float, t: Float, r: Float, b: Float, rad: Float = radius) {
            if (rad > 0f) cv.drawRoundRect(RectF(l, t, r, b), rad, rad, rule) else cv.drawRect(l, t, r, b, rule)
        }

        /** A box with a coloured band across its top edge. */
        fun bandBox(l: Float, t: Float, r: Float, b: Float, band: Long, bandH: Float = 3f) {
            rect(l, t, r, b, p.panel, radius)
            cv.save()
            if (radius > 0f) cv.clipPath(Path().apply { addRoundRect(RectF(l, t, r, b), radius, radius, Path.Direction.CW) })
            rect(l, t, r, t + bandH, band)
            cv.restore()
            outline(l, t, r, b)
        }

        fun glyph(d: String, x: Float, top: Float, size: Float, color: Long) {
            val gp = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE; strokeWidth = 1.8f; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
                this.color = color.toInt()
            }
            cv.save(); cv.translate(x, top); cv.scale(size / 24f, size / 24f); cv.drawPath(androidPath(d), gp); cv.restore()
        }

        fun ellipsize(s: String, f: Paint, w: Float): String {
            if (f.measureText(s) <= w) return s
            var k = s.length
            while (k > 0 && f.measureText(s, 0, k) + f.measureText("…") > w) k--
            return s.substring(0, k).trimEnd() + "…"
        }

        fun wrap(text: String, f: Paint, width: Float): List<String> {
            val lines = ArrayList<String>()
            text.replace('\t', ' ').replace("\r", "").split('\n').forEach { para ->
                var cur = ""
                para.split(' ').forEach { word ->
                    val t = if (cur.isEmpty()) word else "$cur $word"
                    if (f.measureText(t) <= width) cur = t
                    else {
                        if (cur.isNotEmpty()) lines += cur
                        var wd = word
                        while (f.measureText(wd) > width && wd.length > 1) {
                            var k = wd.length
                            while (k > 1 && f.measureText(wd, 0, k) > width) k--
                            lines += wd.substring(0, k); wd = wd.substring(k)
                        }
                        cur = wd
                    }
                }
                lines += cur
            }
            return lines
        }

        fun newPage() {
            page?.let { doc.finishPage(it) }
            pages++
            page = doc.startPage(PdfDocument.PageInfo.Builder(pw.toInt(), ph.toInt(), pages).create())
            if (p.bg != 0xFFFFFFFFL) rect(0f, 0f, pw, ph, p.bg)
            val fy = ph - mg + 4f
            cv.drawLine(mg, fy - 10f, pw - mg, fy - 10f, rule)
            cv.drawText(ellipsize("SherSec  ·  Case ${m.caseId}  ·  ${m.o.title}", small, cw * 0.4f), mg, fy, small)
            val pg = if (total != null) "Page $pages of $total" else "Page $pages"
            cv.drawText(pg, pw - mg - small.measureText(pg), fy, small)
            if (m.o.org.isNotBlank()) cv.drawText("CONFIDENTIAL", (pw - label.measureText("CONFIDENTIAL")) / 2, fy, label)
            y = mg
            if (pages > 1) {
                glyph(Glyphs.LENS, mg, mg - 4f, 10f, p.accent)
                cv.drawText("SHERSEC", mg + 14f, mg + 4f, label.let { Paint(it).apply { color = p.accent.toInt() } })
                val t = ellipsize(listOf(m.o.org, m.o.title).filter { it.isNotBlank() }.joinToString("  ·  "), small, cw - 90f)
                cv.drawText(t, pw - mg - small.measureText(t), mg + 4f, small)
                cv.drawLine(mg, mg + 10f, pw - mg, mg + 10f, rule)
                y = mg + 22f
            }
        }

        fun need(hh: Float) { if (page == null || y + hh > bottom) newPage() }

        fun para(text: String, f: Paint = body, indent: Float = 0f, after: Float = 3f, maxLines: Int = 400) {
            val all = wrap(text, f, cw - indent)
            val lines = if (all.size > maxLines) all.take(maxLines - 1) + "…" else all
            val l = lh(f)
            lines.forEach { s -> need(l); cv.drawText(s, mg + indent, y + f.textSize, f); y += l }
            y += after
        }

        fun caption(t: String, indent: Float = 0f) {
            need(14f + lh(body) * 2)
            y += 4f
            cv.drawText(t.uppercase(), mg + indent, y + label.textSize, label)
            y += lh(label) + 2f
        }

        fun heading(t: String, icon: String) {
            need(64f)
            y += 12f
            glyph(icon, mg, y, 14f, p.accent)
            cv.drawText(t, mg + 20f, y + 11.5f, h2)
            y += 19f
            rect(mg, y, mg + 26f, y + 2f, p.accent)
            cv.drawLine(mg + 28f, y + 1f, pw - mg, y + 1f, rule)
            y += 10f
        }

        fun subheading(t: String) {
            need(40f)
            y += 6f
            cv.drawText(t, mg, y + h3.textSize, h3)
            y += lh(h3) + 2f
        }

        fun badge(s: Severity, x: Float, top: Float, w: Float = 34f) {
            val c = p.sev(s)
            rect(x, top, x + w, top + 10.5f, c, if (p.cyber) 0f else 2.5f)
            badgeFont.color = Palette.textOn(c).toInt()
            val t = SHORT.getValue(s)
            cv.drawText(t, x + (w - badgeFont.measureText(t)) / 2, top + 7.6f, badgeFont)
        }

        fun table(cols: List<Col>, rows: List<List<Cell>>, indent: Float = 0f) {
            if (rows.isEmpty()) return
            val x0 = mg + indent
            val width = cw - indent
            val sum = cols.sumOf { it.w.toDouble() }.toFloat()
            val widths = cols.map { it.w / sum * width }
            val padX = 5f; val padY = 4.5f; val headH = 15f
            val maxRowH = bottom - (mg + 22f) - headH - 4f

            class Laid(val main: List<List<String>>, val sub: List<List<String>>, val h: Float)

            fun lay(row: List<Cell>): Laid {
                val mains = ArrayList<List<String>>(); val subs = ArrayList<List<String>>()
                var hh = 0f
                row.forEachIndexed { i, c ->
                    val inner = widths[i] - 2 * padX - (if (c.icon != null) 15f else 0f)
                    val f = c.font ?: body
                    var main = if (c.text.isEmpty()) emptyList() else wrap(c.text, f, inner)
                    val sub = c.sub?.let { wrap(it, monoSmall, inner) } ?: emptyList()
                    val fit = ((maxRowH - 2 * padY - sub.size * lh(monoSmall)) / lh(f)).toInt().coerceAtLeast(1)
                    if (main.size > fit) main = main.take(fit - 1) + "…"
                    mains += main; subs += sub
                    val ch = maxOf(
                        main.size * lh(f) + sub.size * lh(monoSmall),
                        if (c.sev != null) 11f else 0f,
                        if (c.icon != null) 12f else 0f,
                    )
                    hh = maxOf(hh, ch)
                }
                return Laid(mains, subs, hh + 2 * padY)
            }

            fun header() {
                rect(x0, y, x0 + width, y + headH, p.panel)
                var x = x0
                cols.forEachIndexed { i, c ->
                    val t = ellipsize(c.title.uppercase(), label, widths[i] - 2 * padX)
                    val tx = if (c.right) x + widths[i] - padX - label.measureText(t) else x + padX
                    cv.drawText(t, tx, y + 9.8f, label)
                    x += widths[i]
                }
                cv.drawLine(x0, y + headH, x0 + width, y + headH, rule2)
                y += headH
            }

            val laid = rows.map { lay(it) }
            need(headH + laid.first().h)
            header()
            laid.forEachIndexed { ri, l ->
                if (y + l.h > bottom) { newPage(); header() }
                if (ri % 2 == 1) rect(x0, y, x0 + width, y + l.h, zebra)
                var x = x0
                cols.forEachIndexed { i, col ->
                    val c = rows[ri][i]
                    val f = c.font ?: body
                    var tx = x + padX
                    var ty = y + padY
                    c.sev?.let { badge(it, tx, ty) }
                    if (c.icon != null) { glyph(c.icon, tx, ty, 11f, p.accent); tx += 15f }
                    l.main[i].forEach { s ->
                        val dx = if (col.right) x + widths[i] - padX - f.measureText(s) else tx
                        cv.drawText(s, dx, ty + f.textSize, f); ty += lh(f)
                    }
                    l.sub[i].forEach { s ->
                        val dx = if (col.right) x + widths[i] - padX - monoSmall.measureText(s) else tx
                        cv.drawText(s, dx, ty + monoSmall.textSize, monoSmall); ty += lh(monoSmall)
                    }
                    x += widths[i]
                }
                cv.drawLine(x0, y + l.h, x0 + width, y + l.h, rule)
                y += l.h
            }
            y += 8f
        }

        fun deviceCell(x: Host) = Cell(m.title(x), bodyB, icon = Glyphs.device(x.type), sub = x.ip)

        fun cover() {
            newPage()
            val o = m.o
            val inner = cw - 28f
            val titleLines = wrap(o.title, h1, inner)
            val meta = listOfNotNull(o.org.takeIf { it.isNotBlank() }, o.author.takeIf { it.isNotBlank() }?.let { "Prepared by $it" }).joinToString("  ·  ")
            val gridCols = 3
            val gridRows = (m.facts.size + gridCols - 1) / gridCols
            val boxH = 18f + 18f + titleLines.size * lh(h1) + (if (meta.isNotEmpty()) 13f else 0f) + 10f + gridRows * 27f + 8f
            bandBox(mg, y, pw - mg, y + boxH, p.accent, 4f)
            var ty = y + 16f
            glyph(Glyphs.LENS, mg + 14f, ty - 2f, 13f, p.accent)
            cv.drawText("SHERSEC", mg + 32f, ty + 8.5f, brand)
            cv.drawText("NETWORK VULNERABILITY ASSESSMENT", mg + 40f + brand.measureText("SHERSEC"), ty + 8.5f, label)
            ty += 20f
            titleLines.forEach { cv.drawText(it, mg + 14f, ty + h1.textSize, h1); ty += lh(h1) }
            if (meta.isNotEmpty()) { cv.drawText(ellipsize(meta, small, inner), mg + 14f, ty + small.textSize, small); ty += 13f }
            ty += 10f
            val colW = inner / gridCols
            m.facts.forEachIndexed { i, (k, v) ->
                val cx = mg + 14f + (i % gridCols) * colW
                val cy = ty + (i / gridCols) * 27f
                cv.drawText(k.uppercase(), cx, cy + 7f, label)
                cv.drawText(ellipsize(v, bodyB, colW - 10f), cx, cy + 19f, bodyB)
            }
            y += boxH + 6f
        }

        fun cards() {
            val items = SEV.map { Triple(it.name, m.counts.getValue(it), p.sev(it)) } + Triple("KNOWN EXPLOITED", m.kevCount, p.accent)
            val gap = 6f
            val w = (cw - gap * (items.size - 1)) / items.size
            val hh = 42f
            need(hh + 8f)
            items.forEachIndexed { i, (name, v, c) ->
                val x = mg + i * (w + gap)
                bandBox(x, y, x + w, y + hh, if (v > 0) c else p.line2)
                big.color = (if (v > 0) p.strong else p.dim).toInt()
                val num = "$v"
                cv.drawText(num, x + (w - big.measureText(num)) / 2, y + 24f, big)
                val t = ellipsize(name, label, w - 6f)
                cv.drawText(t, x + (w - label.measureText(t)) / 2, y + 35f, label)
            }
            y += hh + 10f
        }

        fun ratingLine() {
            need(18f)
            val t = m.rating
            val tw = badgeFont.measureText(t) + 14f
            cv.drawText("Overall rating", mg, y + 9f, bodyB)
            val x = mg + bodyB.measureText("Overall rating") + 8f
            rect(x, y + 1f, x + tw, y + 12f, m.ratingColor, if (p.cyber) 0f else 5.5f)
            badgeFont.color = Palette.textOn(m.ratingColor).toInt()
            cv.drawText(t, x + 7f, y + 9f, badgeFont)
            y += 18f
        }

        fun render() {
            val o = m.o; val r = m.r
            cover()

            if (o.execSummary) {
                heading("Executive summary", Glyphs.SHIELD)
                cards()
                ratingLine()
                para("SherSec examined ${m.hosts.size} device${if (m.hosts.size != 1) "s" else ""} on ${m.networkName}" +
                    ((r.range ?: r.network.cidr)?.let { " ($it)" } ?: "") + " with the ${m.policy} policy. ${m.exposedHosts.size} of ${m.hosts.size} " +
                    "devices have findings at ${o.minSeverity.name} or above." +
                    if (m.kevCount > 0) " ${m.kevCount} issue(s) are on the CISA Known Exploited Vulnerabilities list and should be fixed first." else "")
                val top = m.groups.filter { !it.suppressed }.take(10)
                if (top.isNotEmpty()) {
                    subheading("Top risks")
                    table(
                        listOf(Col("Severity", 0.9f), Col("Issue", 4.4f), Col("Hosts", 0.75f, true), Col("Priority", 0.85f, true), Col("Threat", 1.5f)),
                        top.map { g ->
                            listOf(Cell(sev = g.severity), Cell(g.title), Cell("${g.hostCount}"), Cell(one(g.priority)),
                                Cell(listOfNotNull(if (g.kev) "CISA KEV" else null, g.epss?.let { "EPSS ${pct(it)}" }).joinToString(" · ").ifEmpty { "—" }, small))
                        },
                    )
                }
                if (m.exposedHosts.isNotEmpty()) {
                    subheading("Most exposed devices")
                    table(
                        listOf(Col("Device", 3.2f), Col("OS", 2.4f), Col("Critical", 0.8f, true), Col("High", 0.7f, true), Col("Medium", 0.8f, true)),
                        m.exposedHosts.take(8).map { (x, _) ->
                            listOf(deviceCell(x), Cell(x.os ?: "—"), Cell("${m.count(x, Severity.CRITICAL)}"),
                                Cell("${m.count(x, Severity.HIGH)}"), Cell("${m.count(x, Severity.MEDIUM)}"))
                        },
                    )
                }
            }

            if (o.remediation && m.fixes.isNotEmpty()) {
                heading("Remediation plan", Glyphs.CHECK)
                table(
                    listOf(Col("#", 0.35f, true), Col("Severity", 0.9f), Col("Action", 4.3f), Col("Resolves", 2.4f), Col("Hosts", 0.7f, true)),
                    m.fixes.take(25).mapIndexed { i, f ->
                        listOf(Cell("${i + 1}"), Cell(sev = f.severity), Cell(f.solution),
                            Cell(f.titles.take(3).joinToString("\n") + if (f.titles.size > 3) "\n+${f.titles.size - 3} more" else "", small),
                            Cell("${f.hosts}"))
                    },
                )
            }

            if (o.byVuln && m.groups.isNotEmpty()) {
                heading("Findings by vulnerability", Glyphs.LENS)
                m.groups.forEachIndexed { gi, g ->
                    if (gi > 0) { need(20f); cv.drawLine(mg, y + 2f, pw - mg, y + 2f, rule); y += 10f }
                    val tags = listOfNotNull(if (g.kev) "[CISA KEV]" else null, if (!g.confirmed) "[VERSION-ONLY]" else null,
                        if (g.suppressed) "[${g.items.first().second.suppressed}]" else null).joinToString(" ")
                    val tl = wrap(g.title + if (tags.isNotEmpty()) "  $tags" else "", h3, cw - 42f)
                    need(tl.size * lh(h3) + 60f)
                    badge(g.severity, mg, y + 0.5f)
                    tl.forEach { cv.drawText(it, mg + 42f, y + h3.textSize, h3); y += lh(h3) }
                    para(listOfNotNull(g.key, g.familyLabel, g.cvss?.let { "CVSS ${one(it)}" }, "Priority ${one(g.priority)}",
                        g.epss?.let { "EPSS ${pct(it)}" }).joinToString("  ·  "), monoSmall, 42f, 4f)
                    para(g.detail, body, 42f, 2f, 40)
                    g.solution?.let { caption("Solution", 42f); para(it, body, 42f, 2f, 30) }
                    if (g.cveDetails.isNotEmpty()) {
                        caption("CVEs", 42f)
                        table(
                            listOf(Col("CVE", 1.45f), Col("CVSS", 0.55f, true), Col("EPSS", 0.65f, true), Col("Fixed in", 1.0f), Col("Summary", 3.6f)),
                            g.cveDetails.take(10).map { c ->
                                listOf(Cell(c.id + if (c.kev) "  KEV" else "", mono), Cell(c.cvss?.let { one(it) } ?: "—"), Cell(pct(c.epss)),
                                    Cell(c.fix ?: "—", mono), Cell(c.summary ?: "", small))
                            },
                            42f,
                        )
                        if (g.cveDetails.size > 10) para("+${g.cveDetails.size - 10} more CVEs in the CSV and JSON exports.", small, 42f)
                    }
                    caption("Evidence", 42f)
                    table(
                        listOf(Col("Device", 2.1f), Col("Port", 0.55f, true), Col("What was observed", 4.4f)),
                        g.items.map { (x, f) -> listOf(deviceCell(x), Cell(f.port?.toString() ?: "—"), Cell((f.evidence ?: "—").take(700), mono)) },
                        42f,
                    )
                }
            }

            if (o.byHost) {
                heading("Findings by device", Glyphs.COMPUTER)
                m.hosts.sortedByDescending { Groups.hostScore(it) }.forEach { x ->
                    val fs = x.findings.filter { o.filter.accepts(x, it) }
                    need(70f)
                    val top = y
                    rect(mg, top, pw - mg, top + 28f, p.panel, radius)
                    outline(mg, top, pw - mg, top + 28f)
                    glyph(Glyphs.device(x.type), mg + 7f, top + 7f, 14f, p.accent)
                    cv.drawText(ellipsize(m.title(x), bodyB, cw * 0.5f), mg + 28f, top + 12f, bodyB)
                    cv.drawText(ellipsize(x.ip + (x.mac?.let { "  ·  $it" } ?: ""), monoSmall, cw * 0.5f), mg + 28f, top + 22f, monoSmall)
                    val r1 = ellipsize(x.type.label + (x.vendor?.let { "  ·  $it" } ?: ""), small, cw * 0.42f)
                    val r2 = ellipsize(x.os?.let { "OS $it" } ?: "OS unknown", small, cw * 0.42f)
                    cv.drawText(r1, pw - mg - 8f - small.measureText(r1), top + 12f, small)
                    cv.drawText(r2, pw - mg - 8f - small.measureText(r2), top + 22f, small)
                    y = top + 33f
                    para("Open ports  " + if (x.openPorts.isEmpty()) "none found" else x.openPorts.joinToString("  ") { "${it.port}/${it.service}" }, mono, 0f, 3f, 6)
                    if (fs.isEmpty()) para("No findings at the selected severity.", small, 0f, 8f)
                    else table(
                        listOf(Col("Severity", 0.9f), Col("Issue", 5f), Col("Port", 0.6f, true), Col("Priority", 0.8f, true)),
                        fs.map { f ->
                            listOf(Cell(sev = f.severity), Cell(f.title + (if (!f.confirmed) "  [version-only]" else "") + (if (f.kev) "  [KEV]" else "")),
                                Cell(f.port?.toString() ?: "—"), Cell(f.priority?.let { one(it) } ?: "—"))
                        },
                    )
                }
            }

            if (o.inventory) {
                heading("Device inventory", Glyphs.GRID)
                table(
                    listOf(Col("Device", 2.6f), Col("MAC / vendor", 2.1f), Col("OS", 1.8f), Col("Type", 1.05f), Col("Open ports", 1.6f)),
                    m.hosts.map { x ->
                        listOf(
                            Cell(m.title(x) + if (x.isGateway) "  (gateway)" else "", bodyB, icon = Glyphs.device(x.type), sub = x.ip),
                            Cell(x.mac ?: "—", mono, sub = x.vendor),
                            Cell(x.os ?: "—"), Cell(x.type.label),
                            Cell(x.openPorts.joinToString(" ") { it.port.toString() }.ifEmpty { "—" }, mono),
                        )
                    },
                )
            }

            r.wifi?.let { w ->
                heading("Wi-Fi", Glyphs.WIFI)
                para(wifiFacts(w).joinToString("  ·  ") { (k, v) -> "$k: $v" }, body, after = 6f)
                val fs = wifiFindings(w, o)
                // table() needs at least one row.
                if (fs.isEmpty()) para("No Wi-Fi issues at the selected severity.", small)
                else table(listOf(Col("Severity", 0.75f), Col("Issue", 4.75f)), fs.map { f ->
                    listOf(Cell(sev = f.severity), Cell(f.title, bodyB, sub = listOfNotNull(f.evidence, f.solution?.let { "Fix: $it" }).joinToString("  ·  ")))
                })
                if (w.own.isNotEmpty()) {
                    y += 6f
                    table(listOf(Col("Access point", 2.2f), Col("Band", 1.3f), Col("Signal", 0.8f, right = true), Col("Security", 1.7f)), w.own.map { a ->
                        listOf(Cell(a.bssid.uppercase() + if (a.connected) "  (connected)" else "", mono, sub = a.vendor),
                            Cell(listOf(a.band, a.standard.orEmpty()).filter { it.isNotEmpty() }.joinToString(" · ")),
                            Cell("${a.rssi} dBm"), Cell(a.security + if (a.wps) " · WPS" else ""))
                    })
                }
            }

            heading("Scope and method", Glyphs.SLIDERS)
            val n = r.network
            table(
                listOf(Col("Item", 1.3f), Col("Value", 4.2f)),
                listOf(
                    "Network" to m.networkName, "Subnet" to (n.cidr ?: "—"), "Range scanned" to m.scope, "Gateway" to (n.gateway ?: "—"),
                    "Mode" to (n.mode?.let { "$it (the scanning phone is the router)" } ?: "Wi-Fi / LAN client"),
                    "Policy" to m.policy,
                    "Scan started" to Fmt.dateTime(r.startedAt), "Scan completed" to (r.finishedAt?.let { Fmt.dateTime(it) } ?: "—"),
                    "Duration" to Fmt.duration(r.durationMs), "Rules" to (r.rulesVersion ?: "—"),
                    "Filter" to "Severity ${o.minSeverity.name} and above" + if (!o.includeUnconfirmed) ", confirmed only" else "",
                ).map { (k, v) -> listOf(Cell(k, bodyB), Cell(v)) },
            )
            para("Checks are non-intrusive: TCP connect scans, service banners, protocol handshakes (SSH, TLS, SMB, RDP, VNC) and read-only HTTP requests; " +
                "credentialed checks run read-only commands. CVE matches use the version a service reports, so distribution packages with backported " +
                "fixes can appear as version-only. Data: NVD, CISA KEV, FIRST EPSS. Generated by SherSec ${BuildConfig.VERSION_NAME}.", small)
            page?.let { doc.finishPage(it) }
            page = null
        }
    }

    fun pdf(m: ReportModel, out: OutputStream) {
        val dry = PdfWriter(m, null)
        dry.render()
        val total = dry.pages
        dry.doc.close()
        val w = PdfWriter(m, total)
        w.render()
        w.doc.writeTo(out)
        w.doc.close()
    }
}
