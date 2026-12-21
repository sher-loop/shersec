package com.infrascan.vuln

import android.content.Context
import com.infrascan.net.CveRef
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.sameDevices
import org.json.JSONArray
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.CRC32
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Fixes a Linux distribution backported without changing the upstream version, keyed on the
 * package revision in the SSH banner. Only for high-profile CVEs with published advisories.
 */
object Backports {
    private data class Fix(val cve: String, val regex: Regex, val fixedAt: Int)

    private val FIXES = listOf(
        // regreSSHion: USN-6859-1 (Ubuntu) and DSA-5724-1 (Debian)
        Fix("CVE-2024-6387", Regex("OpenSSH_8\\.9p1 Ubuntu-3ubuntu0\\.(\\d+)"), 10),
        Fix("CVE-2024-6387", Regex("OpenSSH_9\\.3p1 Ubuntu-1ubuntu3\\.(\\d+)"), 6),
        Fix("CVE-2024-6387", Regex("OpenSSH_9\\.6p1 Ubuntu-3ubuntu13\\.(\\d+)"), 3),
        Fix("CVE-2024-6387", Regex("OpenSSH_9\\.2p1 Debian-2\\+deb12u(\\d+)"), 3),
    )

    fun fixed(cve: String, source: String): Boolean = FIXES.any { f ->
        f.cve == cve && (f.regex.find(source)?.groupValues?.get(1)?.toIntOrNull()?.let { it >= f.fixedAt } ?: false)
    }
}

/**
 * The vulnerability engine. Findings are a pure function of what a scan recorded (ports, banners,
 * facts) plus the CVE database, the plugin set, the scan template and user rules, so saved scans
 * can be re-evaluated whenever any of those change ("live results").
 */
object Vuln {
    @Volatile var db: CveDb = CveDb.EMPTY
        private set
    @Volatile var rules: List<UserRule> = emptyList()
        private set
    @Volatile private var rulesRev: Long = 0
    private var loaded = false

    /** Changes whenever evaluation could give different results. */
    val revision: String get() = "${db.revision}|p${Plugins.VERSION}|r$rulesRev"

    private const val MAX_CVES = 80

    fun ensureLoaded(ctx: Context) = synchronized(this) { if (!loaded) { load(ctx); loaded = true } }

    fun reload(ctx: Context) = synchronized(this) { load(ctx); loaded = true }

    fun updateFile(ctx: Context) = File(ctx.filesDir, "vulndb/update.json")
    private fun rulesFile(ctx: Context) = File(ctx.filesDir, "rules.json")

    private fun load(ctx: Context) {
        val base = runCatching { ctx.assets.open("vulndb.json").bufferedReader().use { CveDb.parse(it.readText()) } }.getOrDefault(CveDb.EMPTY)
        val upd = updateFile(ctx).takeIf { it.exists() }?.let { f -> runCatching { CveDb.parse(f.readText()) }.getOrNull() }
        db = upd?.let { base.overlay(it) } ?: base
        setRules(runCatching { UserRule.listFromJson(JSONArray(rulesFile(ctx).readText())) }.getOrDefault(emptyList()))
    }

    /** For tests and the updater. */
    fun setDb(d: CveDb) { db = d }

    fun setRules(r: List<UserRule>) {
        rules = r
        rulesRev = CRC32().apply { update(UserRule.listToJson(r).toString().toByteArray()) }.value
    }

    fun saveRules(ctx: Context, r: List<UserRule>) {
        rulesFile(ctx).writeText(UserRule.listToJson(r).toString())
        setRules(r)
    }

    // ------------------------------------------------------------------ products

    /** Software versions seen on the host's ports, in UPnP headers and in safe-check facts. */
    fun productsOf(h: Host): List<Seen> {
        val out = ArrayList<Seen>()
        h.openPorts.forEach { p ->
            val text = listOfNotNull(p.banner, h.facts["ver.${p.port}"]).joinToString(" | ")
            Products.detect(text).forEach { out += Seen(p.port, it, text) }
        }
        h.extra["UPnP server"]?.let { s -> Products.detect(s).forEach { out += Seen(null, it, "UPnP SERVER: $s") } }
        // One entry per product version; prefer the one tied to a TCP port.
        return out.sortedBy { if (it.port == null) 1 else 0 }.distinctBy { "${it.product.id}|${it.product.version}|${it.port ?: "u"}" }
            .let { l -> l.filter { s -> s.port != null || l.none { o -> o.port != null && o.product.id == s.product.id && o.product.version == s.product.version } } }
    }

    // ------------------------------------------------------------------ evaluation

    fun evaluate(h: Host, t: ScanTemplate = Templates.BASIC, now: Long = System.currentTimeMillis()): List<Finding> {
        if (h.isSelf) return emptyList()
        val products = productsOf(h)
        val ctx = Ctx(h, products, now)
        val raw = ArrayList<Finding>()
        // A host audited with credentials shows its local findings under any full template.
        val families = if (!t.exposure && h.facts["cred.status"] == "ok") t.families + Family.LOCAL else t.families
        for (p in Plugins.ALL) {
            if (p.family !in families) continue
            runCatching { p.check(ctx) }.getOrDefault(emptyList()).forEach { raw += pluginFinding(p, it) }
        }
        if (Family.SOFTWARE in t.families) products.forEach { s -> cveFinding(s, t)?.let { raw += it } }
        return raw.filter { t.keeps(it.pluginId, it.cves, it.kev) }
            .distinctBy { it.pluginId + "|" + it.port }
            .map { applyRules(it, h, now) }
            .sortedWith(compareBy<Finding> { !it.active }.thenByDescending { it.severity.ordinal }.thenByDescending { it.priority ?: 0.0 })
    }

    private fun pluginFinding(p: Plugin, hit: Hit): Finding {
        val sev = hit.severity ?: p.severity
        val cvss = hit.cvss ?: p.cvss
        val kev = p.cves.any { db.kev(it) != null }
        val epss = p.cves.mapNotNull { db.epss(it) }.maxOrNull()
        return Finding(
            severity = sev, title = hit.title ?: p.title,
            detail = listOfNotNull(p.synopsis, hit.detail).joinToString(" "),
            port = hit.port, pluginId = p.id + (hit.idSuffix?.let { "-$it" } ?: ""), family = p.family.name,
            cvss = cvss, cves = p.cves, kev = kev, epss = epss,
            priority = priority(cvss, sev, kev, epss, p.exploitability, hit.confirmed),
            solution = hit.solution ?: p.solution, seeAlso = p.seeAlso, evidence = hit.evidence, confirmed = hit.confirmed,
            cveDetails = p.cves.map { id -> CveRef(id, db.info(id)?.cvss, db.kev(id) != null, db.epss(id), db.info(id)?.summary) },
        )
    }

    private fun cveFinding(s: Seen, t: ScanTemplate): Finding? {
        val pr = s.product
        val key = pr.key ?: return null
        var ms = db.match(key, pr.version).filterNot { Backports.fixed(it.info.id, s.source) }
        if (t.kevOnly) ms = ms.filter { it.kev != null }
        if (t.focusCves.isNotEmpty()) ms = ms.filter { it.info.id in t.focusCves }
        if (ms.isEmpty()) return null
        val confirmed = !pr.distro
        ms = ms.sortedByDescending { priority(it.info.cvss, Severity.MEDIUM, it.kev != null, it.epss, 0.0, true) }
        val worst = ms.filter { it.info.cvss != null }.maxByOrNull { it.info.cvss!! }
        val maxCvss = worst?.info?.cvss
        val kevN = ms.count { it.kev != null }
        val sev = Severity.fromCvss(maxCvss ?: 5.0)

        val fixes = ms.mapNotNull { it.fix }
        val exact = Version.max(fixes.filter { !it.startsWith(">") })
        val after = Version.max(fixes.filter { it.startsWith(">") }.map { it.drop(1) })
        val solution = buildString {
            append(
                when {
                    exact != null && (after == null || Version.compare(exact, after) > 0) -> "Upgrade ${pr.name} to $exact or later."
                    after != null -> "Upgrade ${pr.name} to a release later than $after."
                    else -> "Upgrade ${pr.name} to the latest release."
                }
            )
            if (fixes.size < ms.size) append(" Some matched CVEs name no fixed release; check the vendor advisory.")
            if (!confirmed) append(" If this is a distribution package, install the distribution's security updates instead.")
        }
        val detail = buildString {
            append("${pr.label}${s.port?.let { " on port $it" } ?: " (UPnP)"} matches ${ms.size} CVE${if (ms.size > 1) "s" else ""} in the NVD")
            if (kevN > 0) append(", $kevN listed by CISA as exploited in the wild")
            append(".")
            if (!confirmed) append(" This is a version-only match on a distribution-built package: distributions often backport fixes without changing the version, so confirm with a credentialed scan or the distribution's security tracker.")
        }
        val top = ms.first()
        val title = if (ms.size == 1) "${pr.label}: ${top.info.id}" else
            "Vulnerable ${pr.label} (${ms.size} CVEs${if (kevN > 0) ", $kevN exploited" else ""})"
        return Finding(
            severity = sev, title = title, detail = detail, port = s.port,
            pluginId = "IS-CVE-${pr.id}", family = Family.SOFTWARE.name,
            cvss = maxCvss, vector = worst?.info?.vector,
            cves = ms.take(MAX_CVES * 3).map { it.info.id }, kev = kevN > 0, epss = ms.mapNotNull { it.epss }.maxOrNull(),
            priority = ms.maxOf { priority(it.info.cvss, sev, it.kev != null, it.epss, 0.0, confirmed) },
            solution = solution,
            seeAlso = (listOf(top.info.nvdUrl) + top.info.refs + ms.drop(1).take(2).map { it.info.nvdUrl }).distinct(),
            evidence = s.source.take(140), confirmed = confirmed,
            cveDetails = ms.take(MAX_CVES).map { CveRef(it.info.id, it.info.cvss, it.kev != null, it.epss, it.info.summary, it.fix) },
        )
    }

    // ------------------------------------------------------------------ priority

    /**
     * 0.1-10 score for ordering work, in the spirit of Tenable VPR: severity (CVSS) weighted with
     * threat (CISA KEV, EPSS probability of exploitation, or how trivially the issue is abused).
     */
    fun priority(cvss: Double?, sev: Severity, kev: Boolean, epss: Double?, exploit: Double, confirmed: Boolean): Double {
        val base = cvss ?: when (sev) {
            Severity.CRITICAL -> 9.5; Severity.HIGH -> 7.5; Severity.MEDIUM -> 5.0; Severity.LOW -> 2.5; Severity.INFO -> 0.0
        }
        val threat = maxOf(if (kev) 1.0 else 0.0, sqrt((epss ?: 0.0).coerceIn(0.0, 1.0)), exploit)
        var p = 0.65 * base + 3.5 * threat
        if (!confirmed) p *= 0.8
        return (p.coerceIn(0.1, 10.0) * 10).roundToInt() / 10.0
    }

    // ------------------------------------------------------------------ user rules

    private val dayFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)

    private fun applyRules(f: Finding, h: Host, now: Long): Finding {
        val rs = rules.filter { it.pluginId == f.pluginId && (it.host == null || it.host == h.key || it.host == h.ip) && it.activeAt(now) }
        if (rs.isEmpty()) return f
        fun pick(vararg a: RuleAction) = rs.filter { it.action in a }.let { l -> l.firstOrNull { it.host != null } ?: l.firstOrNull() }
        var out = f
        pick(RuleAction.RECAST)?.severity?.let { s ->
            if (s != f.severity) out = out.copy(
                severity = s, originalSeverity = f.severity,
                priority = priority(if (f.cvss != null && s.ordinal < f.severity.ordinal) null else f.cvss, s, f.kev, f.epss, 0.0, f.confirmed),
            )
        }
        pick(RuleAction.ACCEPT, RuleAction.SNOOZE)?.let { r ->
            out = out.copy(
                suppressed = if (r.action == RuleAction.ACCEPT) "Accepted risk" + (r.note?.let { ": $it" } ?: "")
                else "Snoozed until ${synchronized(dayFmt) { dayFmt.format(Date(r.until ?: now)) }}",
            )
        }
        return out
    }

    // ------------------------------------------------------------------ live results

    fun reevaluate(r: ScanRecord, t: ScanTemplate, now: Long = System.currentTimeMillis()): ScanRecord =
        r.copy(hosts = r.hosts.map { h -> h.copy(findings = evaluate(h, t, now)) }, rulesVersion = revision, evaluatedAt = now)

    data class FindingDiff(val added: List<Pair<Host, Finding>>, val removed: List<Pair<Host, Finding>>)

    fun diff(before: ScanRecord, after: ScanRecord): FindingDiff {
        fun keys(r: ScanRecord, id: (Host) -> String) = r.hosts.flatMap { h -> h.activeFindings.map { f -> "${id(h)}|${f.pluginId}|${f.port}" to (h to f) } }.toMap()
        val nowAt = sameDevices(after.hosts, before.hosts).entries.associate { (ip, old) -> old.ip to ip }
        val b = keys(before) { nowAt[it.ip] ?: "gone ${it.ip}" }
        val a = keys(after) { it.ip }
        return FindingDiff(a.filterKeys { it !in b }.values.toList(), b.filterKeys { it !in a }.values.toList())
    }
}
