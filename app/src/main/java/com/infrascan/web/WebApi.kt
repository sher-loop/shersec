package com.infrascan.web

import com.infrascan.net.Subnet
import com.infrascan.net.Targets
import com.infrascan.data.DeviceList
import com.infrascan.data.ExportFormat
import com.infrascan.data.Fmt
import com.infrascan.data.ListFormat
import com.infrascan.data.Glyphs
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.data.ScanDiff
import com.infrascan.net.DeviceType
import com.infrascan.net.Finding
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.forHost
import com.infrascan.net.knows
import com.infrascan.vuln.FindingFilter
import com.infrascan.vuln.FindingGroup
import com.infrascan.vuln.Groups
import com.infrascan.vuln.Templates
import com.infrascan.vuln.Vuln
import com.infrascan.work.LiveScan
import org.json.JSONArray
import org.json.JSONObject

/** What the web panel needs from the app. */
interface WebBackend {
    val appName: String
    val appVersion: String
    fun network(): NetworkSnapshot?
    fun live(): LiveScan
    /** Saved scans, newest first. */
    fun records(): List<ScanRecord>
    /** One saved scan, rated with the current rules. */
    fun record(id: Long): ScanRecord?
    fun labels(net: NetworkSnapshot?): Map<String, String>
    fun known(networkKey: String): Set<String>
    fun palette(): Palette
    /** Returns why the scan could not start, or null. [range] null = the network the phone is on. */
    fun startScan(templateId: String, range: String?): String?
    fun stopScan()
    fun export(r: ScanRecord, f: ExportFormat): ByteArray
}

/** JSON shapes served to the web panel. */
object WebJson {
    private val ALL = FindingFilter(severities = Severity.entries.toSet(), showSuppressed = true)

    fun meta(b: WebBackend): JSONObject = JSONObject().apply {
        put("app", JSONObject().put("name", b.appName).put("version", b.appVersion))
        put("theme", b.palette().id)
        put("palettes", JSONArray(Palettes.APP.map { it.toJson() }))
        put("templates", JSONArray(Templates.ALL_TEMPLATES.map { t ->
            JSONObject().put("id", t.id).put("name", t.name).put("description", t.description)
                .put("ports", t.ports?.size ?: -1).put("group", if (t.exposure) "exposure" else "scan")
        }))
        put("types", JSONObject().apply {
            DeviceType.entries.forEach { t ->
                put(t.name, JSONObject().put("label", t.label).put("plural", t.plural).put("group", t.group.name).put("icon", Glyphs.device(t)))
            }
        })
        put("icons", JSONObject().apply {
            mapOf(
                "scan" to Glyphs.SCAN, "map" to Glyphs.MAP, "shield" to Glyphs.SHIELD, "clock" to Glyphs.CLOCK,
                "sliders" to Glyphs.SLIDERS, "globe" to Glyphs.GLOBE, "lens" to Glyphs.LENS, "palette" to Glyphs.PALETTE,
                "share" to Glyphs.SHARE, "copy" to Glyphs.COPY, "download" to Glyphs.DOWNLOAD, "play" to Glyphs.PLAY,
                "stop" to Glyphs.STOP, "close" to Glyphs.CLOSE, "filter" to Glyphs.FILTER, "sort" to Glyphs.SORT,
                "check" to Glyphs.CHECK, "warn" to Glyphs.WARN, "lock" to Glyphs.LOCK, "wifi" to Glyphs.WIFI,
                "target" to Glyphs.TARGET, "doc" to Glyphs.DOC, "down" to Glyphs.CHEVRON_DOWN, "right" to Glyphs.CHEVRON_RIGHT,
                "back" to Glyphs.BACK, "menu" to Glyphs.MENU, "dashboard" to Glyphs.GRID, "devices" to Glyphs.COMPUTER,
                "logout" to Glyphs.POWER, "compare" to Glyphs.COMPARE, "gear" to Glyphs.GEAR, "subnet" to Glyphs.SUBNET,
            ).forEach { (k, v) -> put(k, v) }
        })
    }

    fun network(n: NetworkSnapshot?): JSONObject? = n?.let {
        JSONObject().apply {
            put("ssid", it.ssid ?: JSONObject.NULL); put("cidr", it.cidr ?: JSONObject.NULL); put("ip", it.localIp ?: JSONObject.NULL)
            put("gateway", it.gateway ?: JSONObject.NULL); put("mode", it.mode ?: JSONObject.NULL); put("security", it.security ?: JSONObject.NULL)
            put("rssi", it.rssi ?: JSONObject.NULL); put("band", it.band ?: JSONObject.NULL); put("wifi", it.isWifi)
            put("label", it.label)
            it.localIp?.let { ip -> put("scanned", Subnet.scanned(ip, it.prefix)); put("scannedCount", Subnet.hosts(ip, it.prefix).size) }
        }
    }

    fun live(l: LiveScan): JSONObject = JSONObject().apply {
        put("id", l.id); put("running", l.running); put("progress", l.progress.toDouble()); put("phase", l.phase)
        put("template", l.templateId ?: JSONObject.NULL)
        put("templateName", l.templateId?.let { Templates.byId(it).name } ?: JSONObject.NULL)
        put("startedAt", l.id); put("finishedAt", l.finishedAt ?: JSONObject.NULL)
        put("hosts", l.hosts.size); put("source", l.source); put("saved", l.saved)
        put("range", l.range ?: JSONObject.NULL)
    }

    private fun counts(hosts: Collection<Host>): JSONObject {
        val c = Groups.counts(hosts)
        return JSONObject().apply { Severity.entries.forEach { put(it.name, c.getValue(it)) } }
    }

    fun summary(r: ScanRecord): JSONObject = JSONObject().apply {
        put("id", r.id); put("startedAt", r.startedAt); put("finishedAt", r.finishedAt ?: JSONObject.NULL); put("durationMs", r.durationMs)
        put("network", r.network.label)
        put("cidr", r.network.cidr ?: JSONObject.NULL)
        put("range", r.range ?: JSONObject.NULL)
        put("policy", r.policy ?: Templates.DISCOVERY.id)
        put("policyName", Templates.byId(r.policy ?: Templates.DISCOVERY.id).name)
        put("hosts", r.hosts.size); put("ports", r.hosts.sumOf { it.openPorts.size })
        put("counts", counts(r.hosts))
        put("kev", r.hosts.sumOf { h -> h.activeFindings.count { it.kev } })
        put("stale", r.rulesVersion != null && r.rulesVersion != Vuln.revision)
    }

    private fun finding(f: Finding): JSONObject = f.toJson().put("active", f.active)

    fun host(h: Host, labels: Map<String, String>, known: Set<String>): JSONObject = JSONObject().apply {
        put("ip", h.ip); put("key", h.key)
        val label = labels.forHost(h)
        // title: what the device is called, null when it has no name; name: the title, or what it looks like.
        put("title", h.title(label) ?: JSONObject.NULL); put("name", h.nameOrKind(label))
        put("label", label ?: JSONObject.NULL)
        put("hostname", h.hostname ?: JSONObject.NULL); put("nameSource", h.nameSource ?: JSONObject.NULL)
        put("mac", h.mac ?: JSONObject.NULL); put("vendor", h.vendor ?: JSONObject.NULL)
        put("os", h.os ?: JSONObject.NULL); put("osSource", h.osSource ?: JSONObject.NULL)
        put("type", h.type.name); put("group", h.type.group.name); put("typeLabel", h.type.label)
        put("gateway", h.isGateway); put("self", h.isSelf); put("known", known.knows(h))
        put("latencyMs", h.latencyMs ?: JSONObject.NULL)
        put("worst", h.worstSeverity?.name ?: JSONObject.NULL)
        put("score", Groups.hostScore(h))
        put("openPorts", JSONArray().apply { h.openPorts.forEach { put(it.toJson()) } })
        h.portStats?.let { put("portStats", it.toJson()) }
        put("findings", JSONArray().apply {
            h.findings.sortedWith(compareByDescending<Finding> { it.active }.thenByDescending { it.severity.ordinal }.thenByDescending { it.priority ?: 0.0 })
                .forEach { put(finding(it)) }
        })
        put("counts", JSONObject().apply { Severity.entries.forEach { s -> put(s.name, h.activeFindings.count { it.severity == s }) } })
        put("facts", JSONObject(h.facts))
        put("extra", JSONObject(h.extra))
    }

    private fun issue(g: FindingGroup, labels: Map<String, String>): JSONObject = JSONObject().apply {
        put("key", g.key); put("title", g.title); put("severity", g.severity.name)
        put("family", g.family); put("familyLabel", g.familyLabel); put("priority", g.priority)
        put("cvss", g.cvss ?: JSONObject.NULL); put("kev", g.kev); put("epss", g.epss ?: JSONObject.NULL)
        put("cves", JSONArray(g.cves)); put("cveDetails", JSONArray().apply { g.cveDetails.forEach { put(it.toJson()) } })
        put("detail", g.detail); put("solution", g.solution ?: JSONObject.NULL); put("seeAlso", JSONArray(g.seeAlso))
        put("confirmed", g.confirmed); put("suppressed", g.suppressed); put("hostCount", g.hostCount)
        put("items", JSONArray().apply {
            g.items.forEach { (h, f) ->
                put(JSONObject().put("ip", h.ip).put("name", h.nameOrKind(labels.forHost(h))).put("type", h.type.name)
                    .put("port", f.port ?: JSONObject.NULL).put("evidence", f.evidence ?: JSONObject.NULL)
                    .put("title", f.title).put("suppressed", f.suppressed ?: JSONObject.NULL))
            }
        })
    }

    fun detail(r: ScanRecord, labels: Map<String, String>, known: Set<String>, live: Boolean, diff: ScanDiff?): JSONObject =
        summary(r).apply {
            put("live", live)
            put("networkInfo", network(r.network))
            put("evaluatedAt", r.evaluatedAt ?: JSONObject.NULL)
            put("hostList", JSONArray().apply { r.hosts.sortedBy { it.ipSortKey }.forEach { put(host(it, labels, known)) } })
            put("issues", JSONArray().apply { Groups.byPlugin(r.hosts, ALL).forEach { put(issue(it, labels)) } })
            r.wifi?.let { put("wifi", it.toJson()) }
            diff?.let { d ->
                put("diff", JSONObject().apply {
                    put("added", JSONArray(d.added.map { it.ip })); put("removed", JSONArray(d.removed.map { it.ip }))
                    put("portChanges", JSONArray(d.portChanges.map { (h, c) -> JSONObject().put("ip", h.ip).put("change", c) }))
                })
            }
        }
}

/**
 * Routes for the LAN web panel. Static files are public; everything under /api/ except
 * ping/login needs the session cookie from a password login.
 */
class WebApi(
    private val backend: WebBackend,
    val auth: WebAuth,
    private val asset: (String) -> ByteArray?,
    /** Host header values the panel answers to ("192.168.1.5:8787"): blocks DNS rebinding. */
    private val hosts: () -> Set<String>,
    private val onAccess: () -> Unit = {},
) {
    fun handle(r: HttpRequest): HttpResponse {
        val host = r.header("host")?.lowercase()
        if (host == null || host !in hosts()) {
            return harden(HttpResponse.text("Unknown host name. Open the panel by the address shown in the app.", 421), api = true)
        }
        val resp = try { route(r) } catch (_: Exception) { HttpResponse.error(500, "Internal error") }
        return harden(resp, r.path.startsWith("/api/"))
    }

    private fun harden(resp: HttpResponse, api: Boolean): HttpResponse = resp.apply {
        headers.putIfAbsent("Content-Security-Policy", CSP)
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Referrer-Policy"] = "no-referrer"
        headers["X-Frame-Options"] = "DENY"
        headers.putIfAbsent("Cache-Control", if (api) "no-store" else "no-cache")
    }

    private fun token(r: HttpRequest) = r.cookie(COOKIE)

    private fun ok() = HttpResponse.json(JSONObject().put("ok", true))

    private fun route(r: HttpRequest): HttpResponse {
        val p = r.path
        if (!p.startsWith("/api/")) {
            if (r.method != "GET" && r.method != "HEAD") return HttpResponse.text("Method not allowed", 405)
            val (file, type) = STATIC[p] ?: return HttpResponse.text("Not found", 404)
            val bytes = asset(file) ?: return HttpResponse.text("Not found", 404)
            return HttpResponse(200, type, bytes)
        }
        onAccess()
        if (r.method == "POST" && r.header("x-shersec") != "1") return HttpResponse.error(403, "Missing X-SherSec header")
        when (p) {
            "/api/ping" -> return HttpResponse.json(
                JSONObject().put("name", backend.appName).put("version", backend.appVersion).put("authed", auth.check(token(r))),
            )
            "/api/login" -> return if (r.method == "POST") login(r) else HttpResponse.error(405, "Use POST")
            "/api/logout" -> {
                auth.logout(token(r))
                return ok().header("Set-Cookie", "$COOKIE=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            }
        }
        if (!auth.check(token(r))) return HttpResponse.error(401, "Log in with the web panel password")
        val get = r.method == "GET" || r.method == "HEAD"
        val parts = p.removePrefix("/api/").split('/')
        return when {
            p == "/api/meta" && get -> HttpResponse.json(WebJson.meta(backend))
            p == "/api/state" && get -> HttpResponse.json(state())
            p == "/api/scans" && get -> HttpResponse.json(JSONArray(backend.records().map { WebJson.summary(it) }))
            p == "/api/scan" && r.method == "POST" -> startScan(r)
            p == "/api/scan/stop" && r.method == "POST" -> { backend.stopScan(); ok() }
            p == "/api/range" && get -> HttpResponse.json(rangeCheck(r.query["q"].orEmpty()))
            parts.size == 2 && parts[0] == "scans" && get -> detail(parts[1])
            parts.size == 3 && parts[0] == "scans" && parts[2] == "export" && get -> export(parts[1], r)
            parts.size == 3 && parts[0] == "scans" && parts[2] == "devices" && get -> devices(parts[1], r)
            else -> HttpResponse.error(404, "Not found")
        }
    }

    private fun login(r: HttpRequest): HttpResponse {
        val password = runCatching { JSONObject(r.bodyText()).optString("password") }.getOrDefault("")
        return when (val res = auth.login(r.remote, password)) {
            is WebAuth.Result.Ok -> ok().header(
                "Set-Cookie", "$COOKIE=${res.token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${WebAuth.SESSION_MS / 1000}",
            )
            is WebAuth.Result.Wrong -> HttpResponse.json(JSONObject().put("error", "Wrong password").put("attemptsLeft", res.attemptsLeft), 401)
            is WebAuth.Result.Locked -> HttpResponse.json(
                JSONObject().put("error", "Too many wrong passwords. Try again in ${res.seconds}s.").put("retryIn", res.seconds), 429,
            )
            WebAuth.Result.Blocked -> HttpResponse.error(429, "Logins are blocked after too many wrong passwords. Allow them again in the SherSec app.")
            WebAuth.Result.NoPassword -> HttpResponse.error(503, "No web panel password is set in the app.")
        }
    }

    private fun state(): JSONObject = JSONObject().apply {
        put("network", WebJson.network(backend.network()) ?: JSONObject.NULL)
        put("scan", WebJson.live(backend.live()))
        val recs = backend.records()
        put("latestId", recs.firstOrNull()?.id ?: JSONObject.NULL)
        put("scanCount", recs.size)
        put("theme", backend.palette().id)
        put("time", System.currentTimeMillis())
    }

    /** "live" = the scan in progress (or the last one run), "latest" = newest saved scan, else a scan id. */
    private fun resolve(id: String): Pair<ScanRecord, Boolean>? {
        val live = backend.live()
        return when (id) {
            "live" -> when {
                live.id > 0 && !live.saved -> live.toRecord()?.let { it to true }
                live.id > 0 -> backend.record(live.id)?.let { it to false }
                else -> backend.records().firstOrNull()?.let { backend.record(it.id) }?.let { it to false }
            }
            "latest" -> backend.records().firstOrNull()?.let { backend.record(it.id) }?.let { it to false }
            else -> id.toLongOrNull()?.let { n ->
                if (n == live.id && live.running) live.toRecord()?.let { it to true } else backend.record(n)?.let { it to false }
            }
        }
    }

    private fun detail(id: String): HttpResponse {
        val (rec, isLive) = resolve(id) ?: return HttpResponse.error(404, "Scan not found")
        val live = backend.live()
        val diff = if (live.id == rec.id) live.diff else null
        return HttpResponse.json(WebJson.detail(rec, backend.labels(rec.network), backend.known(rec.network.networkKey), isLive, diff))
    }

    private fun export(id: String, r: HttpRequest): HttpResponse {
        val (rec, _) = resolve(id) ?: return HttpResponse.error(404, "Scan not found")
        val fmt = runCatching { ExportFormat.valueOf((r.query["format"] ?: "pdf").uppercase()) }.getOrNull()
            ?: return HttpResponse.error(400, "format must be pdf, html, csv or json")
        val bytes = backend.export(rec, fmt)
        val name = "shersec_${Fmt.file(rec.startedAt)}.${fmt.ext}"
        val inline = r.query["inline"] == "1" && (fmt == ExportFormat.HTML || fmt == ExportFormat.PDF)
        return HttpResponse(200, fmt.mime + if (fmt == ExportFormat.PDF) "" else "; charset=utf-8", bytes)
            .header("Content-Disposition", "${if (inline) "inline" else "attachment"}; filename=\"$name\"")
            // Reports are static documents: no scripts, no requests out.
            .header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'")
    }

    /** The device list of a scan (IP, hostname, MAC, vendor, OS, ports...) as CSV, TXT or JSON. */
    private fun devices(id: String, r: HttpRequest): HttpResponse {
        val (rec, _) = resolve(id) ?: return HttpResponse.error(404, "Scan not found")
        val fmt = runCatching { ListFormat.valueOf((r.query["format"] ?: "csv").uppercase()) }.getOrNull()
            ?: return HttpResponse.error(400, "format must be csv, txt or json")
        val bytes = DeviceList.render(rec, fmt, backend.labels(rec.network), backend.known(rec.network.networkKey))
        return HttpResponse(200, fmt.mime + "; charset=utf-8", bytes)
            .header("Content-Disposition", "attachment; filename=\"${DeviceList.fileName(rec, fmt)}\"")
            .header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    }

    private fun startScan(r: HttpRequest): HttpResponse {
        val body = runCatching { JSONObject(r.bodyText()) }.getOrNull() ?: JSONObject()
        val id = body.opt("template") as? String ?: ""
        if (Templates.ALL_TEMPLATES.none { it.id == id }) return HttpResponse.error(400, "Unknown scan policy")
        val raw = body.opt("range")
        if (raw != null && raw != JSONObject.NULL && raw !is String) return HttpResponse.error(400, "range must be text")
        val range = (raw as? String)?.trim()?.ifEmpty { null }
        if (range != null) (Targets.parse(range, backend.network()) as? Targets.Parsed.Bad)?.let { return HttpResponse.error(400, it.why) }
        val err = backend.startScan(id, range?.let { Targets.tidy(it) }) ?: return ok()
        return HttpResponse.error(409, err)
    }

    /** What a typed range covers, checked by the same rules as a scan. */
    private fun rangeCheck(q: String): JSONObject = when (val p = Targets.parse(q.take(Targets.MAX_TEXT + 1), backend.network())) {
        is Targets.Parsed.Ok -> JSONObject().put("ok", true).put("text", p.range.text).put("count", p.range.size).put("span", p.range.span).put("plain", p.range.plain)
        is Targets.Parsed.Bad -> JSONObject().put("ok", false).put("error", p.why)
    }

    companion object {
        const val COOKIE = "shersec"
        const val CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        private val STATIC = mapOf(
            "/" to ("index.html" to "text/html; charset=utf-8"),
            "/index.html" to ("index.html" to "text/html; charset=utf-8"),
            "/app.js" to ("app.js" to "text/javascript; charset=utf-8"),
            "/app.css" to ("app.css" to "text/css; charset=utf-8"),
            "/favicon.svg" to ("favicon.svg" to "image/svg+xml"),
        )
    }
}
