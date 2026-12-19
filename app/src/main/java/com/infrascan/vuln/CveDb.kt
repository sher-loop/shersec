package com.infrascan.vuln

import org.json.JSONArray
import org.json.JSONObject

data class CveInfo(
    val id: String,
    val cvss: Double?,
    val vector: String?,
    val summary: String,
    val published: String?,
    val refs: List<String>,
) {
    val nvdUrl: String get() = "https://nvd.nist.gov/vuln/detail/$id"
}

/** One NVD applicability range for a product. Null bounds are open. */
data class CveRange(
    val cve: String,
    val si: String? = null,
    val se: String? = null,
    val ei: String? = null,
    val ee: String? = null,
) {
    fun matches(v: String): Boolean = Version.inRange(v, geq = si, gt = se, leq = ei, lt = ee)

    /** "9.8p1" = fixed in that release; ">9.8" = fixed after it. */
    val fix: String? get() = ee ?: ei?.let { ">$it" }

    fun toJson(): JSONArray {
        val l = mutableListOf<Any?>(cve, si, se, ei, ee)
        while (l.size > 1 && l.last() == null) l.removeAt(l.size - 1)
        return JSONArray().apply { l.forEach { put(it ?: JSONObject.NULL) } }
    }

    companion object {
        fun fromJson(a: JSONArray): CveRange {
            fun s(i: Int) = if (a.length() > i && !a.isNull(i)) a.getString(i) else null
            return CveRange(a.getString(0), s(1), s(2), s(3), s(4))
        }
    }
}

/** CVE data for one product: version ranges plus exact affected releases (version -> CVE ids). */
class ProductData(
    val name: String,
    val part: String,
    val ranges: List<CveRange>,
    val exact: Map<String, List<String>>,
) {
    val size: Int get() = ranges.size + exact.values.sumOf { it.size }

    fun toJson(): JSONObject = JSONObject().apply {
        put("name", name); put("part", part)
        put("ranges", JSONArray().apply { ranges.forEach { put(it.toJson()) } })
        val byCve = LinkedHashMap<String, MutableList<String>>()
        exact.forEach { (v, ids) -> ids.forEach { byCve.getOrPut(it) { mutableListOf() } += v } }
        put("exact", JSONObject().apply { byCve.forEach { (id, vs) -> put(id, vs.joinToString(" ")) } })
    }

    companion object {
        fun fromJson(key: String, p: JSONObject): ProductData {
            val a = p.optJSONArray("ranges") ?: JSONArray()
            val exact = HashMap<String, MutableList<String>>()
            p.optJSONObject("exact")?.let { ex ->
                ex.keys().forEach { id ->
                    ex.getString(id).split(' ').filter { it.isNotEmpty() }.forEach { v -> exact.getOrPut(v) { mutableListOf() } += id }
                }
            }
            return ProductData(
                p.optString("name", key), p.optString("part", "a"),
                (0 until a.length()).map { CveRange.fromJson(a.getJSONArray(it)) }, exact,
            )
        }
    }
}

data class KevEntry(val added: String, val ransomware: Boolean)

data class CveMatch(
    val info: CveInfo,
    val kev: KevEntry?,
    val epss: Double?,
    /** Fixed release from the matching range: "9.8p1", or ">9.8" when NVD only names the last affected one. */
    val fix: String?,
)

/**
 * Offline CVE database: product version ranges from NVD, with CVSS, CISA KEV and EPSS.
 * The baseline ships in the APK (assets/vulndb.json); online updates are overlaid on top.
 */
class CveDb(
    val baseVersion: String,
    val updateVersion: String?,
    val kevVersion: String?,
    val epssDate: String?,
    private val products: Map<String, ProductData>,
    private val cves: Map<String, CveInfo>,
    private val kev: Map<String, KevEntry>,
    private val epss: Map<String, Double>,
    val updatedAt: Long? = null,
) {
    val revision: String get() = baseVersion + (updateVersion?.let { "+$it" } ?: "")
    val cveCount: Int get() = cves.size
    val kevCount: Int get() = kev.size
    val epssCount: Int get() = epss.size
    val productKeys: Set<String> get() = products.keys

    fun part(key: String): String = products[key]?.part ?: "a"
    fun name(key: String): String? = products[key]?.name
    fun info(id: String): CveInfo? = cves[id]
    fun kev(id: String): KevEntry? = kev[id]
    fun epss(id: String): Double? = epss[id]
    fun allCveIds(): Set<String> = cves.keys
    fun productSize(key: String): Int = products[key]?.size ?: 0

    /** CVEs whose NVD data includes this version of the product, one entry per CVE. */
    fun match(key: String, version: String): List<CveMatch> {
        val pd = products[key] ?: return emptyList()
        val hits = LinkedHashMap<String, String?>()
        pd.exact[version]?.forEach { hits.putIfAbsent(it, null) }
        for (r in pd.ranges) {
            if (!runCatching { r.matches(version) }.getOrDefault(false)) continue
            // Prefer a range that names the fixed release.
            if (!hits.containsKey(r.cve) || (hits[r.cve] == null && r.fix != null)) hits[r.cve] = r.fix
        }
        return hits.mapNotNull { (id, fix) ->
            val info = cves[id] ?: return@mapNotNull null
            CveMatch(info, kev[id], epss[id], fix)
        }
    }

    /** Update data replaces the baseline for every product it covers. */
    fun overlay(u: CveDb): CveDb = CveDb(
        baseVersion = baseVersion,
        updateVersion = u.baseVersion,
        kevVersion = u.kevVersion ?: kevVersion,
        epssDate = u.epssDate ?: epssDate,
        products = products + u.products,
        cves = cves + u.cves,
        kev = if (u.kev.isNotEmpty()) u.kev else kev,
        epss = epss + u.epss,
        updatedAt = u.updatedAt,
    )

    /** Cumulative update file: newer data wins, products not in [u] are kept. */
    fun merge(u: CveDb): CveDb = CveDb(
        baseVersion = u.baseVersion, updateVersion = null,
        kevVersion = u.kevVersion ?: kevVersion, epssDate = u.epssDate ?: epssDate,
        products = products + u.products, cves = cves + u.cves,
        kev = if (u.kev.isNotEmpty()) u.kev else kev, epss = epss + u.epss,
        updatedAt = u.updatedAt ?: updatedAt,
    )

    fun toJson(): JSONObject = JSONObject().apply {
        put("format", 1); put("version", baseVersion)
        kevVersion?.let { put("kevVersion", it) }; epssDate?.let { put("epssDate", it) }
        updatedAt?.let { put("updated", it) }
        put("products", JSONObject().apply { products.forEach { (k, p) -> put(k, p.toJson()) } })
        put("cves", JSONObject().apply {
            cves.values.forEach { c ->
                put(c.id, JSONArray().apply {
                    put(c.cvss ?: JSONObject.NULL); put(c.vector?.removePrefix("CVSS:") ?: JSONObject.NULL)
                    put(c.summary); put(c.published ?: ""); put(JSONArray(c.refs))
                })
            }
        })
        put("kev", JSONObject().apply { kev.forEach { (k, v) -> put(k, JSONArray().put(v.added).put(if (v.ransomware) 1 else 0)) } })
        put("epss", JSONObject().apply { epss.forEach { (k, v) -> put(k, v) } })
    }

    companion object {
        val EMPTY = CveDb("none", null, null, null, emptyMap(), emptyMap(), emptyMap(), emptyMap())

        fun parse(text: String): CveDb = parse(JSONObject(text))

        fun parse(o: JSONObject): CveDb {
            val products = HashMap<String, ProductData>()
            o.optJSONObject("products")?.let { ps -> ps.keys().forEach { k -> products[k] = ProductData.fromJson(k, ps.getJSONObject(k)) } }
            val cves = HashMap<String, CveInfo>()
            o.optJSONObject("cves")?.let { cs ->
                cs.keys().forEach { id ->
                    val a = cs.getJSONArray(id)
                    fun s(i: Int) = if (a.length() > i && !a.isNull(i)) a.getString(i) else null
                    val refs = if (a.length() > 4 && !a.isNull(4)) a.getJSONArray(4).let { r -> (0 until r.length()).map { r.getString(it) } } else emptyList()
                    cves[id] = CveInfo(
                        id, if (a.length() > 0 && !a.isNull(0)) a.getDouble(0) else null,
                        s(1)?.let { if (it.startsWith("CVSS:")) it else "CVSS:$it" }, s(2) ?: "", s(3)?.ifEmpty { null }, refs,
                    )
                }
            }
            val kev = HashMap<String, KevEntry>()
            o.optJSONObject("kev")?.let { ks -> ks.keys().forEach { id -> val a = ks.getJSONArray(id); kev[id] = KevEntry(a.optString(0), a.optInt(1) == 1) } }
            val epss = HashMap<String, Double>()
            o.optJSONObject("epss")?.let { es -> es.keys().forEach { id -> epss[id] = es.getDouble(id) } }
            return CveDb(
                baseVersion = o.optString("version", "unknown"), updateVersion = null,
                kevVersion = o.optString("kevVersion").ifEmpty { null }, epssDate = o.optString("epssDate").ifEmpty { null },
                products = products, cves = cves, kev = kev, epss = epss,
                updatedAt = if (o.has("updated")) o.getLong("updated") else null,
            )
        }

        /** Ranges and CVE details for one product from NVD API 2.0 records (used by the online updater). */
        fun fromNvd(key: String, part: String, name: String, records: List<JSONObject>): Pair<ProductData, List<CveInfo>> {
            val prefix = "cpe:2.3:$part:$key:"
            val ranges = LinkedHashSet<CveRange>()
            val exact = HashMap<String, MutableList<String>>()
            val infos = ArrayList<CveInfo>()
            for (c in records) {
                val id = c.optString("id")
                if (id.isEmpty()) continue
                var any = false
                val cfgs = c.optJSONArray("configurations") ?: JSONArray()
                for (i in 0 until cfgs.length()) {
                    val nodes = cfgs.getJSONObject(i).optJSONArray("nodes") ?: continue
                    for (j in 0 until nodes.length()) {
                        val node = nodes.getJSONObject(j)
                        if (node.optBoolean("negate")) continue
                        val ms = node.optJSONArray("cpeMatch") ?: continue
                        for (k in 0 until ms.length()) {
                            val m = ms.getJSONObject(k)
                            if (!m.optBoolean("vulnerable")) continue
                            val crit = m.optString("criteria")
                            if (!crit.startsWith(prefix)) continue
                            fun opt(n: String) = m.optString(n).ifEmpty { null }
                            val si = opt("versionStartIncluding"); val se = opt("versionStartExcluding")
                            val ei = opt("versionEndIncluding"); val ee = opt("versionEndExcluding")
                            val eq = versionOf(crit)
                            when {
                                si != null || se != null || ei != null || ee != null -> { ranges += CveRange(id, si, se, ei, ee); any = true }
                                eq != null -> { val l = exact.getOrPut(eq) { mutableListOf() }; if (id !in l) l += id; any = true }
                            }
                        }
                    }
                }
                if (!any) continue
                val (score, vec) = cvssOf(c)
                infos += CveInfo(id, score, vec, summaryOf(c), c.optString("published").take(10).ifEmpty { null }, refsOf(c))
            }
            return ProductData(name, part, ranges.toList(), exact) to infos
        }

        /** Version (+ update, e.g. OpenSSH "8.9" + "p1") from a cpe:2.3 string; null for "*" or "-". */
        fun versionOf(cpe: String): String? {
            val p = cpe.split(':')
            if (p.size < 7) return null
            val ver = p[5].replace("\\", "")
            val upd = p[6].replace("\\", "")
            if (ver == "*" || ver == "-" || ver.isEmpty()) return null
            if (upd == "*" || upd == "-" || upd.isEmpty()) return ver
            return if (Regex("p[0-9]+").matches(upd)) ver + upd else "$ver-$upd"
        }

        fun cvssOf(c: JSONObject): Pair<Double?, String?> {
            val m = c.optJSONObject("metrics") ?: return null to null
            for (key in listOf("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")) {
                val a = m.optJSONArray(key) ?: continue
                if (a.length() == 0) continue
                val pick = (0 until a.length()).map { a.getJSONObject(it) }.sortedBy { if (it.optString("type") == "Primary") 0 else 1 }.first()
                val d = pick.optJSONObject("cvssData") ?: continue
                var vec = d.optString("vectorString")
                if (key == "cvssMetricV2" && !vec.startsWith("CVSS")) vec = "CVSS:2.0/$vec"
                return d.optDouble("baseScore").takeIf { !it.isNaN() } to vec.ifEmpty { null }
            }
            return null to null
        }

        fun summaryOf(c: JSONObject, n: Int = 160): String {
            val ds = c.optJSONArray("descriptions") ?: return ""
            for (i in 0 until ds.length()) {
                val d = ds.getJSONObject(i)
                if (d.optString("lang") == "en") {
                    val s = d.optString("value").trim().split(Regex("\\s+")).joinToString(" ")
                    return if (s.length <= n) s else s.take(n - 1).trimEnd() + "…"
                }
            }
            return ""
        }

        /** Advisory and patch links only; exploit links are left out. */
        fun refsOf(c: JSONObject, n: Int = 2): List<String> {
            val rs = c.optJSONArray("references") ?: return emptyList()
            val good = ArrayList<String>(); val rest = ArrayList<String>()
            for (i in 0 until rs.length()) {
                val r = rs.getJSONObject(i)
                val tags = r.optJSONArray("tags")?.let { t -> (0 until t.length()).map { t.getString(it) } }.orEmpty()
                if ("Exploit" in tags) continue
                val url = r.optString("url")
                if (url.isEmpty()) continue
                if (tags.any { it in setOf("Vendor Advisory", "Patch", "Release Notes", "Mitigation") }) good += url else rest += url
            }
            return (good + rest).distinct().take(n)
        }

        /** Assembles a database from updater output. */
        fun build(
            version: String,
            products: Map<String, ProductData>,
            infos: Collection<CveInfo>,
            kev: Map<String, KevEntry>,
            epss: Map<String, Double>,
            kevVersion: String?,
            epssDate: String?,
            updatedAt: Long,
        ) = CveDb(version, null, kevVersion, epssDate, products, infos.associateBy { it.id }, kev, epss, updatedAt)
    }
}
