package com.infrascan.vuln

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Online refresh of the offline CVE database from public feeds:
 *  - CISA Known Exploited Vulnerabilities catalog,
 *  - NVD API 2.0 (CVE records per product, the same query the baseline builder uses),
 *  - FIRST EPSS scores.
 * The result is written to filesDir/vulndb/update.json and overlaid on the baseline in the APK.
 * Requests carry a generic User-Agent and nothing that identifies the user or the scanned network.
 */
object VulnUpdater {
    private const val UA = "SherSec/1.3"
    private const val KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    private const val NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    private const val EPSS_URL = "https://api.first.org/data/v1/epss"
    private const val PAGE = 500

    // Same filter as tools/build_vulndb.py, so updates keep the database the same shape.
    private const val MIN_CVSS = 7.0
    private const val MIN_EPSS = 0.05

    enum class Mode(val label: String) {
        /** CISA KEV + EPSS for the CVEs already in the database. About a minute. */
        QUICK("Exploit data (KEV + EPSS)"),
        /** Everything, including new CVEs from NVD. Several minutes without an NVD API key. */
        FULL("Full (NVD + KEV + EPSS)"),
    }

    data class Progress(val fraction: Float, val step: String)

    data class Result(val ok: Boolean, val message: String)

    private val stampFmt = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }

    suspend fun update(
        ctx: Context,
        mode: Mode,
        apiKey: String? = null,
        products: Collection<String> = Products.keys.distinct(),
        onProgress: (Progress) -> Unit = {},
    ): Result = withContext(Dispatchers.IO) {
        Vuln.ensureLoaded(ctx)
        val now = System.currentTimeMillis()
        val version = "u" + synchronized(stampFmt) { stampFmt.format(Date(now)) }
        try {
            // ---- 1. CISA KEV ----
            onProgress(Progress(0.02f, "CISA KEV catalog"))
            val kevJson = JSONObject(get(KEV_URL))
            val kevVersion = kevJson.optString("catalogVersion").ifEmpty { null }
            val kev = HashMap<String, KevEntry>()
            kevJson.optJSONArray("vulnerabilities")?.let { a ->
                for (i in 0 until a.length()) {
                    val v = a.getJSONObject(i)
                    val id = v.optString("cveID")
                    if (id.isEmpty()) continue
                    kev[id] = KevEntry(v.optString("dateAdded"), v.optString("knownRansomwareCampaignUse").equals("Known", true))
                }
            }
            if (kev.isEmpty()) return@withContext Result(false, "CISA KEV feed was empty; nothing changed.")

            // ---- 2. NVD per product (full mode) ----
            val prods = HashMap<String, ProductData>()
            val infos = HashMap<String, CveInfo>()
            val cisa = HashSet<String>()
            if (mode == Mode.FULL) {
                val spacing = if (apiKey.isNullOrBlank()) 6500L else 800L
                var last = 0L
                products.forEachIndexed { i, key ->
                    val part = Vuln.db.part(key)
                    val name = Vuln.db.name(key) ?: Products.nameOf(key) ?: key
                    val records = ArrayList<JSONObject>()
                    var start = 0
                    while (true) {
                        val wait = last + spacing - System.currentTimeMillis()
                        if (wait > 0) delay(wait)
                        onProgress(Progress(0.05f + 0.75f * i / products.size, "NVD · $name${if (start > 0) " · page ${start / PAGE + 1}" else ""}"))
                        val url = "$NVD_URL?virtualMatchString=" + enc("cpe:2.3:$part:$key") +
                            "&resultsPerPage=$PAGE&startIndex=$start&noRejected"
                        val page = JSONObject(get(url, apiKey?.takeIf { it.isNotBlank() }?.let { mapOf("apiKey" to it) }.orEmpty()))
                        last = System.currentTimeMillis()
                        val vs = page.optJSONArray("vulnerabilities")
                        val n = vs?.length() ?: 0
                        for (j in 0 until n) {
                            val c = vs!!.getJSONObject(j).optJSONObject("cve") ?: continue
                            records += c
                            if (c.has("cisaExploitAdd")) cisa += c.optString("id")
                        }
                        start += n
                        if (n == 0 || start >= page.optInt("totalResults")) break
                    }
                    val (pd, list) = CveDb.fromNvd(key, part, name, records)
                    prods[key] = pd
                    list.forEach { infos[it.id] = it }
                }
            }

            // ---- 3. EPSS for every CVE we know about ----
            val ids = (if (mode == Mode.FULL) infos.keys else Vuln.db.allCveIds()).toList()
            val epss = HashMap<String, Double>()
            var epssDate: String? = null
            ids.chunked(100).forEachIndexed { i, batch ->
                onProgress(Progress(0.8f + 0.18f * i / ((ids.size + 99) / 100).coerceAtLeast(1), "FIRST EPSS · ${i * 100}/${ids.size}"))
                val o = JSONObject(get("$EPSS_URL?cve=" + batch.joinToString(",") + "&limit=100"))
                o.optJSONArray("data")?.let { a ->
                    for (j in 0 until a.length()) {
                        val d = a.getJSONObject(j)
                        d.optString("epss").toDoubleOrNull()?.let { epss[d.optString("cve")] = it }
                        if (epssDate == null) epssDate = d.optString("date").ifEmpty { null }
                    }
                }
                delay(250)
            }

            // ---- 4. Keep the same subset as the baseline and save ----
            onProgress(Progress(0.98f, "Saving"))
            val keepProducts = if (mode == Mode.FULL) {
                val keep = infos.values.filter { c ->
                    c.id in kev || c.id in cisa || (c.vector?.contains("AV:N") == true && (c.cvss ?: 0.0) >= MIN_CVSS) || (epss[c.id] ?: 0.0) >= MIN_EPSS
                }.map { it.id }.toHashSet()
                infos.keys.retainAll(keep)
                prods.mapValues { (_, p) ->
                    ProductData(p.name, p.part, p.ranges.filter { it.cve in keep },
                        p.exact.mapValues { e -> e.value.filter { it in keep } }.filterValues { it.isNotEmpty() })
                }
            } else emptyMap()
            val fresh = CveDb.build(version, keepProducts, infos.values, kev, epss, kevVersion, epssDate, now)
            val file = Vuln.updateFile(ctx)
            file.parentFile?.mkdirs()
            val previous = file.takeIf { it.exists() }?.let { f -> runCatching { CveDb.parse(f.readText()) }.getOrNull() }
            val merged = previous?.merge(fresh) ?: fresh
            val tmp = java.io.File(file.parentFile, "update.json.tmp")
            tmp.writeText(merged.toJson().toString())
            if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
            Vuln.reload(ctx)
            val db = Vuln.db
            onProgress(Progress(1f, "Done"))
            Result(true, buildString {
                append("${mode.label}: ${db.cveCount} CVEs, ${db.kevCount} known exploited")
                kevVersion?.let { append(" (KEV $it)") }
                epssDate?.let { append(", EPSS $it") }
                if (mode == Mode.FULL) append(", ${keepProducts.size} products from NVD")
                append(".")
            })
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result(false, "Update failed: ${e.message ?: e.javaClass.simpleName}. The previous rules are still in use.")
        }
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    /** GET with retries for the NVD and FIRST rate limits. */
    private suspend fun get(url: String, headers: Map<String, String> = emptyMap()): String {
        var attempt = 0
        while (true) {
            val c = URL(url).openConnection() as HttpURLConnection
            try {
                c.connectTimeout = 20000
                c.readTimeout = 60000
                c.setRequestProperty("User-Agent", UA)
                c.setRequestProperty("Accept", "application/json")
                headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
                val code = c.responseCode
                if (code == 200) {
                    val out = ByteArrayOutputStream()
                    c.inputStream.use { it.copyTo(out) }
                    return out.toString(Charsets.UTF_8.name())
                }
                if ((code == 403 || code == 429 || code >= 500) && attempt < 3) {
                    attempt++
                    delay(10_000L * attempt)
                    continue
                }
                throw IOException("HTTP $code from ${URL(url).host}")
            } finally {
                c.disconnect()
            }
        }
    }
}
