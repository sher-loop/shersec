package com.infrascan.data

import android.content.Context
import com.infrascan.net.Targets
import com.infrascan.net.DiscoveryDepth
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.sameDevices
import com.infrascan.vuln.AdvancedConfig
import com.infrascan.vuln.Family
import com.infrascan.web.PasswordHash
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class ScanDiff(
    val added: List<Host>,
    val removed: List<Host>,
    val portChanges: List<Pair<Host, String>>,
) {
    val isEmpty get() = added.isEmpty() && removed.isEmpty() && portChanges.isEmpty()
}

enum class Frequency(val label: String, val days: Long) { DAILY("Daily", 1), WEEKLY("Weekly", 7) }

/**
 * Scheduled scans run only on the network they were set up on, so a phone that joins another
 * Wi-Fi never scans a network nobody authorised.
 */
data class ScheduleConfig(
    val enabled: Boolean = false,
    val frequency: Frequency = Frequency.WEEKLY,
    val hour: Int = 2,
    val templateId: String = "basic",
    val networkKey: String? = null,
    val networkLabel: String? = null,
) {
    fun toJson() = JSONObject().apply {
        put("enabled", enabled); put("frequency", frequency.name); put("hour", hour); put("template", templateId)
        networkKey?.let { put("networkKey", it) }; networkLabel?.let { put("networkLabel", it) }
    }

    companion object {
        fun fromJson(o: JSONObject) = ScheduleConfig(
            enabled = o.optBoolean("enabled"),
            frequency = runCatching { Frequency.valueOf(o.optString("frequency")) }.getOrDefault(Frequency.WEEKLY),
            hour = o.optInt("hour", 2).coerceIn(0, 23),
            templateId = o.optString("template", "basic"),
            networkKey = o.optString("networkKey").ifEmpty { null },
            networkLabel = o.optString("networkLabel").ifEmpty { null },
        )
    }
}

/** Plain JSON files in app storage: no database dependency. */
class Store(ctx: Context) {
    private val dir = File(ctx.filesDir, "scans").apply { mkdirs() }
    private val knownFile = File(ctx.filesDir, "known.json")
    private val labelsFile = File(ctx.filesDir, "labels.json")
    private val macsFile = File(ctx.filesDir, "macs.json")
    private val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)

    // ---- history ----
    fun save(r: ScanRecord) {
        File(dir, "${r.id}.json").writeText(r.toJson().toString())
        // Keep the newest 60 scans.
        list().drop(60).forEach { File(dir, "${it.id}.json").delete() }
    }

    fun list(): List<ScanRecord> = dir.listFiles { f -> f.extension == "json" }.orEmpty()
        .sortedByDescending { it.nameWithoutExtension.toLongOrNull() ?: 0 }
        .mapNotNull { runCatching { ScanRecord.fromJson(JSONObject(it.readText())) }.getOrNull() }

    fun get(id: Long): ScanRecord? = File(dir, "$id.json").takeIf { it.exists() }
        ?.let { runCatching { ScanRecord.fromJson(JSONObject(it.readText())) }.getOrNull() }

    fun delete(id: Long) = File(dir, "$id.json").delete()

    /** Newest earlier scan of the same network and range ([range] null = the whole network); with [policy], only scans run with that template. */
    fun previous(networkKey: String, beforeId: Long, policy: String? = null, range: String? = null): ScanRecord? {
        val key = Targets.key(range)
        return list().firstOrNull {
            it.network.networkKey == networkKey && it.id < beforeId && (policy == null || (it.policy ?: "discovery") == policy) && Targets.key(it.range) == key
        }
    }

    /** Newest scan of every network, for live-results checks after a rules update. */
    fun latestPerNetwork(): List<ScanRecord> = list().distinctBy { it.network.networkKey }

    // ---- known (trusted) devices per network ----
    private fun readObj(f: File) = runCatching { JSONObject(f.readText()) }.getOrDefault(JSONObject())

    fun known(networkKey: String): Set<String> {
        val a = readObj(knownFile).optJSONArray(networkKey) ?: return emptySet()
        return (0 until a.length()).map { a.getString(it) }.toSet()
    }

    fun setKnown(networkKey: String, keys: Set<String>) {
        val o = readObj(knownFile)
        o.put(networkKey, JSONArray(keys.toList()))
        knownFile.writeText(o.toString())
    }

    private fun readMap(f: File): Map<String, String> = readObj(f).let { o -> o.keys().asSequence().associateWith { o.getString(it) } }

    // ---- user labels: by MAC on every network, by address only on the network they were set on ----
    fun labels(net: NetworkSnapshot?): Map<String, String> = onNetwork(readMap(labelsFile), net)

    fun setLabel(net: NetworkSnapshot?, h: Host, label: String?) {
        val o = readObj(labelsFile)
        // Also what an earlier scan stored under the address, when the MAC was not known.
        listOf(h.key, h.ip, scoped(h.ip, net)).forEach { o.remove(it) }
        if (!label.isNullOrBlank()) o.put(if (h.key == h.ip) scoped(h.ip, net) else h.key, label.trim())
        labelsFile.writeText(o.toString())
    }

    // ---- MACs the user typed in for Wake-on-LAN, by host name or address ----
    fun macs(net: NetworkSnapshot?): Map<String, String> = onNetwork(readMap(macsFile), net)

    fun setMac(net: NetworkSnapshot?, device: String, mac: String) {
        macsFile.writeText(readObj(macsFile).put(scoped(device.lowercase(), net), mac).toString())
    }

    // ---- settings ----
    var monitorEnabled: Boolean
        get() = prefs.getBoolean("monitor", false)
        set(v) = prefs.edit().putBoolean("monitor", v).apply()

    var portTimeoutMs: Int
        get() = prefs.getInt("portTimeout", 350)
        set(v) = prefs.edit().putInt("portTimeout", v).apply()

    var discoveryDepth: DiscoveryDepth
        get() = runCatching { DiscoveryDepth.valueOf(prefs.getString("discoveryDepth", null) ?: "") }
            .getOrElse { if (prefs.getBoolean("quickPorts", true)) DiscoveryDepth.TOP100 else DiscoveryDepth.OFF }
        set(v) = prefs.edit().putString("discoveryDepth", v.name).apply()

    var acceptedTerms: Boolean
        get() = prefs.getBoolean("terms", false)
        set(v) = prefs.edit().putBoolean("terms", v).apply()

    /** Scan range chosen on a network (by its name); null = the whole network. */
    fun range(net: NetworkSnapshot?): String? = net?.let { n -> rangesObj().optString(n.label).ifEmpty { null } }

    fun setRange(net: NetworkSnapshot, text: String?) {
        val o = rangesObj().apply { if (text == null) remove(net.label) else put(net.label, text) }
        val recent = (listOfNotNull(text) + recentRanges.filter { it != text }).take(6)
        prefs.edit().putString("ranges", o.toString()).putString("recentRanges", JSONArray(recent).toString()).apply()
    }

    /** Ranges used lately, newest first. */
    val recentRanges: List<String>
        get() = prefs.getString("recentRanges", null)
            ?.let { s -> runCatching { JSONArray(s).let { a -> (0 until a.length()).map { a.getString(it) } } }.getOrNull() }.orEmpty()

    private fun rangesObj(): JSONObject = prefs.getString("ranges", null)?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject()

    /** Selected scan template (policy). */
    var templateId: String
        get() = prefs.getString("template", null) ?: "basic"
        set(v) = prefs.edit().putString("template", v).apply()

    /** Settings for the Advanced template. Port depth is shared with the discovery-depth setting. */
    var advanced: AdvancedConfig
        get() {
            val o = prefs.getString("advanced", null)?.let { runCatching { JSONObject(it) }.getOrNull() }
                ?: return AdvancedConfig(depth = discoveryDepth)
            val fam = o.optJSONArray("families")?.let { a -> (0 until a.length()).mapNotNull { runCatching { Family.valueOf(a.getString(it)) }.getOrNull() }.toSet() }
                // Families added in 1.6.0 start switched on for settings saved before them.
                ?.let { f -> if (o.optInt("famV", 1) < 2) f + Family.NETWORK + Family.WIFI else f }
            return AdvancedConfig(
                depth = discoveryDepth,
                families = fam ?: Family.entries.toSet(),
                serviceChecks = o.optBoolean("serviceChecks", true),
                webChecks = o.optBoolean("webChecks", true),
                credentialed = o.optBoolean("credentialed", false),
            )
        }
        set(v) {
            discoveryDepth = v.depth
            prefs.edit().putString("advanced", JSONObject().apply {
                put("families", JSONArray(v.families.map { it.name })); put("famV", 2); put("serviceChecks", v.serviceChecks)
                put("webChecks", v.webChecks); put("credentialed", v.credentialed)
            }.toString()).apply()
        }

    var schedule: ScheduleConfig
        get() = prefs.getString("schedule", null)?.let { runCatching { ScheduleConfig.fromJson(JSONObject(it)) }.getOrNull() } ?: ScheduleConfig()
        set(v) = prefs.edit().putString("schedule", v.toJson().toString()).apply()

    var reportOptions: ReportOptions
        get() = prefs.getString("report", null)?.let { runCatching { ReportOptions.fromJson(JSONObject(it)) }.getOrNull() } ?: ReportOptions()
        set(v) = prefs.edit().putString("report", v.toJson().toString()).apply()

    /** Weekly background refresh of NVD / CISA KEV / EPSS data on unmetered networks. */
    var autoUpdateRules: Boolean
        get() = prefs.getBoolean("autoUpdate", false)
        set(v) = prefs.edit().putBoolean("autoUpdate", v).apply()

    /** Notify when a scan finishes while the app is in the background. */
    var notifyOnFinish: Boolean
        get() = prefs.getBoolean("notifyFinish", true)
        set(v) = prefs.edit().putBoolean("notifyFinish", v).apply()

    /** App colour theme, see Palettes. */
    var themeId: String
        get() = prefs.getString("theme", null) ?: Palettes.NOIR.id
        set(v) = prefs.edit().putString("theme", v).apply()

    /** "auto" (theme decides), "mono" or "sans". */
    var fontMode: String
        get() = prefs.getString("font", null) ?: "auto"
        set(v) = prefs.edit().putString("font", v).apply()

    /** Host list order on the SCAN tab. */
    var hostSort: String
        get() = prefs.getString("hostSort", null) ?: "IP"
        set(v) = prefs.edit().putString("hostSort", v).apply()

    /** Why the last scheduled run did or did not scan. */
    var lastScheduleStatus: String?
        get() = prefs.getString("scheduleStatus", null)
        set(v) = prefs.edit().putString("scheduleStatus", v).apply()

    var lastRulesUpdate: Long
        get() = prefs.getLong("rulesUpdated", 0)
        set(v) = prefs.edit().putLong("rulesUpdated", v).apply()

    var lastRulesStatus: String?
        get() = prefs.getString("rulesStatus", null)
        set(v) = prefs.edit().putString("rulesStatus", v).apply()

    /** Optional NVD API key (raises the NVD rate limit). Stored encrypted with the Keystore. */
    var nvdApiKey: String?
        get() = prefs.getString("nvdKey", null)?.let { Vault.decrypt(it) }
        set(v) = prefs.edit().apply { if (v.isNullOrBlank()) remove("nvdKey") else putString("nvdKey", Vault.encrypt(v.trim())) }.apply()

    val hasNvdApiKey: Boolean get() = prefs.contains("nvdKey")

    // ---- web panel ----

    /** Salted hash of the web panel password, encrypted with the Keystore. Null until one is set. */
    var webPassword: PasswordHash?
        get() = prefs.getString("webPass", null)?.let { Vault.decrypt(it) }?.let { PasswordHash.decode(it) }
        set(v) = prefs.edit().apply { if (v == null) remove("webPass") else putString("webPass", Vault.encrypt(v.encode())) }.apply()

    /** Minutes without visits before the web panel stops itself; 0 keeps it running until stopped. */
    var webAutoStopMin: Int
        get() = prefs.getInt("webAutoStop", 0)
        set(v) = prefs.edit().putInt("webAutoStop", v).apply()

    /** The battery-optimisation question was asked once when starting the panel. */
    var webBatteryAsked: Boolean
        get() = prefs.getBoolean("webBatteryAsked", false)
        set(v) = prefs.edit().putBoolean("webBatteryAsked", v).apply()

    companion object {
        private fun scoped(key: String, net: NetworkSnapshot?) = "$key@${net?.label.orEmpty()}"

        /** The entries that count on [net]: its own without the "@network" ending, and those that belong to no network. */
        internal fun onNetwork(all: Map<String, String>, net: NetworkSnapshot?): Map<String, String> {
            val end = scoped("", net)
            return all.filterKeys { '@' !in it } + all.filterKeys { it.endsWith(end) && it.indexOf('@') == it.length - end.length }.mapKeys { it.key.removeSuffix(end) }
        }

        fun diff(now: List<Host>, before: List<Host>): ScanDiff {
            val was = sameDevices(now, before)
            val still = was.values.mapTo(HashSet()) { it.ip }
            val added = now.filter { it.ip !in was }
            val removed = before.filter { it.ip !in still }
            val changes = now.mapNotNull { h ->
                val old = was[h.ip] ?: return@mapNotNull null
                if (!h.portsScanned && !old.portsScanned && h.openPorts.isEmpty()) return@mapNotNull null
                val o = old.openPorts.map { it.port }.toSet()
                val c = h.openPorts.map { it.port }.toSet()
                val opened = c - o
                val closed = o - c
                if (opened.isEmpty() && closed.isEmpty()) null
                else h to listOfNotNull(
                    opened.takeIf { it.isNotEmpty() }?.let { "+ opened ${it.sorted().joinToString(",")}" },
                    closed.takeIf { it.isNotEmpty() }?.let { "- closed ${it.sorted().joinToString(",")}" },
                ).joinToString("  ")
            }
            return ScanDiff(added, removed, changes)
        }
    }
}
