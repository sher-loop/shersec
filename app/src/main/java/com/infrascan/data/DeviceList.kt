package com.infrascan.data

import com.infrascan.net.Host
import com.infrascan.net.ScanRecord
import com.infrascan.net.Severity
import com.infrascan.net.forHost
import com.infrascan.net.knows
import com.infrascan.vuln.Templates
import org.json.JSONArray
import org.json.JSONObject

/** Formats for the device list (one row per device), as opposed to the full report. */
enum class ListFormat(val ext: String, val mime: String) {
    CSV("csv", "text/csv"),
    TXT("txt", "text/plain"),
    JSON("json", "application/json"),
}

/**
 * The devices a scan found: IP, hostname, MAC, vendor, type, OS, open ports and risk.
 * CSV for spreadsheets, an aligned text table for reading and sharing, JSON for tools.
 */
object DeviceList {
    val COLUMNS = listOf(
        "IP", "Hostname", "Label", "MAC", "Vendor", "Device type", "OS", "Open ports", "Services",
        "Latency ms", "Role", "Trusted", "Risk", "Issues", "Name source", "OS source",
    )

    fun fileName(r: ScanRecord, f: ListFormat) = "shersec_devices_${Fmt.file(r.startedAt)}.${f.ext}"

    fun render(r: ScanRecord, f: ListFormat, labels: Map<String, String>, known: Set<String> = emptySet()): ByteArray = when (f) {
        // The byte-order mark makes Excel open the file as UTF-8.
        ListFormat.CSV -> ("\uFEFF" + csv(r, labels, known)).toByteArray()
        ListFormat.TXT -> txt(r, labels, known).toByteArray()
        ListFormat.JSON -> json(r, labels, known).toString(2).toByteArray()
    }

    private fun sorted(r: ScanRecord) = r.hosts.sortedBy { it.ipSortKey }

    private fun role(h: Host) = when {
        h.isGateway -> "Gateway"
        h.isSelf -> "This phone"
        else -> ""
    }

    private fun issues(h: Host) = h.activeFindings.count { it.severity != Severity.INFO }

    private fun risk(h: Host) = h.worstSeverity?.name?.lowercase()?.replaceFirstChar { it.uppercase() } ?: "None"

    private fun services(h: Host) = h.openPorts.joinToString("; ") { p ->
        "${p.port}/${p.service}" + (p.product?.let { " ($it)" } ?: "")
    }

    // ================================================================== CSV

    /**
     * One quoted cell. Names and banners come from the network, so a cell that a spreadsheet
     * would read as a formula (=, +, -, @) gets a leading apostrophe.
     */
    fun cell(v: String?): String {
        val s = (v ?: "").replace("\r", " ").replace("\n", " ")
        val safe = if (s.isNotEmpty() && s[0] in "=+-@\t") "'$s" else s
        return "\"" + safe.replace("\"", "\"\"") + "\""
    }

    fun csv(r: ScanRecord, labels: Map<String, String>, known: Set<String> = emptySet()): String = buildString {
        appendLine(COLUMNS.joinToString(","))
        sorted(r).forEach { h ->
            appendLine(listOf(
                h.ip, h.hostname, labels.forHost(h), h.mac, h.vendor, h.type.label, h.os,
                h.openPorts.joinToString(" ") { it.port.toString() }, services(h),
                h.latencyMs?.toString(), role(h), if (known.knows(h)) "yes" else "no", risk(h), issues(h).toString(),
                h.nameSource, h.osSource,
            ).joinToString(",") { cell(it) })
        }
    }

    // ================================================================== TXT

    private fun fit(s: String, w: Int) = if (s.length <= w) s else s.take(w - 1) + "…"

    fun txt(r: ScanRecord, labels: Map<String, String>, known: Set<String> = emptySet()): String = buildString {
        val list = sorted(r)
        appendLine("SherSec · device list")
        appendLine("Network    ${r.network.label}${r.network.cidr?.let { if (r.network.ssid != null || r.network.mode != null) " · $it" else "" } ?: ""}")
        r.range?.let { appendLine("Range      $it") }
        r.network.gateway?.let { appendLine("Gateway    $it") }
        appendLine("Started    ${Fmt.dateTime(r.startedAt)}")
        appendLine("Completed  ${r.finishedAt?.let { "${Fmt.dateTime(it)} · ${Fmt.duration(r.durationMs)}" } ?: "not recorded"}")
        appendLine("Policy     ${Templates.byId(r.policy ?: Templates.DISCOVERY.id).name}")
        appendLine("Devices    ${list.size}")
        appendLine()
        val head = listOf("#", "IP", "NAME", "MAC", "VENDOR", "TYPE", "OS", "OPEN PORTS", "RISK")
        val caps = listOf(4, 39, 28, 17, 24, 16, 22, 30, 8)
        val rows = list.mapIndexed { i, h ->
            val ports = h.openPorts.map { it.port }
            listOf(
                "${i + 1}", h.ip, h.title(labels.forHost(h)) ?: "-",
                h.mac ?: "-", h.vendor ?: "-",
                h.type.label,
                h.os ?: "-",
                if (ports.isEmpty()) "-" else ports.take(10).joinToString(" ") + if (ports.size > 10) " +${ports.size - 10}" else "",
                h.worstSeverity?.name ?: "-",
            ).mapIndexed { c, v -> fit(v, caps[c]) }
        }
        val widths = head.indices.map { c -> maxOf(head[c].length, rows.maxOfOrNull { it[c].length } ?: 0) }
        fun line(cells: List<String>) = cells.mapIndexed { c, v -> if (c == cells.lastIndex) v else v.padEnd(widths[c]) }
            .joinToString("  ").trimEnd()
        appendLine(line(head))
        appendLine(line(widths.map { "-".repeat(it) }))
        rows.forEach { appendLine(line(it)) }
        if (rows.isEmpty()) appendLine("No devices.")
    }

    // ================================================================== JSON

    fun json(r: ScanRecord, labels: Map<String, String>, known: Set<String> = emptySet()): JSONObject = JSONObject().apply {
        put("app", "SherSec")
        put("network", JSONObject().apply {
            put("name", r.network.label); put("ssid", r.network.ssid ?: JSONObject.NULL); put("cidr", r.network.cidr ?: JSONObject.NULL)
            put("gateway", r.network.gateway ?: JSONObject.NULL); put("range", r.range ?: JSONObject.NULL)
        })
        put("scan", JSONObject().apply {
            put("startedAt", Fmt.iso(r.startedAt)); put("finishedAt", r.finishedAt?.let { Fmt.iso(it) } ?: JSONObject.NULL)
            put("durationMs", r.durationMs); put("policy", Templates.byId(r.policy ?: Templates.DISCOVERY.id).name)
        })
        put("devices", JSONArray().apply {
            sorted(r).forEach { h ->
                put(JSONObject().apply {
                    put("ip", h.ip); put("hostname", h.hostname ?: JSONObject.NULL); put("label", labels.forHost(h) ?: JSONObject.NULL)
                    put("mac", h.mac ?: JSONObject.NULL); put("vendor", h.vendor ?: JSONObject.NULL); put("type", h.type.label)
                    put("os", h.os ?: JSONObject.NULL)
                    put("openPorts", JSONArray().apply {
                        h.openPorts.forEach { p ->
                            put(JSONObject().put("port", p.port).put("service", p.service).put("product", p.product ?: JSONObject.NULL))
                        }
                    })
                    put("latencyMs", h.latencyMs ?: JSONObject.NULL); put("gateway", h.isGateway); put("self", h.isSelf)
                    put("trusted", known.knows(h)); put("risk", h.worstSeverity?.name ?: JSONObject.NULL); put("issues", issues(h))
                    put("nameSource", h.nameSource ?: JSONObject.NULL); put("osSource", h.osSource ?: JSONObject.NULL)
                })
            }
        })
    }
}
