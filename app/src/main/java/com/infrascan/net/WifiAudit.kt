package com.infrascan.net

import com.infrascan.vuln.Family
import com.infrascan.vuln.Vuln
import org.json.JSONArray
import org.json.JSONObject

/** One network the phone's Wi-Fi radio heard. */
data class WifiNet(
    /** null = hidden network. */
    val ssid: String?,
    val bssid: String,
    val vendor: String? = null,
    val security: String,
    /** Android's capability string, e.g. "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]". */
    val caps: String,
    val frequencyMhz: Int = 0,
    val rssi: Int = 0,
    val standard: String? = null,
    val connected: Boolean = false,
) {
    val band: String get() = when {
        frequencyMhz >= 5925 -> "6 GHz"
        frequencyMhz >= 4900 -> "5 GHz"
        frequencyMhz > 0 -> "2.4 GHz"
        else -> ""
    }
    val wps: Boolean get() = "[WPS" in caps.uppercase()

    fun toJson() = JSONObject().apply {
        ssid?.let { put("ssid", it) }; put("bssid", bssid); vendor?.let { put("vendor", it) }
        put("security", security); put("caps", caps); put("freq", frequencyMhz); put("rssi", rssi)
        standard?.let { put("standard", it) }; if (connected) put("connected", true)
    }

    companion object {
        fun fromJson(o: JSONObject) = WifiNet(
            o.optString("ssid").ifEmpty { null }, o.getString("bssid"), o.optString("vendor").ifEmpty { null },
            o.optString("security", "Unknown"), o.optString("caps"), o.optInt("freq"), o.optInt("rssi"),
            o.optString("standard").ifEmpty { null }, o.optBoolean("connected"),
        )
    }
}

/** The Wi-Fi around the phone during a scan: the networks heard and what is wrong with the phone's own network. */
data class WifiAudit(
    val at: Long,
    /** The network the phone was on. */
    val ssid: String?,
    val networks: List<WifiNet>,
    val findings: List<Finding>,
) {
    val connected: WifiNet? get() = networks.firstOrNull { it.connected }
    /** Access points of the phone's own network (same name). */
    val own: List<WifiNet> get() = if (ssid == null) listOfNotNull(connected) else networks.filter { it.ssid == ssid }
    val active: List<Finding> get() = findings.filter { it.active }

    fun toJson() = JSONObject().apply {
        put("at", at); ssid?.let { put("ssid", it) }
        put("networks", JSONArray().apply { networks.forEach { put(it.toJson()) } })
        put("findings", JSONArray().apply { findings.forEach { put(it.toJson()) } })
    }

    companion object {
        fun fromJson(o: JSONObject): WifiAudit {
            val n = o.optJSONArray("networks") ?: JSONArray()
            val f = o.optJSONArray("findings") ?: JSONArray()
            return WifiAudit(
                o.optLong("at"), o.optString("ssid").ifEmpty { null },
                (0 until n.length()).map { WifiNet.fromJson(n.getJSONObject(it)) },
                (0 until f.length()).map { Finding.fromJson(f.getJSONObject(it)) },
            )
        }

        /** Short security name from Android's capability string. */
        fun security(caps: String): String {
            val c = caps.uppercase()
            val rsn = "RSN" in c || "WPA2" in c
            val wpa1 = "[WPA-" in c
            return when {
                "OWE" in c -> "Enhanced Open (OWE)"
                "SUITE_B" in c || "SUITE-B" in c || ("EAP" in c && ("SHA256" in c && "MFPR" in c)) -> "WPA3-Enterprise"
                "EAP" in c -> if (rsn) "WPA2-Enterprise" else "WPA-Enterprise"
                "SAE" in c && "PSK" in c -> "WPA2/WPA3-Personal"
                "SAE" in c -> "WPA3-Personal"
                "PSK" in c && rsn && wpa1 -> "WPA/WPA2-Personal"
                "PSK" in c && rsn -> "WPA2-Personal"
                "PSK" in c -> "WPA-Personal"
                "WEP" in c -> "WEP"
                else -> "Open"
            }
        }

        /** 0 = nothing, 1 = encrypted without a password or with WEP, 2 = WPA, 3 = WPA2 or better. */
        private fun strength(sec: String): Int = when {
            sec == "Open" -> 0
            sec == "WEP" || sec.startsWith("Enhanced Open") -> 1
            sec == "WPA-Personal" || sec == "WPA-Enterprise" -> 2
            else -> 3
        }

        private fun finding(id: String, sev: Severity, title: String, detail: String, solution: String, evidence: String,
                            cvss: Double? = null, cves: List<String> = emptyList(), seeAlso: List<String> = emptyList()) = Finding(
            severity = sev, title = title, detail = detail, pluginId = id, family = Family.WIFI.name, cvss = cvss, cves = cves,
            priority = Vuln.priority(cvss, sev, false, null, 0.0, true), solution = solution, seeAlso = seeAlso, evidence = evidence,
        )

        private fun label(n: WifiNet) = "${n.ssid?.let { "'$it'" } ?: "hidden"} ${n.bssid}" + (n.vendor?.let { " ($it)" } ?: "")

        /**
         * Rates what was heard. [ssid] and [bssid] are the network the phone is on; Android may hide the BSSID, and then
         * the strongest access point with that name stands for it.
         */
        fun of(at: Long, heard: List<WifiNet>, ssid: String?, bssid: String?): WifiAudit {
            val name = ssid?.removeSurrounding("\"")?.takeUnless { it.isBlank() || it == "<unknown ssid>" }
            var nets = heard.distinctBy { it.bssid.lowercase() }.sortedByDescending { it.rssi }
            val by = bssid?.takeUnless { it == "02:00:00:00:00:00" }
            val current = nets.firstOrNull { by != null && it.bssid.equals(by, true) }
                ?: nets.firstOrNull { name != null && it.ssid == name }
            nets = nets.map { it.copy(connected = it === current) }
            val cur = nets.firstOrNull { it.connected }
            val own = if (name == null) listOfNotNull(cur) else nets.filter { it.ssid == name }
            val out = ArrayList<Finding>()
            if (cur != null) {
                val caps = cur.caps.uppercase()
                val ev = "${label(cur)}: ${cur.caps}"
                when (cur.security) {
                    "Open" -> out += finding("IS-WIFI-OPEN", Severity.HIGH, "Your Wi-Fi has no encryption",
                        "Anyone nearby can join this network and read the traffic of the devices on it.",
                        "Turn on WPA2-Personal (AES) or WPA3 on the access point. Put guests on a separate network.", ev, 7.5)
                    "WEP" -> out += finding("IS-WIFI-WEP", Severity.HIGH, "Your Wi-Fi uses WEP",
                        "WEP keys can be cracked in minutes from captured traffic.",
                        "Switch the access point to WPA2-Personal (AES) or WPA3; replace it if it can't.", ev, 7.5)
                    "WPA-Personal", "WPA-Enterprise" -> out += finding("IS-WIFI-WPA1", Severity.MEDIUM, "Your Wi-Fi uses old WPA (TKIP)",
                        "The first WPA version relies on TKIP, which has known attacks and is no longer allowed by the Wi-Fi standard.",
                        "Switch the access point to WPA2 (AES) or WPA3.", ev, 5.3)
                }
                if ("TKIP" in caps && cur.security !in setOf("WPA-Personal", "WPA-Enterprise", "Open", "WEP")) out += finding("IS-WIFI-TKIP", Severity.LOW,
                    "Your Wi-Fi still allows TKIP", "Old TKIP encryption is still offered next to AES, which weakens older devices and slows the network.",
                    "Set the encryption to AES (CCMP) only.", ev, 3.1)
                if ("SAE" in caps && "PSK" in caps) out += finding("IS-WIFI-TRANSITION", Severity.LOW, "WPA3 transition mode",
                    "Devices can be pushed down to WPA2, where the password can be guessed offline from a captured handshake.",
                    "Use WPA3 only when all devices support it, or keep a long random password.", ev, 3.1)
                val reportsPmf = nets.any { "[MFPC" in it.caps.uppercase() || "[MFPR" in it.caps.uppercase() }
                if (reportsPmf && cur.security in setOf("WPA2-Personal", "WPA/WPA2-Personal", "WPA2-Enterprise") && "[MFPC" !in caps && "[MFPR" !in caps)
                    out += finding("IS-WIFI-PMF", Severity.LOW, "Wi-Fi management frames are not protected",
                        "Without PMF (802.11w), anyone nearby can disconnect devices with forged deauthentication frames.",
                        "Turn on Protected Management Frames (802.11w) on the access point.", ev, 3.1)
            }
            own.filter { it.wps }.takeIf { it.isNotEmpty() }?.let { w ->
                out += finding("IS-WIFI-WPS", Severity.MEDIUM, "WPS is on",
                    "The 8-digit WPS PIN can be guessed in hours on many access points, which gives away the Wi-Fi password.",
                    "Turn WPS off on the access point.", w.take(4).joinToString("; ") { label(it) } + if (w.size > 4) " and ${w.size - 4} more" else "",
                    5.3, listOf("CVE-2011-5053"), listOf("https://nvd.nist.gov/vuln/detail/CVE-2011-5053"))
            }
            if (name != null && cur != null && strength(cur.security) >= 3) {
                val twins = nets.filter { it.ssid == name && strength(it.security) < 3 }
                if (twins.isNotEmpty()) out += finding("IS-WIFI-TWIN", Severity.MEDIUM, "A weaker network uses your Wi-Fi's name",
                    "Another access point sends the name '$name' with weaker security. It may be a fake access point set up to catch " +
                        "devices and passwords (evil twin), or a badly set up access point of your own.",
                    "Find the device with this BSSID and remove it or give it the same security.",
                    twins.take(3).joinToString("; ") { "${label(it)} ${it.security}, ${it.rssi} dBm" }, 6.5)
            }
            val others = nets.filter { it.ssid == null || it.ssid != name }
            fun nearby(id: String, title: String, detail: String, list: List<WifiNet>) {
                if (list.isEmpty()) return
                val names = list.mapNotNull { it.ssid }.distinct()
                out += finding(id, Severity.INFO, title, detail, "Make sure your devices don't join these networks automatically.",
                    "${list.size}: " + names.take(5).joinToString(", ") + if (names.size > 5) " ..." else "")
            }
            nearby("IS-WIFI-NEAR-OPEN", "Open Wi-Fi networks nearby", "Devices that join them send their traffic without Wi-Fi encryption.",
                others.filter { it.security == "Open" })
            nearby("IS-WIFI-NEAR-WEP", "WEP networks nearby", "These networks use encryption that is cracked in minutes.",
                others.filter { it.security == "WEP" })
            nearby("IS-WIFI-NEAR-WPS", "Nearby networks with WPS on", "Their WPS PIN can often be guessed, which gives away the password.",
                others.filter { it.wps })
            return WifiAudit(at, name, nets, out.sortedByDescending { it.severity.ordinal })
        }
    }
}
