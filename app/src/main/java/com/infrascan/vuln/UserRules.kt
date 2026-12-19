package com.infrascan.vuln

import com.infrascan.net.Severity
import org.json.JSONArray
import org.json.JSONObject

enum class RuleAction(val label: String) { RECAST("Change severity"), ACCEPT("Accept risk"), SNOOZE("Snooze") }

/**
 * A user rule for one plugin, like Nessus "recast / accept" rules. `host` is a host key (MAC or IP);
 * null applies to every host.
 */
data class UserRule(
    val id: Long,
    val pluginId: String,
    val title: String,
    val action: RuleAction,
    val host: String? = null,
    val severity: Severity? = null,
    val until: Long? = null,
    val note: String? = null,
) {
    fun activeAt(now: Long) = action != RuleAction.SNOOZE || (until != null && until > now)

    fun toJson() = JSONObject().apply {
        put("id", id); put("pluginId", pluginId); put("title", title); put("action", action.name)
        host?.let { put("host", it) }; severity?.let { put("severity", it.name) }
        until?.let { put("until", it) }; note?.let { put("note", it) }
    }

    companion object {
        fun fromJson(o: JSONObject) = UserRule(
            id = o.getLong("id"), pluginId = o.getString("pluginId"), title = o.optString("title"),
            action = runCatching { RuleAction.valueOf(o.getString("action")) }.getOrDefault(RuleAction.ACCEPT),
            host = o.optString("host").ifEmpty { null },
            severity = o.optString("severity").ifEmpty { null }?.let { runCatching { Severity.valueOf(it) }.getOrNull() },
            until = if (o.has("until")) o.getLong("until") else null,
            note = o.optString("note").ifEmpty { null },
        )

        fun listToJson(l: List<UserRule>) = JSONArray().apply { l.forEach { put(it.toJson()) } }

        fun listFromJson(a: JSONArray?): List<UserRule> =
            a?.let { (0 until it.length()).mapNotNull { i -> runCatching { fromJson(it.getJSONObject(i)) }.getOrNull() } }.orEmpty()
    }
}
