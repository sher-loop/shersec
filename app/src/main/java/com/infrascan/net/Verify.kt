package com.infrascan.net

import com.infrascan.data.CredentialStore
import com.infrascan.vuln.Family
import com.infrascan.vuln.ScanTemplate

/**
 * Re-runs ONE finding's own safe check against ONE device, live, and says whether the evidence still holds.
 *
 * This is a non-intrusive proof of concept: exactly the same read-only handshakes and GETs the scan already uses
 * (SSH KEXINIT, TLS handshake, SMB negotiate, a Redis INFO, a web GET, ...), no exploit payload, no password
 * guessing, no login beyond what the check itself does. It lets the user tell a real finding from a false positive:
 * a configuration issue that is still live comes back CONFIRMED, a stale one comes back NOT CONFIRMED, and a CVE
 * matched only on a version string is marked VERSION ONLY.
 */
object Verify {
    enum class Status { CONFIRMED, VERSION_ONLY, SUPPRESSED, NOT_CONFIRMED, NEEDS_SCAN, NEEDS_CREDS }

    data class Result(
        val status: Status,
        val headline: String,
        val evidence: String? = null,
        val facts: List<String> = emptyList(),
    )

    /** [host] must be the device as the last scan left it: its open ports drive which checks run. */
    suspend fun finding(host: Host, finding: Finding, template: ScanTemplate, creds: CredentialStore?): Result {
        if (host.openPorts.isEmpty())
            return Result(Status.NEEDS_SCAN, "Run a port scan on ${host.ip} first, then verify.", finding.evidence)

        val local = finding.family == Family.LOCAL.name
        val t = template.copy(serviceChecks = true, credentialed = local)
        val facts = ServiceChecks.collect(host, t, creds)
        val done = ServiceChecks.finish(host, facts, t)
        val hit = done.findings.firstOrNull { it.pluginId == finding.pluginId && (finding.port == null || it.port == finding.port) }
            ?: done.findings.firstOrNull { it.pluginId == finding.pluginId }

        val port = finding.port
        val shown = facts.entries
            .filter { e -> port == null || ".$port." in e.key || e.key.endsWith(".$port") }
            .ifEmpty { facts.entries.toList() }
            .sortedBy { it.key }.take(8)
            .map { "${it.key} = ${it.value.take(160)}" }

        return when {
            hit == null -> Result(Status.NOT_CONFIRMED,
                "Not confirmed now. The live re-check did not find this on ${host.ip}. It may be fixed, or it was a false positive.",
                facts = shown)
            hit.suppressed != null -> Result(Status.SUPPRESSED,
                "Still present, but a rule hides it (${hit.suppressed}).", hit.evidence, shown)
            !hit.confirmed -> Result(Status.VERSION_ONLY,
                "Version match only. The service still reports this version, but a vendor or distro may have back-ported the fix. Check the exact build.",
                hit.evidence, shown)
            else -> Result(Status.CONFIRMED,
                "Confirmed live on ${host.ip}. The safe check still sees it right now.", hit.evidence, shown)
        }
    }

    private val WEB_PORTS = setOf(80, 81, 443, 591, 2080, 2443, 4343, 4433, 4444, 7443, 8000, 8008, 8043,
        8080, 8081, 8088, 8181, 8443, 8843, 8880, 8888, 9000, 9080, 9090, 9443, 10000, 10443)
    private val TLS_PORTS = setOf(443, 4343, 4433, 4444, 7443, 8043, 8443, 8843, 9443, 10443)

    /** The URL to open a web finding (or any web service on a host) in a browser, or null when it is not a web port. */
    fun webUrl(host: Host, port: Int?): String? {
        val p = port ?: return null
        val op = host.openPorts.firstOrNull { it.port == p }
        val isWeb = p in WEB_PORTS || (op != null && ("http" in op.service || op.banner?.startsWith("TLS:") == true))
        if (!isWeb) return null
        val https = p in TLS_PORTS || "https" in (op?.service ?: "") || op?.banner?.startsWith("TLS:") == true
        val path = host.facts["gear.$p.path"] ?: host.facts["http.$p.landing"] ?: "/"
        return "${if (https) "https" else "http"}://${host.ip}:$p$path"
    }
}
