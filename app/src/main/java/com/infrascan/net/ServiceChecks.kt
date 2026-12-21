package com.infrascan.net

import com.infrascan.data.CredentialStore
import com.infrascan.vuln.Family
import com.infrascan.vuln.Products
import com.infrascan.vuln.ScanTemplate
import com.infrascan.vuln.Vuln
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

/**
 * Runs the non-intrusive checks that fit each open port (SSH algorithms, TLS certificate, HTTP
 * headers, SMB dialect/signing, RDP NLA, ...) and folds the results into the host record.
 */
object ServiceChecks {
    fun isTls(p: OpenPort) = p.banner?.startsWith("TLS:") == true || p.service == "https" || p.service.startsWith("ssl/")

    fun isHttp(p: OpenPort): Boolean {
        val b = p.banner.orEmpty()
        return b.startsWith("HTTP/") || "| HTTP/" in b || p.service.contains("http")
    }

    /** Facts for one host. Every check has its own socket timeouts, so this always ends. */
    suspend fun collect(h: Host, t: ScanTemplate, creds: CredentialStore?): Map<String, String> = coroutineScope {
        val ip = h.ip
        val jobs = ArrayList<Deferred<Map<String, String>>>()
        fun go(block: () -> Map<String, String>) {
            jobs += async(NET) { runCatching(block).getOrDefault(emptyMap()) }
        }
        go { Checks.ttl(ip)?.let { mapOf("ttl" to it.toString()) }.orEmpty() }
        if (t.serviceChecks) for (p in h.openPorts) {
            val b = p.banner.orEmpty()
            val tls = isTls(p)
            if (b.startsWith("SSH-")) go { Checks.ssh(ip, p.port) }
            if (b.startsWith("RFB ")) go { Checks.vnc(ip, p.port) }
            if (tls) go { Checks.tls(ip, p.port) }
            // Firewall and controller admin ports are web pages even when the quick banner probe missed the HTTP part.
            if (t.webChecks && (isHttp(p) || (tls && p.port in Banner.GEAR_TLS_PORTS))) go { Checks.web(ip, p.port, tls, deep = true) }
            when (p.port) {
                445 -> go { Checks.smb(ip) }
                3389 -> go { Checks.rdp(ip, p.port) }
                6379 -> go { Checks.redis(ip, p.port) }
                11211 -> go { Checks.memcached(ip, p.port) }
                9200 -> go { Checks.elasticsearch(ip, p.port) }
                2375 -> go { Checks.docker(ip, p.port) }
            }
        }
        val out = LinkedHashMap<String, String>()
        jobs.awaitAll().forEach { out.putAll(it) }
        // Network gear: SNMP details, Ubiquiti discovery and the maker's VPN portal, once the pages and certificates are in.
        if (t.serviceChecks && Family.NETWORK in t.families) out.putAll(Gear.collect(h.copy(facts = h.facts + out)))
        if (t.credentialed && creds != null) out.putAll(credentialed(h, creds))
        out
    }

    /** SSH credentialed audit if a saved credential covers this host and it runs SSH. */
    fun credentialed(h: Host, creds: CredentialStore): Map<String, String> {
        val port = h.openPorts.firstOrNull { it.banner?.startsWith("SSH-") == true }?.port ?: return emptyMap()
        val c = runCatching { creds.forHost(h.ip) }.getOrNull() ?: return emptyMap()
        val r = SshAudit.run(h.ip, port, c, creds)
        return r.facts + listOfNotNull(r.error?.let { "cred.error" to it }, r.fingerprint?.let { "cred.hostkey" to it })
    }

    /**
     * New facts in, finished host out: products per port, OS, a name from SMB or Remote Desktop when
     * nothing else named the host, device type and findings.
     */
    fun finish(h0: Host, facts: Map<String, String>?, t: ScanTemplate, keepCred: Boolean = true): Host {
        var h = h0
        if (facts != null) {
            val kept = if (keepCred && facts.keys.none { it.startsWith("cred.") }) h.facts.filterKeys { it.startsWith("cred.") || it.startsWith("pkg.") } else emptyMap()
            h = h.copy(facts = kept + facts)
        }
        h = h.copy(openPorts = h.openPorts.map { p ->
            val text = listOfNotNull(p.banner, h.facts["ver.${p.port}"]).joinToString(" | ")
            p.copy(product = Products.detect(text).firstOrNull()?.label ?: p.product)
        })
        if (h.hostname == null) {
            val rdp = h.facts.entries.firstOrNull { it.key.startsWith("rdp.") && it.key.endsWith(".name") }?.value
            DeviceNames.pick(h.ip, listOf(NameHint(h.facts["smb.dnsName"], "SMB"), NameHint(h.facts["smb.netbios"], "SMB"),
                NameHint(rdp, "RDP certificate"), NameHint(h.facts["ubnt.name"], "Ubiquiti discovery")))
                ?.let { (name, src) -> h = h.copy(hostname = name, nameSource = src) }
        }
        // Ubiquiti discovery tells the MAC, which Android hides.
        if (h.mac == null) h.facts["ubnt.mac"]?.takeIf { Oui.plausible(it) }?.let { m -> h = h.copy(mac = m, vendor = h.vendor ?: Oui.vendor(m)) }
        Gear.identify(h)?.let { g -> h = h.copy(extra = Gear.extras(h, g)) }
        if (!h.isSelf) OsGuess.guess(h)?.let { (os, src) -> h = h.copy(os = os, osSource = src) }
        h = h.copy(type = Classifier.guess(h))
        return h.copy(findings = Vuln.evaluate(h, t))
    }
}
