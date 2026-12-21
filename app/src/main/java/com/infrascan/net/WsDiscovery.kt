package com.infrascan.net

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.net.DatagramPacket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLDecoder
import java.util.UUID

/** Text of the first XML element with this name, whatever its namespace prefix. Enough for device descriptions. */
internal fun xmlText(xml: String, tag: String, max: Int = 400): String? =
    Regex("<(?:[\\w.-]+:)?$tag(?:\\s[^>]*)?>([^<]{1,$max})</").find(xml)?.groupValues?.get(1)
        ?.replace("&lt;", "<")?.replace("&gt;", ">")?.replace("&quot;", "\"")?.replace("&apos;", "'")?.replace("&#39;", "'")?.replace("&amp;", "&")
        ?.trim()?.ifEmpty { null }

/**
 * WS-Discovery (UDP 3702): how Windows 10/11 computers, network printers and ONVIF cameras announce themselves. A probe
 * finds them; cameras name themselves in the answer, the others in one read-only metadata request.
 */
object WsDiscovery {
    data class Match(val types: String, val scopes: List<String>, val urls: List<String>, val endpoint: String)

    private fun probe() = "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" " +
        "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><soap:Header>" +
        "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>" +
        "<wsa:MessageID>urn:uuid:${UUID.randomUUID()}</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"

    private fun metadataRequest(to: String) = "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" " +
        "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\"><soap:Header><wsa:To>$to</wsa:To>" +
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action><wsa:MessageID>urn:uuid:${UUID.randomUUID()}</wsa:MessageID>" +
        "<wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>" +
        "</soap:Header><soap:Body/></soap:Envelope>"

    fun parse(xml: String): Match? {
        if ("ProbeMatch" !in xml) return null
        val body = xml.substring(xml.indexOf("Body").coerceAtLeast(0))
        return Match(
            xmlText(body, "Types").orEmpty(),
            xmlText(body, "Scopes", 6000).orEmpty().split(Regex("\\s+")).filter { it.isNotEmpty() },
            xmlText(body, "XAddrs", 2000).orEmpty().split(Regex("\\s+")).filter { it.startsWith("http://") },
            xmlText(body, "Address").orEmpty(),
        )
    }

    suspend fun discover(windowMs: Int, localIp: String?): Map<String, NameHint> = coroutineScope {
        val found = LinkedHashMap<String, Match>()
        runCatching {
            NameResolvers.lanSocket(localIp).use { s ->
                val group = InetAddress.getByName("239.255.255.250")
                NameResolvers.exchange(s, listOf(windowMs * 35 / 100, windowMs * 65 / 100), send = {
                    val b = probe().toByteArray()
                    runCatching { s.send(DatagramPacket(b, b.size, group, 3702)) }
                    1
                }) { p ->
                    val ip = p.address.hostAddress ?: return@exchange
                    if (ip !in found) parse(String(p.data, 0, p.length))?.let { found[ip] = it }
                }
            }
        }
        found.map { (ip, m) -> async(NET) { ip to describe(ip, m) } }.awaitAll().toMap()
    }

    /** Cameras say it all in the scopes; for computers and printers the metadata document is read from the device itself. */
    internal fun describe(ip: String, m: Match): NameHint {
        fun scope(k: String) = m.scopes.firstOrNull { it.contains("onvif.org/$k/", true) }
            ?.let { s -> runCatching { URLDecoder.decode(s.substring(s.indexOf("/$k/", ignoreCase = true) + k.length + 2), "UTF-8") }.getOrNull() }?.ifBlank { null }
        if (m.scopes.any { "onvif.org" in it } || "NetworkVideoTransmitter" in m.types) {
            val model = scope("hardware")
            return NameHint(scope("name") ?: model, "ONVIF", scope("mac")?.let { Oui.normalize(it) },
                buildMap { put("WS-Discovery", "network camera (ONVIF)"); model?.let { put("Model", it) } })
        }
        val url = m.urls.firstOrNull { runCatching { URL(it).host == ip }.getOrDefault(false) }
        return fromMetadata(m.types, url?.let { fetch(it, m.endpoint) }.orEmpty())
    }

    internal fun fromMetadata(types: String, xml: String): NameHint {
        // "DESKTOP-ABC/Workgroup:WORKGROUP" or "PC7/Domain:CORP"
        xmlText(xml, "Computer")?.let { c ->
            val group = c.substringAfter('/', "").substringAfter(':', "")
            return NameHint(c.substringBefore('/').substringBefore('\\'), "WS-Discovery", null,
                buildMap { put("WS-Discovery", "Windows computer"); if (group.isNotBlank()) put("Workgroup", group) })
        }
        val kind = when { "Computer" in types -> "Windows computer"; "Print" in types -> "printer"; "Scan" in types -> "scanner"; else -> null }
        if (kind == "Windows computer") return NameHint(info = mapOf("WS-Discovery" to kind))
        return NameHint(xmlText(xml, "FriendlyName"), "WS-Discovery", null, buildMap {
            kind?.let { put("WS-Discovery", it) }
            xmlText(xml, "Manufacturer")?.let { put("Manufacturer", it) }
            xmlText(xml, "ModelName")?.let { put("Model", it) }
        })
    }

    private fun fetch(url: String, endpoint: String): String? = runCatching {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 900; c.readTimeout = 1500
        c.instanceFollowRedirects = false
        c.requestMethod = "POST"; c.doOutput = true
        c.setRequestProperty("Content-Type", "application/soap+xml")
        c.setRequestProperty("User-Agent", Checks.UA)
        c.outputStream.use { it.write(metadataRequest(endpoint.filter { ch -> ch !in "<>&\"" }).toByteArray()) }
        c.inputStream.bufferedReader().use { r -> CharArray(64_000).let { b -> String(b, 0, r.readFully(b)) } }
    }.getOrNull()
}
