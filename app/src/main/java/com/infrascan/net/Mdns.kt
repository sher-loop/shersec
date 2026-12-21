package com.infrascan.net

import java.net.DatagramPacket
import java.net.InetAddress

/** Multicast DNS service browsing (Bonjour / Avahi): host names, services, models and sometimes the MAC. */
object Mdns {
    private const val META = "_services._dns-sd._udp.local"
    private val SERVICES = listOf(
        META, "_http._tcp.local", "_ipp._tcp.local", "_printer._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local",
        "_raop._tcp.local", "_smb._tcp.local", "_workstation._tcp.local", "_device-info._tcp.local", "_companion-link._tcp.local",
        "_spotify-connect._tcp.local", "_hap._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local", "_androidtvremote2._tcp.local",
        "_amzn-wplay._tcp.local", "_rtsp._tcp.local", "_homekit._tcp.local",
    )
    /** Names such as "Living Room" are best taken from these services, in this order. */
    private val FRIENDLY = listOf("_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_googlecast._tcp", "_androidtvremote2._tcp",
        "_ipp._tcp", "_printer._tcp", "_hap._tcp", "_device-info._tcp", "_smb._tcp", "_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_http._tcp")

    /** A record and the address of the device that sent it. */
    data class Seen(val from: String, val r: Dns.Record)

    /**
     * Browses for [windowMs], asking three times because Wi-Fi drops multicast and sleeping devices miss it. Later rounds
     * also ask for service types and hosts that came up in the first answers.
     */
    fun browse(windowMs: Int, localIp: String?): Map<String, NameHint> {
        val seen = ArrayList<Seen>()
        runCatching {
            NameResolvers.lanSocket(localIp).use { s ->
                s.timeToLive = 255
                val group = InetAddress.getByName("224.0.0.251")
                NameResolvers.exchange(s, listOf(windowMs * 25 / 100, windowMs * 30 / 100, windowMs * 45 / 100), send = {
                    val ask = SERVICES.map { it to 12 } + followUps(seen)
                    ask.chunked(6).forEach { c ->
                        val q = Dns.query(*c.toTypedArray())
                        runCatching { s.send(DatagramPacket(q, q.size, group, 5353)) }
                    }
                    ask.size
                }) { p ->
                    val from = p.address.hostAddress ?: return@exchange
                    if (seen.size < 20_000) Dns.parse(p.data, p.length).forEach { seen += Seen(from, it) }
                }
            }
        }
        return assemble(seen)
    }

    /** Service types we did not ask for yet, and services whose host is still unknown. */
    internal fun followUps(seen: List<Seen>): List<Pair<String, Int>> {
        val ptr = seen.filter { it.r.type == 12 && it.r.data.endsWith(".local", true) }
        val types = ptr.filter { it.r.name.equals(META, true) }.map { it.r.data }.filter { t -> SERVICES.none { it.equals(t, true) } }
        val hasHost = seen.filter { it.r.type == 33 }.mapTo(HashSet()) { it.r.name.lowercase() }
        val instances = ptr.filter { !it.r.name.equals(META, true) && it.r.data.lowercase() !in hasHost }.map { it.r.data }
        return types.distinct().take(24).map { it to 12 } + instances.distinct().take(48).map { it to 33 }
    }

    private class Device {
        var host: String? = null
        var friendly: String? = null
        var mac: String? = null
        val services = LinkedHashSet<String>()
        val instances = LinkedHashMap<String, String>()
        val info = LinkedHashMap<String, String>()
    }

    private val RAOP = Regex("^([0-9A-Fa-f]{12})@(.+)$")
    private val WORKSTATION = Regex("^(.+?) \\[([0-9A-Fa-f:]{17})]$")

    /**
     * Puts the records back together per device. A service belongs to the host its SRV record points to, which is not always
     * the sender: routers with an mDNS repeater answer for devices on other networks.
     */
    fun assemble(seen: List<Seen>): Map<String, NameHint> {
        val addrs = HashMap<String, LinkedHashSet<String>>() // host name -> IPv4 addresses
        val names = HashMap<String, String>() // lower case -> as written
        val target = HashMap<String, String>() // service instance -> host name
        seen.forEach { (_, r) ->
            when (r.type) {
                1 -> if (r.data.isNotEmpty() && r.name.endsWith(".local", true)) {
                    addrs.getOrPut(r.name.lowercase()) { LinkedHashSet() } += r.data
                    names[r.name.lowercase()] = r.name
                }
                33 -> r.data.substringBeforeLast(':').let { target[r.name.lowercase()] = it.lowercase(); names.putIfAbsent(it.lowercase(), it) }
            }
        }
        val out = LinkedHashMap<String, Device>()
        fun dev(ip: String) = out.getOrPut(ip) { Device() }
        fun ipOf(host: String?, from: String): String = host?.let { addrs[it] }?.let { if (from in it) from else it.first() } ?: from
        fun ipOfInstance(name: String, from: String) = ipOf(target[name.lowercase()], from)
        fun learnMac(d: Device, raw: String?) {
            if (d.mac == null) d.mac = raw?.let { Oui.normalize(it) }?.takeUnless { Oui.isRandomized(it) }
        }

        seen.forEach { (from, _) -> dev(from) }
        addrs.forEach { (host, ips) -> ips.forEach { dev(it).host = names.getValue(host).dropLast(".local".length) } }
        seen.forEach { (from, r) ->
            when (r.type) {
                12 -> if (!r.name.equals(META, true) && r.name.endsWith(".local", true)) {
                    val d = dev(ipOfInstance(r.data, from))
                    val svc = r.name.dropLast(".local".length)
                    d.services += svc
                    var inst = r.data.removeSuffix("." + r.name)
                    RAOP.find(inst)?.let { m -> learnMac(d, m.groupValues[1]); inst = m.groupValues[2] }
                    WORKSTATION.find(inst)?.let { m -> learnMac(d, m.groupValues[2]); inst = m.groupValues[1] }
                    if (inst.isNotBlank() && !DeviceNames.looksGenerated(inst)) d.instances.putIfAbsent(svc, inst)
                }
                16 -> {
                    val d = dev(ipOfInstance(r.name, from))
                    r.data.split(';').forEach { kv ->
                        val v = kv.substringAfter('=', "").trim()
                        if (v.isNotEmpty()) when (kv.substringBefore('=').lowercase()) {
                            "md", "model", "ty", "usb_mdl" -> d.info["Model"] = v
                            "fn" -> d.friendly = v
                            "manufacturer", "usb_mfg", "vendor" -> d.info["Manufacturer"] = v
                            "deviceid", "mac", "mac_address", "macaddress" -> learnMac(d, v.substringBefore('|'))
                        }
                    }
                }
                28 -> learnMac(dev(ipOf(r.name.lowercase(), from)), macFromIpv6(r.data))
                33 -> {
                    // Some devices send no address record; then the sender is the host.
                    val host = r.data.substringBeforeLast(':')
                    if (host.lowercase() !in addrs && host.endsWith(".local", true)) dev(from).let { if (it.host == null) it.host = host.dropLast(".local".length) }
                }
            }
        }
        return out.mapValues { (_, d) ->
            val friendly = d.friendly ?: FRIENDLY.firstNotNullOfOrNull { d.instances[it] } ?: d.instances.values.firstOrNull()
            if (d.services.isNotEmpty()) d.info["mDNS"] = d.services.joinToString(", ")
            val host = d.host?.takeUnless { friendly != null && DeviceNames.looksGenerated(it) }
            NameHint(host ?: friendly, if (host != null) "mDNS" else "mDNS service", d.mac, d.info)
        }
    }

    /** The MAC inside an EUI-64 IPv6 address (…xx:ff:fe:xx…); null for the random addresses phones and Windows use. */
    fun macFromIpv6(addr: String): String? {
        val g = addr.split(':').map { it.toIntOrNull(16) ?: return null }
        if (g.size != 8 || g[5] and 0xff != 0xff || g[6] shr 8 != 0xfe) return null
        val b = listOf((g[4] shr 8) xor 0x02, g[4] and 0xff, g[5] shr 8, g[6] and 0xff, g[7] shr 8, g[7] and 0xff)
        return Oui.normalize(b.joinToString(":") { "%02X".format(it) })
    }
}
