package com.infrascan.data

import com.infrascan.net.Classifier
import com.infrascan.net.DeviceType
import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.ScanRecord

/**
 * Names and MACs from earlier scans, for devices that stay silent this time: asleep, or their reply got lost on Wi-Fi.
 * A MAC always identifies the device. An address does so only for a day, on the same network, and when nothing found now
 * contradicts it, because the router may have given the address to something else.
 */
class DeviceMemory(records: List<ScanRecord>, net: NetworkSnapshot, now: Long = System.currentTimeMillis()) {
    private val nameByMac = HashMap<String, Host>()
    private val nameByIp = HashMap<String, Host>()
    private val macByIp = HashMap<String, Host>()

    init {
        records.sortedByDescending { it.startedAt }.forEach { r ->
            val recent = now - r.startedAt <= MAX_AGE_MS && sameNetwork(r.network, net)
            r.hosts.forEach { h ->
                // Only what a scan heard itself counts, so a remembered name cannot keep itself alive.
                val named = h.hostname != null && h.nameSource != SOURCE
                val hasMac = h.mac != null && MAC_FROM !in h.extra
                if (!h.isSelf) {
                    if (named && hasMac) nameByMac.putIfAbsent(h.mac!!, h)
                    if (recent && named) nameByIp.putIfAbsent(h.ip, h)
                    if (recent && hasMac) macByIp.putIfAbsent(h.ip, h)
                }
            }
        }
    }

    /** The hosts that could be completed, with their remembered name or MAC filled in. */
    fun fill(hosts: List<Host>): List<Host> {
        val names = hosts.mapNotNullTo(HashSet()) { it.hostname?.lowercase() }
        val macs = hosts.mapNotNullTo(HashSet()) { it.mac }
        return hosts.filter { !it.isSelf }.mapNotNull { h0 ->
            var h = h0
            if (h.mac == null) macByIp[h.ip]?.takeIf { agrees(h, it) && macs.add(it.mac!!) }?.let { old ->
                h = h.copy(mac = old.mac, vendor = h.vendor ?: old.vendor, extra = h.extra + (MAC_FROM to SOURCE))
            }
            if (h.hostname == null) {
                val old = h.mac?.let { nameByMac[it] } ?: nameByIp[h.ip]?.takeIf { agrees(h, it) }
                // A name that another device answers to now has moved with that device.
                if (old != null && names.add(old.hostname!!.lowercase())) h = h.copy(hostname = old.hostname, nameSource = SOURCE)
            }
            if (h == h0) null else h.copy(type = Classifier.guess(h))
        }
    }

    private fun agrees(h: Host, old: Host): Boolean {
        if (h.isGateway != old.isGateway) return false
        if (h.mac != null && old.mac != null && h.mac != old.mac) return false
        if (h.hostname != null && old.hostname != null && !h.hostname.equals(old.hostname, true)) return false
        val a = kind(h.type); val b = kind(old.type)
        if (a != null && b != null && a != b) return false
        val w = h.os?.contains("Windows"); val v = old.os?.contains("Windows")
        return w == null || v == null || w == v
    }

    /** Computers, servers and storage are easily mistaken for one another, so they count as one kind. */
    private fun kind(t: DeviceType): DeviceType? = when (t) {
        DeviceType.UNKNOWN -> null
        DeviceType.SERVER, DeviceType.NAS -> DeviceType.COMPUTER
        else -> t.group
    }

    companion object {
        const val SOURCE = "earlier scan"
        const val MAC_FROM = "MAC from"
        private const val MAX_AGE_MS = 24 * 3_600_000L

        /** Same network, also when the phone moved to another access point or band of it. */
        fun sameNetwork(a: NetworkSnapshot, b: NetworkSnapshot): Boolean =
            a.networkKey == b.networkKey || (a.ssid != null && a.ssid == b.ssid && a.cidr == b.cidr)
    }
}
