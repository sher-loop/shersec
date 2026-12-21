package com.infrascan.data

import com.infrascan.net.Host
import com.infrascan.net.NetworkSnapshot
import com.infrascan.net.Oui
import com.infrascan.net.ScanRecord
import com.infrascan.net.Subnet
import com.infrascan.net.forHost

/**
 * Finds the MAC of a device given as a MAC, an IP or a name. Android hides most MACs, so the scan on screen often lacks it
 * and one that was typed in before ([saved], see Store.macs) or seen in an earlier scan of the same network helps out.
 */
class MacFinder(
    private val net: NetworkSnapshot?,
    private val hosts: List<Host>,
    private val labels: Map<String, String>,
    private val records: List<ScanRecord>,
    private val saved: Map<String, String>,
) {
    /** [mac] is null when the device is known but its MAC is not. [hostname] and [ip] say under what to save a typed-in MAC. */
    data class Device(val name: String, val mac: String?, val ip: String?, val hostname: String? = null)

    /** Null when [input] is neither a MAC nor an IP nor a device of this network. */
    fun find(input: String): Device? {
        val q = input.trim()
        Oui.find(q)?.let { m ->
            val h = hosts.firstOrNull { it.mac == m }
            return Device(h?.let { name(it) } ?: m, m, h?.ip, h?.hostname)
        }
        val earlier = if (net == null) emptyList() else records.filter { DeviceMemory.sameNetwork(it.network, net) }
            .sortedByDescending { it.startedAt }.flatMap { it.hosts }
        val h = hosts.firstOrNull { matches(it, q) } ?: earlier.firstOrNull { matches(it, q) }
        val ip = h?.ip ?: q.takeIf { Subnet.isValidIp(it) } ?: return null
        val host = h?.hostname
        val mac = h?.mac
            ?: host?.let { saved[it.lowercase()] } ?: saved[ip]
            ?: host?.let { n -> earlier.firstOrNull { it.mac != null && it.hostname.equals(n, true) }?.mac }
            ?: earlier.firstOrNull { it.mac != null && it.ip == ip && (host == null || it.hostname == null || it.hostname.equals(host, true)) }?.mac
        return Device(h?.title(labels.forHost(h)) ?: ip, mac, ip, host)
    }

    private fun matches(h: Host, q: String) = h.ip == q || h.hostname.equals(q, true) || labels.forHost(h).equals(q, true)

    private fun name(h: Host) = h.title(labels.forHost(h)) ?: h.ip
}
