package com.infrascan.net

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import java.net.Inet4Address
import java.net.NetworkInterface

object NetInfo {

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun snapshot(ctx: Context): NetworkSnapshot {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val nets = cm.allNetworks.toList()

        // Prefer the Wi-Fi / Ethernet network: that's the LAN we want to scan even when
        // mobile data is the default route.
        val lanNet = nets.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.let {
                it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    it.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            } == true
        }
        val caps = lanNet?.let { cm.getNetworkCapabilities(it) }
        val lp: LinkProperties? = lanNet?.let { cm.getLinkProperties(it) }
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        val v4 = lp?.linkAddresses?.firstOrNull { it.address is Inet4Address }
        var localIp = v4?.address?.hostAddress
        var prefix = v4?.prefixLength ?: 24
        var gateway = lp?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress
            ?: if (isWifi) wm.dhcpInfo?.gateway?.takeIf { it != 0 }?.let { intLe(it) } else null
        var mode: String? = null
        var dnsSource = lp

        if (localIp == null) {
            // Not a client of any LAN. Is this phone sharing its connection (hotspot / USB / Bluetooth)?
            // Tethering interfaces are not ConnectivityManager networks, so look at the raw interfaces.
            val managed = nets.mapNotNull { cm.getLinkProperties(it)?.interfaceName }.toSet()
            tetherInterface(managed)?.let { t ->
                localIp = t.ip
                prefix = t.prefix
                gateway = t.ip // clients route through us
                mode = t.mode
            }
            dnsSource = cm.activeNetwork?.let { cm.getLinkProperties(it) }
        }
        val dns = dnsSource?.dnsServers.orEmpty()
            .sortedBy { if (it is Inet4Address) 0 else 1 }
            .mapNotNull { it.hostAddress?.substringBefore('%') }

        var ssid: String? = null
        var bssid: String? = null
        var rssi: Int? = null
        var speed: Int? = null
        var freq: Int? = null
        var security: String? = null
        if (isWifi) {
            val info: WifiInfo? = (caps?.transportInfo as? WifiInfo) ?: wm.connectionInfo
            info?.let {
                ssid = it.ssid?.trim('"')?.takeUnless { s -> s == "<unknown ssid>" || s.isBlank() }
                bssid = it.bssid?.takeUnless { b -> b == "02:00:00:00:00:00" }?.uppercase()
                rssi = it.rssi.takeIf { r -> r > -127 && r != 0 }
                speed = it.linkSpeed.takeIf { s -> s > 0 }
                freq = it.frequency.takeIf { f -> f > 0 }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    security = securityName(it.currentSecurityType)
                }
            }
            if (security == null) security = securityFromScan(wm, bssid)
        }

        return NetworkSnapshot(ssid, bssid, localIp, prefix, gateway, dns, rssi, speed, freq, security, isWifi, mode)
    }

    private fun intLe(v: Int) = "${v and 0xff}.${v shr 8 and 0xff}.${v shr 16 and 0xff}.${v shr 24 and 0xff}"

    private data class Tether(val ip: String, val prefix: Int, val mode: String)

    /** Cellular, VPN, CLAT and other non-LAN interfaces. */
    private val NOT_LAN = listOf("rmnet", "r_rmnet", "ccmni", "seth", "v4-", "clat", "tun", "ppp", "ipsec",
        "dummy", "epdg", "ifb", "sit", "ip6", "lo")

    private fun tetherInterface(managed: Set<String>): Tether? = runCatching {
        NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            .filter { ni -> ni.isUp && !ni.isLoopback && ni.name !in managed && NOT_LAN.none { ni.name.startsWith(it) } }
            .firstNotNullOfOrNull { ni ->
                ni.interfaceAddresses.firstOrNull { it.address is Inet4Address && it.address.isSiteLocalAddress }?.let { ia ->
                    val mode = when {
                        ni.name.startsWith("rndis") || ni.name.startsWith("ncm") || ni.name.startsWith("usb") -> "USB tethering"
                        ni.name.startsWith("bt") -> "Bluetooth tethering"
                        else -> "Wi-Fi hotspot"
                    }
                    Tether(ia.address.hostAddress!!, ia.networkPrefixLength.toInt().takeIf { it in 8..30 } ?: 24, mode)
                }
            }
    }.getOrNull()

    private fun securityName(t: Int): String? = when (t) {
        0 -> "OPEN (no encryption)"
        1 -> "WEP (broken)"
        2 -> "WPA/WPA2-Personal"
        3 -> "WPA2/WPA3-Enterprise"
        4 -> "WPA3-Personal (SAE)"
        5 -> "WPA3-Enterprise"
        6 -> "OWE (Enhanced Open)"
        7, 8 -> "WAPI"
        9 -> "WPA3-Enterprise 192-bit"
        else -> null
    }

    @SuppressLint("MissingPermission")
    private fun securityFromScan(wm: WifiManager, bssid: String?): String? = runCatching {
        val r = wm.scanResults.firstOrNull { it.BSSID.equals(bssid, ignoreCase = true) } ?: return null
        val c = r.capabilities
        when {
            "SAE" in c && "PSK" in c -> "WPA2/WPA3 transition"
            "SAE" in c -> "WPA3-Personal (SAE)"
            "EAP" in c -> "WPA2-Enterprise"
            "WPA2" in c || "RSN" in c -> "WPA2-Personal"
            "WPA" in c -> "WPA (legacy, weak)"
            "WEP" in c -> "WEP (broken)"
            "OWE" in c -> "OWE (Enhanced Open)"
            else -> "OPEN (no encryption)"
        }
    }.getOrNull()

    /** Our own Wi-Fi MAC is hidden from apps on modern Android; this works only on old releases. */
    fun ownMac(): String? = runCatching {
        NetworkInterface.getByName("wlan0")?.hardwareAddress
            ?.joinToString(":") { "%02X".format(it) }
            ?.takeUnless { it == "02:00:00:00:00:00" }
    }.getOrNull()

    fun signalQuality(rssi: Int): String = when {
        rssi >= -55 -> "Excellent"
        rssi >= -67 -> "Good"
        rssi >= -75 -> "Fair"
        rssi >= -85 -> "Weak"
        else -> "Unusable"
    }
}
