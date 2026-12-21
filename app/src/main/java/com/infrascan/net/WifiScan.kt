package com.infrascan.net

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build

/** Reads the networks the phone's Wi-Fi radio last heard. The app does not start a radio scan of its own. */
object WifiScan {
    @SuppressLint("MissingPermission")
    fun read(ctx: Context, net: NetworkSnapshot?): WifiAudit? {
        if (net == null || !net.isWifi || net.mode != null) return null
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return null
        val heard = runCatching { wm.scanResults }.getOrNull().orEmpty().mapNotNull { r ->
            val bssid = r.BSSID?.lowercase() ?: return@mapNotNull null
            val caps = r.capabilities.orEmpty()
            @Suppress("DEPRECATION")
            val ssid = r.SSID?.takeUnless { it.isEmpty() || it == "<unknown ssid>" }
            WifiNet(ssid, bssid, Oui.vendor(bssid), WifiAudit.security(caps), caps.take(160), r.frequency, r.level, standard(r))
        }
        return WifiAudit.of(System.currentTimeMillis(), heard, net.ssid, net.bssid)
    }

    private fun standard(r: ScanResult): String? = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) null else when (r.wifiStandard) {
        8 -> "Wi-Fi 7" // ScanResult.WIFI_STANDARD_11BE, API 33
        ScanResult.WIFI_STANDARD_11AX -> if (r.frequency >= 5925) "Wi-Fi 6E" else "Wi-Fi 6"
        ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5"
        ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4"
        ScanResult.WIFI_STANDARD_LEGACY -> "802.11a/b/g"
        else -> null
    }
}
