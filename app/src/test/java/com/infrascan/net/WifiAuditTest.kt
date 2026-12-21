package com.infrascan.net

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiAuditTest {
    private fun net(ssid: String?, bssid: String, caps: String, rssi: Int = -50, freq: Int = 2412) =
        WifiNet(ssid, bssid, null, WifiAudit.security(caps), caps, freq, rssi)

    private fun ids(a: WifiAudit) = a.findings.map { it.pluginId }

    @Test fun securityNames() {
        assertEquals("WPA2-Personal", WifiAudit.security("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"))
        assertEquals("WPA/WPA2-Personal", WifiAudit.security("[WPA-PSK-CCMP+TKIP][WPA2-PSK-CCMP+TKIP][ESS]"))
        assertEquals("WPA-Personal", WifiAudit.security("[WPA-PSK-TKIP][ESS]"))
        assertEquals("WPA3-Personal", WifiAudit.security("[RSN-SAE-CCMP][ESS][MFPR]"))
        assertEquals("WPA2/WPA3-Personal", WifiAudit.security("[RSN-PSK+SAE-CCMP][ESS][MFPC]"))
        assertEquals("WPA2-Enterprise", WifiAudit.security("[WPA2-EAP-CCMP][RSN-EAP-CCMP][ESS]"))
        assertEquals("WEP", WifiAudit.security("[WEP][ESS]"))
        assertEquals("Open", WifiAudit.security("[ESS]"))
        assertEquals("Enhanced Open (OWE)", WifiAudit.security("[RSN-OWE-CCMP][ESS][MFPR]"))
    }

    @Test fun ownNetworkIssuesAndNeighbours() {
        val a = WifiAudit.of(1L, listOf(
            net("Office", "aa:00:00:00:00:01", "[WPA-PSK-CCMP+TKIP][WPA2-PSK-CCMP+TKIP][ESS][WPS]", -40),
            net("Office", "aa:00:00:00:00:02", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]", -60),
            net("Office", "bb:00:00:00:00:09", "[ESS]", -70),
            net("Cafe", "cc:00:00:00:00:01", "[ESS]", -80),
            net("Neighbour", "dd:00:00:00:00:01", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]", -85),
            net(null, "ee:00:00:00:00:01", "[WPA2-PSK-CCMP][ESS]", -88),
        ), "Office", "AA:00:00:00:00:01")
        assertEquals("aa:00:00:00:00:01", a.connected?.bssid)
        assertEquals(3, a.own.size)
        assertEquals(listOf("IS-WIFI-WPS", "IS-WIFI-TWIN", "IS-WIFI-TKIP", "IS-WIFI-NEAR-OPEN", "IS-WIFI-NEAR-WPS"), ids(a))
        val twin = a.findings.first { it.pluginId == "IS-WIFI-TWIN" }
        assertEquals(Severity.MEDIUM, twin.severity)
        assertTrue("bb:00:00:00:00:09" in twin.evidence!!)
        assertEquals("1: Cafe", a.findings.first { it.pluginId == "IS-WIFI-NEAR-OPEN" }.evidence)
        assertTrue(a.findings.all { it.family == "WIFI" })
    }

    @Test fun openAndWepNetworks() {
        assertEquals(listOf("IS-WIFI-OPEN"), ids(WifiAudit.of(1L, listOf(net("Guest", "aa:00:00:00:00:01", "[ESS]")), "Guest", "aa:00:00:00:00:01")))
        assertEquals(Severity.HIGH, WifiAudit.of(1L, listOf(net("Old", "aa:00:00:00:00:01", "[WEP][ESS]")), "Old", null).findings.single().severity)
        assertEquals(listOf("IS-WIFI-WPA1"), ids(WifiAudit.of(1L, listOf(net("Old", "aa:00:00:00:00:01", "[WPA-PSK-TKIP][ESS]")), "Old", null)))
    }

    @Test fun transitionModeAndPmf() {
        val t = WifiAudit.of(1L, listOf(net("Home", "aa:00:00:00:00:01", "[RSN-PSK+SAE-CCMP][ESS][MFPC]")), "Home", null)
        assertEquals(listOf("IS-WIFI-TRANSITION"), ids(t))
        // PMF is only judged when Android reports the flags for some network.
        val heard = listOf(net("Home", "aa:00:00:00:00:01", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"), net("Other", "cc:00:00:00:00:01", "[RSN-PSK-CCMP][ESS][MFPC]"))
        assertEquals(listOf("IS-WIFI-PMF"), ids(WifiAudit.of(1L, heard, "Home", null)))
        assertTrue(WifiAudit.of(1L, heard.take(1), "Home", null).findings.isEmpty())
    }

    @Test fun hiddenBssidUsesTheStrongestAccessPoint() {
        val a = WifiAudit.of(1L, listOf(net("Home", "aa:00:00:00:00:01", "[WPA2-PSK-CCMP][ESS]", -70),
            net("Home", "aa:00:00:00:00:02", "[WPA2-PSK-CCMP][ESS]", -45)), "\"Home\"", "02:00:00:00:00:00")
        assertEquals("aa:00:00:00:00:02", a.connected?.bssid)
        assertEquals("Home", a.ssid)
        assertTrue(a.findings.isEmpty())
        // No scan list (location off): nothing to rate.
        val none = WifiAudit.of(1L, emptyList(), "Home", null)
        assertNull(none.connected)
        assertTrue(none.findings.isEmpty())
    }

    @Test fun savedWithTheScan() {
        val a = WifiAudit.of(5L, listOf(net("Office", "aa:00:00:00:00:01", "[WPA2-PSK-CCMP][ESS][WPS]", -40, 5180)), "Office", null)
        val n = NetworkSnapshot("Office", null, "10.9.0.23", 24, "10.9.0.1", listOf("10.9.0.1"), -40, 866, 5180, "WPA2-Personal", true)
        val r = ScanRecord(5L, 5L, 1000L, n, emptyList(), wifi = a)
        val back = ScanRecord.fromJson(JSONObject(r.toJson().toString()))
        assertEquals(a.toJson().toString(), back.wifi!!.toJson().toString())
        assertEquals("5 GHz", back.wifi!!.networks.single().band)
        assertTrue(back.wifi!!.networks.single().connected)
        // Records saved before 1.6.0 have no Wi-Fi part.
        assertNull(ScanRecord.fromJson(JSONObject(ScanRecord(6L, 6L, 1L, n, emptyList()).toJson().toString())).wifi)
        assertFalse(r.toJson().toString().contains("\"wifi\":null"))
    }
}
