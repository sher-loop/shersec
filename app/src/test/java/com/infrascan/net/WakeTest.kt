package com.infrascan.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

class WakeTest {
    private val mac = "3C:5A:B4:12:34:56"

    @Test fun macInAnyNotation() {
        listOf("3C:5A:B4:12:34:56", "3c-5a-b4-12-34-56", "3c5a.b412.3456", "3C5AB4123456", "3C5A-B412-3456", "3C 5A B4 12 34 56", "  3c:5a:b4:12:34:56 ",
            "Physical Address. . . . . : 3C-5A-B4-12-34-56", "link/ether 3c:5a:b4:12:34:56 brd ff:ff:ff:ff:ff:ff", "MAC:3C5AB4123456", "MAC:3C:5A:B4:12:34:56",
            "The MAC is 3C:5A:B4:12:34:56.", "3C: 5A: B4: 12: 34: 56", "\u200E3C:5A:B4:12:34:56\u200B")
            .forEach { assertEquals(it, mac, Oui.find(it)) }
        assertEquals("macOS leaves out leading zeros", "00:1A:0B:0C:04:05", Oui.find("0:1a:b:c:4:5"))
        listOf("", "192.168.1.20", "DESKTOP-ABC", "3C:5A:B4:12:34", "3C:5A:B4:12:34:56:78", "3C:5A:B4:12:34:5G", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF",
            "fe80::3e5a:b4ff:fe12:3456", "0f3c5a-b4123456789").forEach { assertNull(it, Oui.find(it)) }
        assertNull("letters that are not hex", Oui.normalize("GG:5A:B4:12:34:56"))
    }

    @Test fun macTool() {
        listOf("3C:5A:B4", "3c5ab4", mac, "3c5a.b412.3456").forEach { assertTrue(it, NetTools.isMac(it)) }
        listOf("192.168.1.20", "10.0.0.12", "DESKTOP-ABC", "3C", "nas").forEach { assertFalse("$it is looked up as a device", NetTools.isMac(it)) }
        assertTrue(NetTools.mac("192.168.1.20").single().startsWith("usage"))
        assertTrue(NetTools.mac("3c5a.b412.3456").first().endsWith(mac))
    }

    @Test fun packetAndTargets() {
        val p = Wake.packet(mac)
        assertEquals(102, p.size)
        assertArrayEquals(ByteArray(6) { -1 }, p.copyOf(6))
        val m = byteArrayOf(0x3C, 0x5A, 0xB4.toByte(), 0x12, 0x34, 0x56)
        repeat(16) { i -> assertArrayEquals("copy $i", m, p.copyOfRange(6 + i * 6, 12 + i * 6)) }
        assertEquals(listOf("192.168.1.255", "255.255.255.255", "192.168.1.20"), Wake.targets("192.168.1.10", 24, "192.168.1.20"))
        assertEquals(listOf("10.0.3.255", "255.255.255.255"), Wake.targets("10.0.1.7", 22, null))
        assertEquals(listOf("255.255.255.255"), Wake.targets(null, 24, null))
    }

    @Test fun packetsArrive() {
        DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.2"), 0)).use { s ->
            s.soTimeout = 2000
            val r = Wake.send(mac, "127.0.0.1", listOf("127.0.0.2"), listOf(s.localPort), gapMs = 5)
            assertEquals(3, r.sent); assertNull(r.error)
            repeat(3) {
                val p = DatagramPacket(ByteArray(200), 200)
                s.receive(p)
                assertArrayEquals(Wake.packet(mac), p.data.copyOf(p.length))
                assertEquals("127.0.0.1", p.address.hostAddress)
            }
        }
    }
}
