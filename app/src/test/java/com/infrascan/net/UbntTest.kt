package com.infrascan.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.concurrent.thread

class UbntTest {
    private fun tlv(t: Int, v: ByteArray) = byteArrayOf(t.toByte(), (v.size shr 8).toByte(), v.size.toByte()) + v

    private val reply: ByteArray = run {
        val body = tlv(0x02, byteArrayOf(0x74, 0x83.toByte(), 0xc2.toByte(), 0x12, 0x34, 0x56, 10, 0, 0, 7)) +
            tlv(0x03, "UAP6.MT7621.v6.5.62.14787.230927.1404".toByteArray()) + tlv(0x0a, byteArrayOf(0, 1, 0, 0)) +
            tlv(0x0b, "Lobby-AP".toByteArray()) + tlv(0x0c, "U6LR".toByteArray()) + tlv(0x0d, "Office".toByteArray()) +
            tlv(0x14, "U6-LR".toByteArray()) + tlv(0x16, "6.5.62".toByteArray())
        byteArrayOf(1, 0, (body.size shr 8).toByte(), body.size.toByte()) + body
    }

    @Test fun readsAReply() {
        val i = Ubnt.parse(reply)!!
        assertEquals("74:83:c2:12:34:56", i.mac)
        assertEquals("10.0.0.7", i.ip)
        assertEquals("UAP6.MT7621.v6.5.62.14787.230927.1404", i.firmware)
        assertEquals("Lobby-AP", i.name)
        assertEquals("U6LR", i.platform)
        assertEquals("U6-LR", i.model)
        assertEquals("Office", i.essid)
        assertEquals("6.5.62", i.version)
        assertEquals("U6-LR", i.facts()["ubnt.model"])
    }

    @Test fun ignoresOtherPackets() {
        assertNull(Ubnt.parse(byteArrayOf(1, 0, 0, 0))) // our own question
        assertNull(Ubnt.parse(byteArrayOf(2, 6, 0, 0)))
        assertNull(Ubnt.parse(byteArrayOf(1)))
        // A length that runs past the end is cut, not read.
        assertNull(Ubnt.parse(byteArrayOf(1, 0, 0, 9, 0x0b, 0, 40, 65)))
    }

    /** A Ubiquiti device on loopback that answers the discovery question, and only that question. */
    private fun device(ip: String): DatagramSocket {
        val sock = DatagramSocket(0, InetAddress.getByName(ip))
        thread(isDaemon = true) {
            val buf = ByteArray(64)
            while (!sock.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                runCatching { sock.receive(p) }.getOrNull() ?: break
                if (buf.copyOf(p.length).contentEquals(byteArrayOf(1, 0, 0, 0))) sock.send(DatagramPacket(reply, reply.size, p.address, p.port))
            }
        }
        return sock
    }

    @Test fun sweepsSeveralAddresses() {
        val sock = device("127.0.0.2")
        try {
            val found = Ubnt.sweep(listOf("127.0.0.2", "127.0.0.3", "127.0.0.4"), rounds = listOf(400, 300), port = sock.localPort)
            assertEquals(setOf("127.0.0.2"), found.keys)
            assertEquals("Lobby-AP", found["127.0.0.2"]?.name)
        } finally {
            sock.close()
        }
        assertEquals(emptyMap<String, Ubnt.Info>(), Ubnt.sweep(emptyList()))
    }

    @Test fun asksADeviceOnLoopback() {
        val sock = device("127.0.0.2")
        try {
            assertEquals("U6-LR", Ubnt.query("127.0.0.2", sock.localPort)?.model)
        } finally {
            sock.close()
        }
        // Nobody answers on a closed port.
        assertNull(Ubnt.query("127.0.0.2", sock.localPort, timeoutMs = 200, tries = 1))
    }
}
