package com.infrascan.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.concurrent.thread

class SnmpTest {
    private fun hex(s: String) = s.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    // A BER writer of its own, so the decoder is not only checked against its own encoder.
    private fun len(n: Int) = when {
        n < 128 -> byteArrayOf(n.toByte())
        n < 256 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    private fun tlv(t: Int, b: ByteArray) = byteArrayOf(t.toByte()) + len(b.size) + b
    private fun bind(oid: String, value: ByteArray) = tlv(0x30, tlv(0x06, Snmp.oidBytes(oid)) + value)

    private fun response(id: Int, binds: ByteArray, error: Int = 0, version: Int = 1) = tlv(0x30,
        hex("020100").also { it[2] = version.toByte() } + tlv(0x04, "public".toByteArray()) +
            tlv(0xa2, tlv(0x02, java.math.BigInteger.valueOf(id.toLong()).toByteArray()) + tlv(0x02, byteArrayOf(error.toByte())) +
                hex("020100") + tlv(0x30, binds)))

    @Test fun encodesTheSameGetAsTheDiscoverySweep() {
        // SNMPv1 GET sysName.0 + sysDescr.0, community "public", request id 42, built by hand.
        val expected = hex("30 34 02 01 00 04 06 70 75 62 6c 69 63 a0 27 02 01 2a 02 01 00 02 01 00 30 1c" +
            "30 0c 06 08 2b 06 01 02 01 01 05 00 05 00 30 0c 06 08 2b 06 01 02 01 01 01 00 05 00")
        assertArrayEquals(expected, Snmp.encodeGet(listOf(Snmp.SYS_NAME, Snmp.SYS_DESCR), 42, version = 0))
    }

    @Test fun oidsRoundTrip() {
        listOf("1.3.6.1.4.1.25461.2.1.2.1.1.0", "1.3.6.1.4.1.9.1.1208", "1.3.6.1.2.1.17.1.2.0").forEach {
            assertEquals(it, Snmp.oidString(Snmp.oidBytes(it)))
        }
        // 1208 needs two base-128 bytes.
        assertArrayEquals(hex("2b 06 01 04 01 09 01 89 38"), Snmp.oidBytes("1.3.6.1.4.1.9.1.1208"))
    }

    @Test fun decodesAResponseWithLongValues() {
        val descr = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(4)E10, RELEASE SOFTWARE (fc2) " +
            "Technical Support: http://www.cisco.com/techsupport"
        assert(descr.length > 128)
        val binds = bind(Snmp.SYS_DESCR, tlv(0x04, descr.toByteArray())) +
            bind(Snmp.SYS_OBJECT_ID, tlv(0x06, Snmp.oidBytes("1.3.6.1.4.1.9.1.1208"))) +
            bind(Snmp.SYS_SERVICES, tlv(0x02, byteArrayOf(6))) +
            bind(Snmp.BRIDGE_PORTS, hex("8000")) // noSuchObject
        val r = Snmp.decode(response(0x1234567, binds))
        assertNotNull(r)
        assertEquals(0x1234567, r!!.requestId)
        assertEquals(0, r.error)
        assertEquals(descr, r.values[Snmp.SYS_DESCR])
        assertEquals("1.3.6.1.4.1.9.1.1208", r.values[Snmp.SYS_OBJECT_ID])
        assertEquals("6", r.values[Snmp.SYS_SERVICES])
        assertFalse(Snmp.BRIDGE_PORTS in r.values)
        assertNull(Snmp.decode(hex("3003020101")))
    }

    @Test fun makers() {
        assertEquals(12356, Snmp.enterprise("1.3.6.1.4.1.12356.101.1.1004"))
        assertEquals("Fortinet", Snmp.vendor("1.3.6.1.4.1.12356.101.1.1004"))
        assertEquals("MikroTik", Snmp.vendor("1.3.6.1.4.1.14988.1"))
        assertNull(Snmp.enterprise("1.3.6.1.2.1.1.1.0"))
        assertNull(Snmp.vendor("1.3.6.1.4.1.8072.3.2.10")) // net-snmp on Linux: no maker
    }

    /** Request id and OIDs of a GetRequest, read with a walker of the test's own. */
    private fun request(q: ByteArray): Pair<Int, List<String>> {
        var i = 0
        fun header(): Int {
            i++ // tag
            var n = q[i++].toInt() and 0xff
            if (n and 0x80 != 0) { val k = n and 0x7f; n = 0; repeat(k) { n = (n shl 8) or (q[i++].toInt() and 0xff) } }
            return n
        }
        // "i += header()" would add to the old i: header() moves i first, so take the length in its own step.
        fun skip() { val n = header(); i += n }
        header() // message
        skip() // version
        skip() // community
        header() // PDU
        val idLen = header()
        val id = java.math.BigInteger(q.copyOfRange(i, i + idLen)).toInt(); i += idLen
        skip(); skip() // error status, error index
        val listLen = header()
        val end = i + listLen
        val oids = ArrayList<String>()
        while (i < end) {
            header() // varbind
            val n = header()
            oids += Snmp.oidString(q.copyOfRange(i, i + n)); i += n
            skip() // NULL
        }
        return id to oids
    }

    /** An old SNMPv1-only agent on loopback: it ignores v2c, and refuses a request when one OID is missing. */
    @Test fun readsAFirewallThatOnlySpeaksV1() {
        val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.2"))
        val asked = ArrayList<List<String>>()
        thread(isDaemon = true) {
            val buf = ByteArray(2048)
            while (!sock.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                runCatching { sock.receive(p) }.getOrNull() ?: break
                val q = buf.copyOf(p.length)
                if (q[4].toInt() != 0) continue // v2c: no answer
                val (id, oids) = request(q)
                synchronized(asked) { asked += oids }
                val reply = when {
                    Snmp.SYS_DESCR in oids -> response(id, bind(Snmp.SYS_DESCR, tlv(0x04, "FortiGate-60F".toByteArray())) +
                        bind(Snmp.SYS_OBJECT_ID, tlv(0x06, Snmp.oidBytes("1.3.6.1.4.1.12356.101.1.1004"))) +
                        bind(Snmp.SYS_SERVICES, tlv(0x02, byteArrayOf(78))), version = 0)
                    Snmp.BRIDGE_PORTS in oids -> response(id, bind(Snmp.BRIDGE_PORTS, hex("0500")), error = 2, version = 0)
                    else -> response(id, bind(oids.first(), tlv(0x04, "v7.2.5,build1517,230606 (GA.F)".toByteArray())), version = 0)
                }
                sock.send(DatagramPacket(reply, reply.size, p.address, p.port))
            }
        }
        try {
            val f = Snmp.facts("127.0.0.2", sock.localPort, timeoutMs = 250)
            assertEquals("FortiGate-60F", f["snmp.descr"])
            assertEquals("Fortinet", f["snmp.vendor"])
            assertEquals("78", f["snmp.services"])
            assertNull(f["snmp.bridgePorts"])
            assertEquals("v7.2.5,build1517,230606 (GA.F)", f["snmp.firmware"])
            assertEquals(listOf(Snmp.VERSION_OIDS.getValue(12356)), synchronized(asked) { asked.last() })
        } finally {
            sock.close()
        }
    }
}
