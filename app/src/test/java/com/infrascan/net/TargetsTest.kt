package com.infrascan.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Scan ranges as people type them. */
class TargetsTest {
    private fun net(ip: String, prefix: Int) = NetworkSnapshot("Office", null, ip, prefix, null, emptyList(), null, null, null, null, true)
    private val elsewhere = net("192.168.1.10", 24)

    private fun ok(text: String, n: NetworkSnapshot? = elsewhere): Targets.Range =
        when (val p = Targets.parse(text, n)) { is Targets.Parsed.Ok -> p.range; is Targets.Parsed.Bad -> throw AssertionError("$text: ${p.why}") }

    private fun bad(text: String, n: NetworkSnapshot? = elsewhere): String =
        when (val p = Targets.parse(text, n)) { is Targets.Parsed.Bad -> p.why; is Targets.Parsed.Ok -> throw AssertionError("$text was taken: ${p.range.size}") }

    @Test fun theRangeFromTheRequest() {
        val r = ok("10.0.0.0 to 10.0.1.254")
        assertEquals("10.0.0.0-10.0.1.254", r.text)
        assertEquals(511, r.size)
        assertEquals("10.0.0.0", r.addresses.first()); assertEquals("10.0.1.254", r.addresses.last())
        assertTrue("nothing to add to what was typed", r.plain)
        assertEquals("the phone's /23: its network address is no device", 510, ok("10.0.0.0-10.0.1.254", net("10.0.1.40", 23)).size)
        val half = ok("10.0.0.0-10.0.1.254", net("10.0.0.40", 24))
        assertEquals("the phone's /24 loses .0 and .255, the routed half stays", 509, half.size)
        assertFalse("10.0.0.255" in half.addresses); assertTrue("10.0.1.0" in half.addresses)
    }

    @Test fun everyWayOfWritingIt() {
        val same = listOf("10.0.0.0-10.0.1.254", "10.0.0.0 - 10.0.1.254", "10.0.0.0–10.0.1.254", "10.0.0.0 TO 10.0.1.254", "10.0.0.0-1.254")
        same.forEach { assertEquals(it, 511, ok(it).size) }
        assertEquals("the same addresses, the same key", 1, same.map { Targets.key(it) }.distinct().size)
        assertEquals(41, ok("10.0.0.10-50").size)
        val cidr = ok("10.0.0.0/23")
        assertEquals("no network or broadcast address", 510, cidr.size)
        assertEquals("10.0.0.1 – 10.0.1.254", cidr.span)
        assertFalse(cidr.plain)
        assertEquals(Targets.key("10.0.0.1-10.0.1.254"), Targets.key("10.0.0.0/23"))
        assertEquals("a host address with a prefix means its network", 254, ok("10.1.2.99/24").size)
        assertEquals(256, ok("10.1.2.*").size)
        assertEquals(65_536L, Targets.key("10.1.*.*")!!.split('-').let { (a, b) -> b.toLong() - a.toLong() + 1 })
        assertEquals(1, ok("10.0.0.5").size)
        assertEquals(2, ok("10.0.0.5/31").size)
        val list = ok("10.0.0.1, 10.0.0.3-4 ; 10.0.0.4\n10.0.0.2")
        assertEquals("joined, without repeats", listOf("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"), list.addresses)
        assertEquals("10.0.0.1, 10.0.0.3-4, 10.0.0.4, 10.0.0.2", list.text)
        assertEquals(listOf("192.168.0.9", "192.168.0.10"), ok("192.168.0.10, 192.168.0.9").addresses)
    }

    @Test fun localAddressesOnly() {
        assertTrue(bad("8.8.8.8").startsWith("8.8.8.8 is not a local address"))
        assertTrue("crossing out of 172.16.0.0/12", bad("172.15.255.250-172.16.0.5").startsWith("172.15.255.250 is not"))
        assertTrue(bad("172.31.255.250-172.32.0.5").startsWith("172.32.0.0 is not"))
        assertTrue(bad("127.0.0.1").startsWith("127.0.0.1 is not"))
        assertTrue(bad("224.0.0.251").contains("not a local"))
        listOf("10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.200.1", "100.64.0.1", "100.127.255.254", "169.254.1.1").forEach { ok(it) }
        val campus = net("130.10.20.30", 24)
        assertEquals("the phone's own network counts as local", 254, ok("130.10.20.0/24", campus).size)
        assertTrue(bad("130.10.21.5", campus).startsWith("130.10.21.5 is not"))
        assertTrue("without a known network only private ranges", bad("130.10.20.5", null).contains("not a local"))
        assertTrue("a network Android reports as huge allows nothing extra", bad("130.10.20.5", net("130.10.20.30", 8)).contains("not a local"))
    }

    @Test fun sizeAndMistakes() {
        assertEquals(4096, ok("10.0.0.0-10.0.15.255").size)
        assertEquals("That is 4,097 addresses. One scan takes up to 4,096.", bad("10.0.0.0-10.0.16.0"))
        val t0 = System.nanoTime()
        assertEquals("That is 16,777,214 addresses. One scan takes up to 4,096.", bad("10.0.0.0/8"))
        assertTrue("counted, not listed", System.nanoTime() - t0 < 500_000_000)
        assertEquals("\"10.0.1.50-10.0.1.10\" ends before it starts", bad("10.0.1.50-10.0.1.10"))
        listOf("10.0.1", "999.1.1.1", "10.0.0.1/33", "10.0.*.5", "*.*.*.*", "+10.0.0.1", "10.0.0.1-", "-10.0.0.1", "10.0.0.1-2-3", "10.0.0.1/", "10.0.0.٣", "1.2.3.4.5")
            .forEach { assertTrue(it, bad(it).endsWith("is not an address or a range")) }
        assertEquals("Type an address or a range", bad("  , ; "))
        assertTrue(bad("10.0.0.1, ".repeat(60)).startsWith("Too long"))
        assertEquals("only the phone's network address", "No addresses left to scan", bad("192.168.1.0", elsewhere))
    }

    @Test fun keysForComparingScans() {
        assertEquals(null, Targets.key(null))
        assertEquals(Targets.key("10.0.0.1-3"), Targets.key("10.0.0.3, 10.0.0.1-2"))
        assertNotEquals(Targets.key("10.0.0.1-3"), Targets.key("10.0.0.1-4"))
        assertEquals("text that does not parse keeps its own key", "nonsense", Targets.key("nonsense"))
        assertEquals("10.0.0.0/22", Subnet.scanned("10.0.1.40", 16))
        assertEquals("192.168.1.0/24", Subnet.scanned("192.168.1.10", 24))
    }
}
