package com.infrascan.net

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.util.PriorityQueue
import java.util.concurrent.locks.LockSupport

/** The ping sweep against a pretend network: devices that answer late, lose the first request, or never answer. */
class PingSweepTest {
    private val fast = PingSweep.Timing(gapMs = 0, roundMs = 60, tailMs = 250)

    /** [devices]: address -> (reply delay ms, first attempt that gets an answer; 1 = the first request). */
    private class Net(val devices: Map<String, Pair<Int, Int>>, val strangers: List<PingSweep.Reply> = emptyList()) : PingSweep.EchoSocket {
        private val due = PriorityQueue<Pair<Long, PingSweep.Reply>>(compareBy { it.first })
        private val tries = HashMap<String, Int>()
        val sent = ArrayList<Pair<String, Int>>()

        override fun send(to: InetAddress, seq: Int): Boolean {
            val ip = to.hostAddress!!
            sent += ip to seq
            val n = (tries[ip] ?: 0) + 1
            tries[ip] = n
            devices[ip]?.let { (delay, from) -> if (n >= from) due += System.nanoTime() + delay * 1_000_000L to PingSweep.Reply(ip, seq) }
            if (sent.size == 1) strangers.forEach { due += System.nanoTime() to it }
            return true
        }

        override fun receive(waitMs: Int): PingSweep.Reply? {
            val end = System.nanoTime() + waitMs * 1_000_000L
            while (true) {
                val now = System.nanoTime()
                val head = due.peek()
                if (head != null && head.first <= now) return due.poll()!!.second
                if (now >= end) return null
                LockSupport.parkNanos(minOf(end, head?.first ?: end) - now)
            }
        }

        override fun close() {}
    }

    private fun sweep(net: Net, ips: List<String>, rounds: Int = 3, cancelled: () -> Boolean = { false }): Map<String, Int> {
        val got = LinkedHashMap<String, Int>()
        PingSweep.sweep(ips, net, rounds, fast, cancelled, { _, _ -> }) { ip, rtt ->
            assertFalse("each address once", ip in got)
            got[ip] = rtt
        }
        return got
    }

    @After fun reset() {
        PingSweep.opener = { OsEchoSocket.open() }
    }

    @Test fun findsDevicesThatAnswerLateOrLoseTheFirstRequest() {
        val ips = (1..6).map { "10.0.0.$it" }
        val net = Net(mapOf(
            "10.0.0.1" to (0 to 1), // answers at once
            "10.0.0.2" to (0 to 2), // first request lost
            "10.0.0.3" to (0 to 3), // only the third gets through
            "10.0.0.4" to (150 to 1), // asleep: answers after 150 ms, later than the next round
        ))
        val got = sweep(net, ips)
        assertEquals(setOf("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"), got.keys)
        assertTrue("timed from the request it answers, not from a retry: ${got["10.0.0.4"]}", got.getValue("10.0.0.4") >= 140)
        assertEquals("asked once, it answered", 1, net.sent.count { it.first == "10.0.0.1" })
        assertEquals("the silent ones are asked three times", 3, net.sent.count { it.first == "10.0.0.5" })
        assertEquals("every request has its own number", net.sent.size, net.sent.map { it.second }.toSet().size)
    }

    @Test fun stopsWhenEveryoneAnswered() {
        val ips = (1..20).map { "10.0.1.$it" }
        val net = Net(ips.associateWith { 0 to 1 })
        val t0 = System.nanoTime()
        assertEquals(ips.toSet(), sweep(net, ips).keys)
        assertEquals(ips.size, net.sent.size)
        assertTrue("no waiting for retries or late replies", (System.nanoTime() - t0) / 1_000_000 < 200)
    }

    @Test fun answersFromElsewhereDoNotCount() {
        val net = Net(emptyMap(), strangers = listOf(PingSweep.Reply("10.9.9.9", 1), PingSweep.Reply("10.0.2.2", 77)))
        assertEquals(emptyMap<String, Int>(), sweep(net, listOf("10.0.2.1", "10.0.2.2"), rounds = 1))
    }

    @Test fun cancelStopsSending() {
        val net = Net(emptyMap())
        sweep(net, (1..50).map { "10.0.3.$it" }, cancelled = { net.sent.size >= 5 })
        assertEquals(5, net.sent.size)
    }

    @Test fun noPingSocketMeansFallBack() = runBlocking {
        // Off Android there is no ping socket: run says so, and the engine falls back to isReachable.
        assertFalse(PingSweep.run(listOf("127.0.0.1")) { _, _ -> })
        PingSweep.opener = { Net(mapOf("10.0.4.1" to (0 to 1))) }
        val got = ArrayList<String>()
        assertTrue(PingSweep.run(listOf("10.0.4.1", "10.0.4.2"), rounds = 1) { ip, _ -> got += ip })
        assertEquals(listOf("10.0.4.1"), got)
    }
}
