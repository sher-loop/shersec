package com.infrascan.net

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel

/**
 * Dispatcher for blocking network calls (DNS, UDP probes, banners). A limitedParallelism view of
 * Dispatchers.IO is not bound by IO's 64-thread cap.
 */
@OptIn(ExperimentalCoroutinesApi::class)
val NET: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(192)

/** Same meaning as nmap: closed = the host answered with a reset; filtered = no answer (firewall drop). */
enum class PortState { OPEN, CLOSED, FILTERED }

data class PortScanResult(
    val ip: String,
    val open: List<OpenPort>,
    val closed: List<Int>,
    val filtered: List<Int>,
) {
    val scanned: Int get() = open.size + closed.size + filtered.size
}

object PortScanner {
    private const val S_OPEN: Byte = 1
    private const val S_CLOSED: Byte = 2
    private const val S_FILTERED: Byte = 3
    private const val S_ERROR: Byte = 4 // our side ran out of sockets: retried, then counted as filtered

    private fun nowMs() = System.nanoTime() / 1_000_000

    internal fun classify(e: Throwable): Byte {
        val m = generateSequence(e) { it.cause }.take(3).joinToString(" ") { "${it.javaClass.simpleName} ${it.message}" }
        return when {
            m.contains("refused", true) || m.contains("ECONNREFUSED") || m.contains("Connection reset", true) -> S_CLOSED
            m.contains("EMFILE") || m.contains("ENFILE") || m.contains("Too many open files", true) ||
                m.contains("ENOBUFS") || m.contains("No buffer space", true) -> S_ERROR
            // Timeouts, EHOSTUNREACH / ENETUNREACH, ICMP admin-prohibited: nmap calls all of these "filtered".
            else -> S_FILTERED
        }
    }

    internal fun stateOf(s: Byte) = when (s) {
        S_OPEN -> PortState.OPEN
        S_CLOSED -> PortState.CLOSED
        else -> PortState.FILTERED
    }

    private class Pending(val idx: Int, val ch: SocketChannel, val start: Long, val deadline: Long)

    /**
     * TCP connect probes driven by one Selector, so hundreds can be in flight without a
     * thread each. Every probe gets exactly one onResult(probe, state, rttMs) call, on this thread.
     */
    private fun connectAll(
        order: IntArray,
        addrOf: (Int) -> InetSocketAddress,
        timeoutOf: (Int) -> Long,
        maxInFlight: Int,
        cancelled: () -> Boolean,
        onResult: (Int, Byte, Int) -> Unit,
    ) {
        val sel = Selector.open()
        var next = 0
        var inFlight = 0
        var limit = maxInFlight.coerceAtLeast(1)
        try {
            while (next < order.size || inFlight > 0) {
                if (cancelled()) return
                while (next < order.size && inFlight < limit) {
                    val idx = order[next++]
                    val t0 = nowMs()
                    var ch: SocketChannel? = null
                    try {
                        ch = SocketChannel.open()
                        ch.configureBlocking(false)
                        if (ch.connect(addrOf(idx))) {
                            ch.close()
                            onResult(idx, S_OPEN, 0)
                        } else {
                            ch.register(sel, SelectionKey.OP_CONNECT, Pending(idx, ch, t0, t0 + timeoutOf(idx)))
                            inFlight++
                        }
                    } catch (e: Exception) {
                        runCatching { ch?.close() }
                        val s = classify(e)
                        if (s == S_ERROR) limit = maxOf(8, inFlight) // out of file descriptors: back off
                        onResult(idx, s, (nowMs() - t0).toInt())
                    }
                }
                if (inFlight == 0) continue
                sel.select(5)
                val it = sel.selectedKeys().iterator()
                while (it.hasNext()) {
                    val k = it.next()
                    it.remove()
                    val p = k.attachment() as Pending
                    val s: Byte? = try {
                        if (p.ch.finishConnect()) S_OPEN else null
                    } catch (e: Exception) {
                        classify(e)
                    }
                    if (s != null) {
                        k.cancel(); runCatching { p.ch.close() }; inFlight--
                        onResult(p.idx, s, (nowMs() - p.start).toInt())
                    }
                }
                val now = nowMs()
                for (k in sel.keys()) {
                    if (!k.isValid) continue
                    val p = k.attachment() as Pending
                    if (now >= p.deadline) {
                        k.cancel(); runCatching { p.ch.close() }; inFlight--
                        onResult(p.idx, S_FILTERED, (now - p.start).toInt())
                    }
                }
            }
        } finally {
            for (k in sel.keys()) runCatching { (k.attachment() as Pending).ch.close() }
            runCatching { sel.close() }
        }
    }

    /** One blocking probe. */
    fun probe(ip: String, port: Int, timeoutMs: Int): PortState {
        var r = S_FILTERED
        connectAll(intArrayOf(0), { InetSocketAddress(ip, port) }, { timeoutMs.toLong() }, 1, { false }) { _, s, _ -> r = s }
        return stateOf(r)
    }

    /**
     * Raw probes of every (ip, port) pair, no retries or banners. Used by host discovery:
     * any answer, open or reset, proves the host is up.
     */
    suspend fun probeMany(
        ips: List<String>,
        ports: List<Int>,
        timeoutMs: Int,
        maxInFlight: Int,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onAnswer: (ip: String, port: Int, state: PortState, rttMs: Int) -> Unit,
    ) = withContext(NET) {
        if (ips.isEmpty() || ports.isEmpty()) return@withContext
        val job = coroutineContext[Job]
        val addrs = ips.map { InetAddress.getByName(it) }
        val nP = ports.size
        val total = ips.size * nP
        // Port-major order: the first wave touches every host once.
        val order = IntArray(total).also { o -> var k = 0; for (p in 0 until nP) for (t in ips.indices) o[k++] = t * nP + p }
        var done = 0
        val step = maxOf(1, total / 100)
        connectAll(order, { InetSocketAddress(addrs[it / nP], ports[it % nP]) }, { timeoutMs.toLong() }, maxInFlight,
            { job?.isActive == false }) { i, s, rtt ->
            onAnswer(ips[i / nP], ports[i % nP], stateOf(s), rtt)
            if (++done % step == 0 || done == total) onProgress(done, total)
        }
        ensureActive()
    }

    /**
     * Full TCP connect scan of several hosts at once. Unanswered probes get a second try with a
     * doubled timeout (Wi-Fi loses packets and some devices rate-limit SYNs), then open ports
     * are banner-grabbed. onOpen fires once when a port is found and again when its banner arrives.
     */
    suspend fun scanHosts(
        targets: List<Pair<String, Int>>, // ip to timeoutMs
        ports: List<Int>,
        maxInFlight: Int = 384,
        retry: Boolean = true,
        grabBanners: Boolean = true,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onOpen: (ip: String, OpenPort) -> Unit = { _, _ -> },
    ): Map<String, PortScanResult> = withContext(NET) {
        if (targets.isEmpty() || ports.isEmpty()) {
            return@withContext targets.associate { it.first to PortScanResult(it.first, emptyList(), emptyList(), emptyList()) }
        }
        val job = coroutineContext[Job]
        val cancelled = { job?.isActive == false }
        val addrs = targets.map { InetAddress.getByName(it.first) } // IP literals: no DNS lookup
        val nP = ports.size
        val total = targets.size * nP
        val state = ByteArray(total)
        val order = IntArray(total).also { o -> var k = 0; for (p in 0 until nP) for (t in targets.indices) o[k++] = t * nP + p }
        var done = 0
        var expected = total
        val step = maxOf(1, total / 200)
        val record: (Int, Byte, Int) -> Unit = { i, s, _ ->
            state[i] = s
            done++
            if (done % step == 0 || done == expected) onProgress(done, expected)
            if (s == S_OPEN) ports[i % nP].let { p -> onOpen(targets[i / nP].first, OpenPort(p, Ports.name(p))) }
        }
        val addrOf = { i: Int -> InetSocketAddress(addrs[i / nP], ports[i % nP]) }

        connectAll(order, addrOf, { targets[it / nP].second.toLong() }, maxInFlight, cancelled, record)
        ensureActive()

        val again = (0 until total).filter { state[it] == S_FILTERED || state[it] == S_ERROR }.toIntArray()
        if (retry && again.isNotEmpty() && again.size <= 4000) {
            expected += again.size
            connectAll(again, addrOf, { (targets[it / nP].second * 2L).coerceAtMost(2500) }, minOf(maxInFlight, 256), cancelled, record)
            ensureActive()
        }

        val openIdx = (0 until total).filter { state[it] == S_OPEN }
        val opened: Map<Int, OpenPort> = if (grabBanners && openIdx.isNotEmpty()) coroutineScope {
            val sem = Semaphore(32)
            openIdx.map { i ->
                async {
                    sem.withPermit {
                        val ip = targets[i / nP].first
                        val port = ports[i % nP]
                        val b = Banner.grab(ip, port)
                        OpenPort(port, Banner.refineService(port, b), b).also { if (b != null) onOpen(ip, it) }.let { i to it }
                    }
                }
            }.awaitAll().toMap()
        } else openIdx.associateWith { i -> OpenPort(ports[i % nP], Ports.name(ports[i % nP])) }

        targets.indices.associate { t ->
            val ip = targets[t].first
            val open = mutableListOf<OpenPort>()
            val closed = mutableListOf<Int>()
            val filtered = mutableListOf<Int>()
            for (p in 0 until nP) {
                val i = t * nP + p
                when (state[i]) {
                    S_OPEN -> open += opened.getValue(i)
                    S_CLOSED -> closed += ports[p]
                    else -> filtered += ports[p]
                }
            }
            ip to PortScanResult(ip, open.sortedBy { it.port }, closed.sorted(), filtered.sorted())
        }
    }

    suspend fun scan(
        ip: String,
        ports: List<Int>,
        timeoutMs: Int = 350,
        maxInFlight: Int = 300,
        retry: Boolean = true,
        grabBanners: Boolean = true,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onOpen: (OpenPort) -> Unit = {},
    ): PortScanResult =
        scanHosts(listOf(ip to timeoutMs), ports, maxInFlight, retry, grabBanners, onProgress) { _, p -> onOpen(p) }.getValue(ip)
}
