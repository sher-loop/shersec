package com.infrascan.net

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.FileDescriptor
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Ping sweep the way fping and Angry IP Scanner do it: one ICMP socket, paced requests, up to three rounds for the
 * addresses that stay quiet, and a two-second wait at the end. Laptops whose firewall drops every TCP port answer only
 * ping, and a Wi-Fi device saving power can take a second to answer the first packet, so one short try per address
 * misses many of them.
 */
object PingSweep {
    /** Sends echo requests and hands back the replies. [receive] returns null once [receive]'s wait has passed. */
    interface EchoSocket : Closeable {
        fun send(to: InetAddress, seq: Int): Boolean
        fun receive(waitMs: Int): Reply?
    }

    data class Reply(val from: String, val seq: Int)

    /** Pause between two requests, wait before a round's retries go out, and wait after the very last request. */
    class Timing(val gapMs: Int, val roundMs: Int, val tailMs: Int)

    fun timing(addresses: Int) = Timing(gapMs = if (addresses > 1024) 1 else 2, roundMs = 1000, tailMs = 2000)

    /** Opens the socket; null where ping sockets do not work. Tests put their own in. */
    @Volatile internal var opener: () -> EchoSocket? = { OsEchoSocket.open() }

    /**
     * Pings [ips] in up to [rounds] rounds and calls [onReply] once for each address that answers, with the round-trip
     * time of the request it answered. Returns false, having sent nothing, when this system has no working ping socket.
     */
    suspend fun run(
        ips: List<String>,
        rounds: Int = 3,
        onRound: (round: Int, rounds: Int) -> Unit = { _, _ -> },
        onReply: (ip: String, rttMs: Int) -> Unit,
    ): Boolean = withContext(NET) {
        val socket = runCatching { opener() }.getOrNull() ?: return@withContext false
        val job = coroutineContext[Job]
        socket.use { sweep(ips, it, rounds, timing(ips.size), { job?.isActive == false }, onRound, onReply) }
        true
    }

    internal fun sweep(
        ips: List<String>,
        socket: EchoSocket,
        rounds: Int,
        t: Timing,
        cancelled: () -> Boolean,
        onRound: (Int, Int) -> Unit,
        onReply: (String, Int) -> Unit,
    ) {
        val n = ips.size
        if (n == 0) return
        // The sequence number says which request a reply answers: round * n + index + 1, which has to fit in 16 bits.
        val r = rounds.coerceIn(1, maxOf(1, 65_535 / n))
        val index = HashMap<String, Int>(n * 2).also { m -> ips.forEachIndexed { i, ip -> m[ip] = i } }
        val addrs = arrayOfNulls<InetAddress>(n)
        val sentAt = LongArray(n * r)
        val lastSent = LongArray(n)
        val answered = BooleanArray(n)
        var left = n
        fun now() = System.nanoTime()

        fun handle(reply: Reply) {
            val i = index[reply.from] ?: return
            if (answered[i]) return
            val k = reply.seq - 1
            val t0 = if (k in sentAt.indices && k % n == i && sentAt[k] != 0L) sentAt[k] else lastSent[i]
            if (t0 == 0L) return // nothing was sent there: not an answer to us
            answered[i] = true
            left--
            onReply(ips[i], ((now() - t0) / 1_000_000).toInt().coerceAtLeast(1))
        }

        /** Takes in replies until [deadline]; with a deadline already past, only what has arrived. */
        fun drainUntil(deadline: Long) {
            while (left > 0 && !cancelled()) {
                val wait = ((deadline - now()) / 1_000_000).toInt()
                handle(socket.receive(wait.coerceAtLeast(0)) ?: return)
            }
        }

        var lastSend = now()
        for (round in 0 until r) {
            if (cancelled() || left == 0) return
            onRound(round, r)
            val start = now()
            for (i in 0 until n) {
                if (answered[i]) continue
                if (cancelled()) return
                val a = addrs[i] ?: runCatching { InetAddress.getByName(ips[i]) }.getOrNull()?.also { addrs[i] = it } ?: continue
                val seq = round * n + i + 1
                lastSend = now()
                sentAt[seq - 1] = lastSend
                lastSent[i] = lastSend
                socket.send(a, seq)
                drainUntil(lastSend + t.gapMs * 1_000_000L)
            }
            // Retries wait a second: time to look up addresses on the LAN (ARP) and for sleeping devices to wake up.
            if (round < r - 1) drainUntil(start + t.roundMs * 1_000_000L)
        }
        if (left > 0) drainUntil(lastSend + t.tailMs * 1_000_000L)
    }
}

/**
 * An unprivileged ICMP ("ping") socket, the kind Android's own InetAddress.isReachable and the ping tool use. The kernel
 * fills in the identifier and checksum, and hands this socket only the replies to its own requests.
 */
internal class OsEchoSocket private constructor(private val fd: FileDescriptor) : PingSweep.EchoSocket {
    private val buf = ByteArray(512)
    private val from = InetSocketAddress(0)
    private val polls = arrayOf(StructPollfd().also { it.fd = fd; it.events = OsConstants.POLLIN.toShort() })

    override fun send(to: InetAddress, seq: Int): Boolean = try {
        val p = ByteArray(8 + MAGIC.size)
        p[0] = 8 // echo request, code 0
        p[6] = (seq shr 8).toByte()
        p[7] = seq.toByte()
        MAGIC.copyInto(p, 8)
        Os.sendto(fd, p, 0, p.size, 0, to, 0) == p.size
    } catch (e: Exception) {
        false // no route, or the address could not be looked up on the LAN: that round's try is lost
    }

    override fun receive(waitMs: Int): PingSweep.Reply? {
        val end = System.nanoTime() + waitMs * 1_000_000L
        while (true) {
            val wait = ((end - System.nanoTime()) / 1_000_000).toInt().coerceAtLeast(0)
            polls[0].revents = 0
            val ready = try {
                Os.poll(polls, wait)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue else return null
            }
            if (ready <= 0) return null
            val n = try {
                Os.recvfrom(fd, buf, 0, buf.size, 0, from) // non-blocking socket: EAGAIN instead of a hang
            } catch (e: Exception) {
                -1
            }
            // An echo reply (type 0) that carries our payload back.
            if (n >= 8 + MAGIC.size && buf[0].toInt() == 0 && MAGIC.indices.all { buf[8 + it] == MAGIC[it] }) {
                val ip = from.address?.hostAddress
                if (ip != null) return PingSweep.Reply(ip, ((buf[6].toInt() and 0xff) shl 8) or (buf[7].toInt() and 0xff))
            }
            if (System.nanoTime() >= end) return null
        }
    }

    override fun close() {
        runCatching { Os.close(fd) }
    }

    companion object {
        private val MAGIC = "SherSec!".toByteArray(Charsets.US_ASCII)

        /** A socket that has answered its own ping on 127.0.0.1, or null. */
        fun open(): OsEchoSocket? {
            val fd = try {
                Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, OsConstants.IPPROTO_ICMP)
            } catch (e: Throwable) {
                return null
            }
            if (fd == null || !fd.valid()) return null
            val s = OsEchoSocket(fd)
            try {
                Os.fcntlInt(fd, OsConstants.F_SETFL, Os.fcntlInt(fd, OsConstants.F_GETFL, 0) or OsConstants.O_NONBLOCK)
            } catch (e: Throwable) {
                s.close()
                return null
            }
            runCatching { Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVBUF, 1 shl 18) }
            val self = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            val works = try {
                s.send(self, 0) && generateSequence { s.receive(500) }.take(4).any { it.from == "127.0.0.1" && it.seq == 0 }
            } catch (e: Throwable) {
                false
            }
            if (works) return s
            s.close()
            return null
        }
    }
}
