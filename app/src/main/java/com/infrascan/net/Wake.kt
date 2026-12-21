package com.infrascan.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

/** Wake-on-LAN: a packet with 6 x 0xFF and then the sleeping computer's MAC 16 times, which its network card waits for. */
object Wake {
    private val PORTS = listOf(9, 7)

    data class Result(val sent: Int, val error: String?)

    fun packet(mac: String): ByteArray {
        val m = mac.split(':').map { it.toInt(16).toByte() }.toByteArray()
        return ByteArray(6) { 0xff.toByte() } + (1..16).flatMap { m.toList() }
    }

    /** The network's broadcast address, the general one, and the device's last address for switches that still know it. */
    fun targets(localIp: String?, prefix: Int, ip: String?): List<String> =
        listOfNotNull(localIp?.let { Tools.broadcastOf(it, prefix) }, "255.255.255.255", ip).distinct()

    /**
     * Sends three times to every target on both usual ports. The socket is bound to the phone's LAN address so the packets
     * leave there and not over mobile data.
     */
    fun send(mac: String, localIp: String?, targets: List<String>, ports: List<Int> = PORTS, gapMs: Long = 150): Result {
        val pkt = packet(mac)
        val socket = runCatching { DatagramSocket(InetSocketAddress(InetAddress.getByName(localIp!!), 0)) }.getOrElse { DatagramSocket() }
        var sent = 0
        var error: String? = null
        socket.use { s ->
            s.broadcast = true
            repeat(3) { round ->
                if (round > 0) Thread.sleep(gapMs)
                for (t in targets) for (p in ports) runCatching { s.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(t), p)) }
                    .onSuccess { sent++ }.onFailure { error = it.message ?: it.javaClass.simpleName }
            }
        }
        return Result(sent, error)
    }
}
