package com.droidlan.vpn.engine.link

import java.io.FileDescriptor

/**
 * One way of getting game packets off this phone and toward a relay.
 *
 * Why an interface: the whole ExitLag trick only works if the router can treat a WireGuard tunnel,
 * a bare SOCKS5 proxy and the plain mobile network as interchangeable pipes. Nothing above this
 * layer may care which one it holds.
 */
interface Link {

    enum class Kind { DIRECT, WIREGUARD, SOCKS5, HTTP_PROXY }

    val kind: Kind
    val label: String

    /** Stable id used for health tracking and de-duplication accounting. */
    val id: String

    /**
     * Open the pipe. Must be idempotent-ish: calling twice is a no-op, not an error.
     * Throws only on unrecoverable config errors; transient network failures should surface via [health].
     */
    fun open()

    /** Close and release everything. Safe to call twice. */
    fun close()

    /** Send one already-framed payload toward the relay. Returns false if the link is currently down. */
    fun write(payload: ByteArray): Boolean

    /** Rolling health. Router uses this to stop sending duplicates down dead pipes. */
    fun health(): Health

    /**
     * Optional: for links that are themselves tunnels (WireGuard), the fd they own. Direct links return
     * the main TUN fd. Used by the VpnService to know whether it needs to protect() a socket.
     */
    fun protectHint(): FileDescriptor?

    data class Health(
        val reachable: Boolean,
        /** Smoothed RTT in ms, or -1 if unknown. */
        val rttMs: Int,
        /** 0..1, loss estimate from probes + send failures. */
        val lossRatio: Float,
        val lastError: String? = null
    )
}

/**
 * Sends packets straight out the phone's physical network. Always present in a route set: it is the
 * baseline that beats all relays when the relay path is worse, and it costs nothing.
 */
class DirectLink(
    private val socketOpener: () -> java.net.DatagramSocket
) : Link {

    override val kind = Link.Kind.DIRECT
    override val label = "Direct"
    override val id = "direct"

    private var socket: java.net.DatagramSocket? = null
    private var lastError: String? = null
    private var rtt = -1

    override fun open() {
        if (socket?.isClosed == false) return
        runCatching { socket = socketOpener() }
            .onFailure { lastError = it.message }
    }

    override fun close() {
        runCatching { socket?.close() }
        socket = null
    }

    override fun write(payload: ByteArray): Boolean {
        val s = socket ?: return false
        return runCatching {
            // Destination is the first address in the payload's routing decision, resolved upstream.
            // Payload layout: [1 byte destLen][dest utf8][data]
            val destLen = payload[0].toInt() and 0xff
            val dest = String(payload, 1, destLen, Charsets.UTF_8)
            val data = payload.copyOfRange(1 + destLen, payload.size)
            s.send(java.net.DatagramPacket(data, data.size, java.net.InetAddress.getByName(dest), 0))
            true
        }.getOrElse {
            lastError = it.message
            false
        }
    }

    override fun health() = Link.Health(socket?.isClosed == false, rtt, 0f, lastError)

    override fun protectHint(): FileDescriptor? = null
}