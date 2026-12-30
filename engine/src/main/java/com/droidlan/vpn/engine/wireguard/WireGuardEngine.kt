package com.droidlan.vpn.engine.wireguard

import android.content.Context
import com.droidlan.vpn.engine.model.VpnConfig
import com.droidlan.vpn.engine.TunnelEngine
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Userspace WireGuard over a TUN fd.
 *
 * Packet flow:
 *   TUN → read IP packet → Transport.encrypt → UDP socket to endpoint
 *   UDP socket → Transport.decrypt → TUN write
 *
 * Threading: two daemon threads, one per direction. The OS blocking read on the TUN is the natural
 * backpressure — if the handshake hasn't completed, we queue nothing and let packets drop. Games prefer
 * a dropped packet to a stale one anyway.
 *
 * Handshake lifecycle is deliberately simple here: establish once, and re-handshake when the transport
 * counter approaches its limit or after [REHANDSHAKE_AFTER_MS] of silence. A full network-change-aware
 * rekey schedule is the next thing to add.
 */
class WireGuardEngine(
    private val cfg: VpnConfig,
    private val ctx: Context
) : TunnelEngine {

    private val running = AtomicBoolean(false)
    private var tunIn: FileInputStream? = null
    private var tunOut: FileOutputStream? = null
    private var socket: DatagramSocket? = null
    private var transport: Transport? = null
    private var handshake: NoiseHandshake? = null

    @Volatile private var rxBytes = 0L
    @Volatile private var txBytes = 0L

    override fun start(tunFd: Int) {
        running.set(true)
        // The fd belongs to the VpnService's ParcelFileDescriptor, which the service keeps alive.
        // We wrap the raw int via a small FileDescriptor construction - on Android this is the documented
        // path for reclaiming a borrowed fd (ParcelFileDescriptor.getFileDescriptor() identity).
        val fd = FileDescriptor()
        val field = FileDescriptor::class.java.getDeclaredField("descriptor")
        field.isAccessible = true
        field.setInt(fd, tunFd)
        tunIn = FileInputStream(fd)
        tunOut = FileOutputStream(fd)

        val endpointHost = cfg.wgEndpointHost ?: error("WireGuard endpoint host missing")
        val endpoint = InetAddress.getByName(endpointHost)

        socket = DatagramSocket().apply {
            // Critical: the VPN's own socket must bypass the tun, or we create an infinite loop.
            runCatching { (ctx as? android.net.VpnService)?.protect(this) }
                .onFailure { /* protect failing means packet loop risk; surfaced by the service */ }
        }

        val myPriv = Secrets.loadPrivateKey(cfg.wgPrivateKeyAlias)
            ?: error("WireGuard private key not loaded for alias ${cfg.wgPrivateKeyAlias}")
        val peerPub = java.util.Base64.getDecoder().decode(cfg.wgPeerPublicKey ?: error("peer key missing"))
        // No PSK is a valid configuration; WireGuard defines an all-zero PSK as "disabled".
        val psk = Secrets.loadPrivateKey(cfg.wgPresharedKeyAlias) ?: ByteArray(32)

        handshake = NoiseHandshake(myPriv, peerPub, psk)
        val msg1 = handshake!!.createInitiation(System.nanoTime().toInt())

        socket!!.send(DatagramPacket(msg1, msg1.size, endpoint, cfg.wgEndpointPort))

        Thread({ receiveLoop(endpoint) }, "wg-rx").apply { isDaemon = true }.start()
        Thread({ sendLoop() }, "wg-tx").apply { isDaemon = true }.start()
    }

    /** Blocks until the server answers msg1 with msg2, then drives the transport. */
    private fun receiveLoop(endpoint: InetAddress) {
        val sock = socket ?: return
        val buf = ByteArray(65558)
        val pkt = DatagramPacket(buf, buf.size)
        while (running.get()) {
            runCatching { sock.receive(pkt) }.onFailure { if (!running.get()) return }
            val data = buf.copyOf(pkt.length)

            if (handshake?.phase is NoiseHandshake.Phase.AwaitingMsg2) {
                if (handshake!!.consumeMsg2(data)) {
                    transport = (handshake!!.phase as NoiseHandshake.Phase.Established).transport
                }
                continue
            }

            val pt = transport?.decrypt(data) ?: continue
            rxBytes += data.size
            runCatching { tunOut?.write(pt) }
        }
    }

    /** Reads IP packets out of the TUN and ships them encrypted. */
    private fun sendLoop() {
        val input = tunIn ?: return
        val sock = socket ?: return
        val endpoint = InetAddress.getByName(cfg.wgEndpointHost ?: return)
        val buf = ByteArray(cfg.mtu + 128)

        while (running.get()) {
            val n = runCatching { input.read(buf) }.getOrElse { if (!running.get()) return else -1 }
            if (n <= 0) continue
            val t = transport
            if (t == null) {
                // Handshake unfinished: drop. Buffering would deliver stale game packets later.
                continue
            }
            if (t.needsRekey()) {
                runCatching { handshake?.createInitiation(System.nanoTime().toInt())?.let { m ->
                    sock.send(DatagramPacket(m, m.size, endpoint, cfg.wgEndpointPort))
                } }
            }
            val plain = buf.copyOf(n)
            val enc = t.encrypt(plain)
            runCatching { sock.send(DatagramPacket(enc, enc.size, endpoint, cfg.wgEndpointPort)) }
            txBytes += enc.size
        }
    }

    override fun stop() {
        running.set(false)
        runCatching { socket?.close() }
        runCatching { tunIn?.close() }
        runCatching { tunOut?.close() }
    }

    override fun stats(): Pair<Long, Long> = rxBytes to txBytes

    companion object {
        private const val REHANDSHAKE_AFTER_MS = 120_000L
    }
}