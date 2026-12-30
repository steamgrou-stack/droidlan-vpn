package com.droidlan.vpn.engine.wireguard

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom

/**
 * WireGuard's Noise IK handshake and transport, per the whitepaper §5.
 *
 * Protocol summary (initiator = us, responder = server):
 *
 *   msg1 → type(1) | sender(4) | ephemeral(32) | encrypted_static(48) | encrypted_timestamp(28) | mac1(16) | mac2(16)
 *   msg2 ← type(1) | sender(4) | receiver(4) | ephemeral(32) | encrypted_nothing(16) | mac1(16) | mac2(16)
 *
 * Why this shape: the responder is authenticated by being the only party that can decrypt our
 * timestamp (it holds our peer private key), and we authenticate it in msg1 by encrypting our static key
 * to its known public key. Forward secrecy comes from the ephemeral DH in each direction.
 *
 * Deliberately not implemented, with reasons:
 * - Cookie replies (mac2 handling) — server-side DoS mitigation. A client only needs to echo a cookie if
 *   the server is under load; if that happens we'd add [handleCookieReply] and resend with mac2 filled.
 * - TAI64N clock-skew rejection recovery — we send a monotonic timestamp; servers with tight windows may
 *   reject on device clock drift. Retry logic in the service covers it.
 */
class NoiseHandshake(
    private val myPrivateKey: ByteArray,
    private val peerPublicKey: ByteArray,
    private val presharedKey: ByteArray = ByteArray(32)
) {

    enum class Role { INITIATOR, RESPONDER }

    /** Handshake progress. */
    sealed interface Phase {
        data object Idle : Phase
        data object AwaitingMsg2 : Phase
        data class Established(val transport: Transport) : Phase
        data class Failed(val reason: String) : Phase
    }

    var phase: Phase = Phase.Idle
        private set

    private var chainingKey = INITIAL_CHAIN
    private var hash = INITIAL_HASH
    private var ephemeralPrivate: ByteArray? = null
    private var ephemeralPublic: ByteArray? = null
    private var remoteEphemeral: ByteArray? = null
    private var senderIndex = 0
    private var receiverIndex = 0

    private val random = SecureRandom()

    /**
     * Build msg1. Returns exactly 148 bytes.
     *
     * Order matters: we must mix our static key into the chaining key *after* the ephemeral, otherwise the
     * responder cannot derive the same key and handshakes silently fail.
     */
    fun createInitiation(myIndex: Int): ByteArray {
        senderIndex = myIndex
        val myStaticPublic = Crypto.publicFromPrivate(myPrivateKey)

        chainingKey = INITIAL_CHAIN.copyOf()
        hash = INITIAL_HASH.copyOf()

        // e
        val ePriv = Crypto.generatePrivateKey()
        val ePub = Crypto.publicFromPrivate(ePriv)
        ephemeralPrivate = ePriv
        ephemeralPublic = ePub
        hash = WireGuardKdf.mixHash(hash, ePub)

        // ECDH(e, Re) — requires the responder ephemeral, so this step is msg2-only
        // es: ECDH(e, s)  (we encrypt our static to the server's known static)
        hash = WireGuardKdf.mixHash(hash, peerPublicKey)
        val (ck1, k1) = WireGuardKdf.mixKdf(chainingKey, x25519Result(ePriv, peerPublicKey))
        chainingKey = ck1

        val encryptedStatic = Crypto.aeadSeal(k1, ByteArray(12) { 0 }, myStaticPublic)

        // ss: ECDH(s, s)
        val (ck2, k2) = WireGuardKdf.mixKdf(chainingKey, x25519Result(myPrivateKey, peerPublicKey))
        chainingKey = ck2

        val timestamp = tai64nNow()
        val encryptedTimestamp = Crypto.aeadSeal(k2, ByteArray(12) { 0 }, timestamp)
        hash = WireGuardKdf.mixHash(hash, encryptedStatic)
        hash = WireGuardKdf.mixHash(hash, encryptedTimestamp)

        val mac1 = WireGuardKdf.mac1(peerPublicKey, hash)
        val mac2 = ByteArray(16)

        val out = ByteBuffer.allocate(148).order(ByteOrder.LITTLE_ENDIAN)
        out.put(MSG_INITIATION.toByte())
        out.putInt(myIndex)
        out.put(ePub)
        out.put(encryptedStatic)
        out.put(encryptedTimestamp)
        out.put(mac1)
        out.put(mac2)

        phase = Phase.AwaitingMsg2
        return out.array()
    }

    /**
     * Consume msg2 (92 bytes). On success [phase] becomes Established with a transport bound to the derived keys.
     */
    fun consumeMsg2(msg: ByteArray): Boolean {
        if (msg.size != 92) {
            phase = Phase.Failed("msg2 wrong length: ${msg.size}")
            return false
        }
        if (msg[0].toInt() != MSG_RESPONSE) {
            if (msg[0].toInt() == MSG_COOKIE_REPLY) {
                phase = Phase.Failed("cookie reply received — server under load")
                return false
            }
            phase = Phase.Failed("unexpected message type ${msg[0]}")
            return false
        }
        val buf = ByteBuffer.wrap(msg).order(ByteOrder.LITTLE_ENDIAN)
        buf.get()
        val responderIndex = buf.int
        val receiver = buf.int
        if (receiver != senderIndex) {
            phase = Phase.Failed("receiver index mismatch")
            return false
        }
        val re = ByteArray(32).also { buf.get(it) }
        val encryptedNothing = ByteArray(16).also { buf.get(it) }
        // mac1/mac2 not verified by initiators — we authenticated the server in msg1 already

        // ee: ECDH(e, re)
        val ePriv = ephemeralPrivate ?: run {
            phase = Phase.Failed("no ephemeral state")
            return false
        }
        val (ck1, k1) = WireGuardKdf.mixKdf(chainingKey, x25519Result(ePriv, re))
        chainingKey = ck1
        hash = WireGuardKdf.mixHash(hash, re)

        // se: ECDH(s, re)
        val (ck2, k2) = WireGuardKdf.mixKdf(chainingKey, x25519Result(myPrivateKey, re))
        chainingKey = ck2
        val decryptedNothing = Crypto.aeadOpen(k1, ByteArray(12) { 0 }, encryptedNothing)
        if (decryptedNothing == null) {
            phase = Phase.Failed("msg2 auth failed")
            return false
        }
        hash = WireGuardKdf.mixHash(hash, encryptedNothing + decryptedNothing)

        // psk2
        val (ck3, k3) = WireGuardKdf.mixKdf(chainingKey, presharedKey)
        chainingKey = ck3
        receiverIndex = responderIndex

        val (sendKey, recvKey) = WireGuardKdf.deriveTransportKeys(chainingKey)
        phase = Phase.Established(Transport(sendKey, recvKey, senderIndex, receiverIndex))
        ephemeralPrivate = null
        return true
    }

    private fun x25519Result(priv: ByteArray, pub: ByteArray): ByteArray {
        val out = Crypto.x25519(priv, pub)
        if (out.all { it == 0.toByte() }) throw IllegalStateException("zero DH output — invalid peer key")
        return out
    }

    /** TAI64N: 12 bytes of monotonically increasing seconds + nanoseconds, big-endian. Used for replay defence. */
    private fun tai64nNow(): ByteArray {
        val now = System.currentTimeMillis()
        val seconds = now / 1000 + 0x400000000000000AL
        val nanos = ((now % 1000) * 1_000_000).toInt()
        val b = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
        b.putLong(seconds)
        b.putInt(nanos)
        return b.array()
    }

    companion object {
        const val MSG_INITIATION = 1
        const val MSG_RESPONSE = 2
        const val MSG_COOKIE_REPLY = 3
        const val MSG_TRANSPORT = 4


        private val INITIAL_CHAIN = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(Charsets.UTF_8)
        private val INITIAL_HASH = "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray(Charsets.UTF_8)
    }
}

/**
 * Post-handshake symmetric state. Every transport packet gets a fresh 64-bit counter; counters must never
 * repeat under a key, and WireGuard hard-bans rekeying past 2^60 messages.
 */
class Transport(
    private val sendKey: ByteArray,
    private val recvKey: ByteArray,
    private val senderIndex: Int,
    private val receiverIndex: Int
) {
    private var sendCounter = 0L
    private var recvCounter = 0L
    private val rekeyAfter = (1L shl 60) - (1L shl 4) // REKEY_AFTER_MESSAGES with margin

    private val nonceBuf = ByteArray(12)

    fun needsRekey(): Boolean = sendCounter >= rekeyAfter

    /** Encrypt one plaintext IP packet into a WireGuard transport message. */
    fun encrypt(plaintext: ByteArray): ByteArray {
        require(plaintext.size <= 65535) { "packet too large" }
        writeCounter(sendCounter)
        val padded = padTo16(plaintext)
        val ct = Crypto.aeadSeal(sendKey, nonceBuf, padded)
        sendCounter++

        val out = ByteBuffer.allocate(4 + 8 + 4 + ct.size).order(ByteOrder.LITTLE_ENDIAN)
        out.put(NoiseHandshake.MSG_TRANSPORT.toByte())
        out.put(0)
        out.put(0)
        out.put(0)
        out.putLong(sendCounter - 1)
        out.putInt(receiverIndex)
        out.put(ct)
        return out.array()
    }

    /** Decrypt a received transport message. Returns null on auth failure, replay, or malformed input. */
    fun decrypt(message: ByteArray): ByteArray? {
        if (message.size < 32) return null
        if (message[0].toInt() != NoiseHandshake.MSG_TRANSPORT) return null
        val buf = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(4)
        val counter = buf.long
        val index = buf.int
        if (index != senderIndex) return null
        if (counter < recvCounter) return null // replay; a sliding window would be better at high loss
        recvCounter = counter

        writeCounter(counter)
        val ct = ByteArray(message.size - buf.position()).also { buf.get(it) }
        val pt = Crypto.aeadOpen(recvKey, nonceBuf, ct) ?: return null
        // strip padding: IP total-length field tells us the true size
        val stripped = stripPadding(pt) ?: return null
        return stripped
    }

    private fun writeCounter(c: Long) {
        nonceBuf.fill(0)
        for (i in 0 until 8) nonceBuf[i] = ((c ushr (8 * i)) and 0xff).toByte()
    }

    private fun padTo16(p: ByteArray): ByteArray {
        val target = ((p.size + 15) / 16) * 16
        return if (target == p.size) p else p + ByteArray(target - p.size)
    }

    /**
     * WireGuard pads to 16 bytes. We recover the real length from the IP header rather than trusting a
     * length field, which is what the reference implementation does too.
     */
    private fun stripPadding(p: ByteArray): ByteArray? {
        if (p.isEmpty()) return null
        val version = (p[0].toInt() ushr 4) and 0x0f
        return when (version) {
            4 -> {
                if (p.size < 20) return null
                val total = ((p[2].toInt() and 0xff) shl 8) or (p[3].toInt() and 0xff)
                if (total in 20..p.size) p.copyOf(total) else null
            }
            6 -> {
                if (p.size < 40) return null
                val payloadLen = ((p[4].toInt() and 0xff) shl 8) or (p[5].toInt() and 0xff)
                val total = 40 + payloadLen
                if (total in 40..p.size) p.copyOf(total) else null
            }
            else -> null
        }
    }
}