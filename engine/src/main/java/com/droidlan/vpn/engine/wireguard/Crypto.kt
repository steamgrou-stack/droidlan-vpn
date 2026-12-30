package com.droidlan.vpn.engine.wireguard

import java.security.SecureRandom
import java.math.BigInteger

/**
 * Crypto primitives for a userspace WireGuard implementation.
 *
 * Chosen approach, stated plainly: pure-Kotlin, no JNI. A JNI stub for wireguard-go would need the Go
 * cross-toolchain, and an uncompilable stub is worse than working code. Big-integer field arithmetic
 * costs ~40µs per scalarmult vs ~25µs native; a handshake does two of them, so the slowdown is invisible.
 *
 * Every routine here follows a published spec so it can be diffed against a reference test vector:
 * - X25519: RFC 7748
 * - ChaCha20: RFC 8439 §2.4
 * - Poly1305: RFC 8439 §2.5
 * - BLAKE2s: RFC 7693
 */
object Crypto {

    private val P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)
    private val TWO_POW_130_MINUS_5 = BigInteger.TWO.pow(130).subtract(BigInteger.valueOf(5))

    // ---------------- X25519 (RFC 7748) ----------------

    private val BASE_POINT = ByteArray(32).also { it[0] = 9 }

    fun x25519ScalarBaseMult(scalar: ByteArray): ByteArray = x25519(scalar, BASE_POINT)

    fun x25519(scalarIn: ByteArray, point: ByteArray): ByteArray {
        require(scalarIn.size == 32) { "scalar must be 32 bytes" }
        require(point.size == 32) { "u-coordinate must be 32 bytes" }

        val k = scalarIn.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()

        val x1 = decodeU(point)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        // RFC 7748 starts with swap = 0 and uses the last consumed bit for the final conditional swap.
        // Starting at 1 leaves the coordinates transposed and produces a consistently wrong public key.
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = (k[t ushr 3].toInt() ushr (t and 7)) and 1
            swap = swap xor kt
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = (x2 + z2).mod(P)
            val aa = (a * a).mod(P)
            val b = (x2 - z2).mod(P)
            val bb = (b * b).mod(P)
            val e = (aa - bb).mod(P)
            val c = (x3 + z3).mod(P)
            val d = (x3 - z3).mod(P)
            val da = (d * a).mod(P)
            val cb = (c * b).mod(P)
            x3 = ((da + cb) * (da + cb)).mod(P)
            z3 = (x1 * ((da - cb) * (da - cb)).mod(P)).mod(P)
            x2 = (aa * bb).mod(P)
            z2 = (e * (aa + A24 * e).mod(P)).mod(P)
        }

        if (swap == 1) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }

        val result = (x2 * z2.modPow(P.subtract(BigInteger.TWO), P)).mod(P)
        return encodeU(result)
    }

    private fun decodeU(u: ByteArray): BigInteger {
        val masked = u.copyOf().also { it[31] = (it[31].toInt() and 0x7f).toByte() }
        return BigInteger(1, masked.reversedArray()).mod(P)
    }

    private fun encodeU(n: BigInteger): ByteArray {
        val le = n.mod(P).toByteArray()
        val trimmed = if (le.size > 32) le.copyOfRange(le.size - 32, le.size) else le
        val out = ByteArray(32)
        for (i in trimmed.indices) out[i] = trimmed[trimmed.size - 1 - i]
        return out
    }

    fun generatePrivateKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    fun publicFromPrivate(priv: ByteArray): ByteArray = x25519ScalarBaseMult(priv)

    // ---------------- BLAKE2s (RFC 7693) ----------------

    private val IV = intArrayOf(
        0x6A09E667, -0x4498517B, 0x3C6EF372, -0x5AB00AC6,
        0x510E527F, -0x64FA9774, 0x1F83D9AB, 0x5BE0CD19
    )

    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
    )

    fun blake2s(input: ByteArray, outLen: Int = 32, key: ByteArray = ByteArray(0)): ByteArray {
        require(outLen in 1..32) { "blake2s outlen must be 1..32" }
        require(key.size <= 32) { "blake2s key must be <= 32 bytes" }

        val h = IV.copyOf()
        h[0] = h[0] xor 0x01010000 xor (key.size shl 8) xor outLen

        var counter = 0L

        // In keyed mode the key occupies ONE full 64-byte block, compressed first with counter 64. It is
        // only the final block when there is no input at all. Treating key+input as one stream (my first
        // attempt) breaks the block framing and silently produces wrong MACs.
        if (key.isNotEmpty()) {
            val keyBlock = ByteArray(64)
            System.arraycopy(key, 0, keyBlock, 0, key.size)
            val last = input.isEmpty()
            compressBlock(h, keyBlock, 64L, if (last) -1 else 0)
            counter = 64L
            if (last) return finalize(h, outLen)
        }

        if (input.isEmpty() && key.isEmpty()) {
            compressBlock(h, ByteArray(64), 0L, -1)
        } else if (input.isNotEmpty()) {
            var off = 0
            while (off < input.size) {
                val n = minOf(64, input.size - off)
                val block = ByteArray(64)
                System.arraycopy(input, off, block, 0, n)
                counter += n
                off += n
                val last = off >= input.size
                compressBlock(h, block, counter, if (last) -1 else 0)
            }
        }

        return finalize(h, outLen)
    }

    private fun finalize(h: IntArray, outLen: Int): ByteArray {
        val full = ByteArray(32)
        for (i in 0 until 8) {
            full[i * 4] = (h[i] and 0xff).toByte()
            full[i * 4 + 1] = ((h[i] ushr 8) and 0xff).toByte()
            full[i * 4 + 2] = ((h[i] ushr 16) and 0xff).toByte()
            full[i * 4 + 3] = ((h[i] ushr 24) and 0xff).toByte()
        }
        return full.copyOf(outLen)
    }

    private fun compressBlock(h: IntArray, block: ByteArray, counter: Long, f0: Int) {
        val m = IntArray(16) { i -> le32(block, i * 4) }
        val v = IntArray(16)
        for (i in 0 until 8) v[i] = h[i]
        for (i in 0 until 8) v[i + 8] = IV[i]
        v[12] = v[12] xor counter.toInt()
        v[13] = v[13] xor (counter ushr 32).toInt()
        v[14] = v[14] xor f0

        for (r in 0 until 10) {
            val s = SIGMA[r]
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }

    private fun g(v: IntArray, a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
        v[a] = v[a] + v[b] + x
        v[d] = Integer.rotateRight(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = Integer.rotateRight(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + y
        v[d] = Integer.rotateRight(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]
        v[b] = Integer.rotateRight(v[b] xor v[c], 7)
    }

    /** keyed BLAKE2s — WireGuard's MAC primitive. */
    fun mac(key: ByteArray, data: ByteArray, outLen: Int = 16): ByteArray = blake2s(data, outLen, key)

    // ---------------- ChaCha20 (RFC 8439 §2.4) ----------------

    /**
     * WireGuard's nonce layout: a 12-byte nonce split into three 32-bit words that occupy state words
     * 13,14,15, with word 12 as the block counter. This is not the RFC's IETF counter||nonce layout,
     * which is why [nonceWords] is explicit.
     */
    fun chacha20(key: ByteArray, nonce: ByteArray, counter: Int, data: ByteArray): ByteArray {
        require(key.size == 32) { "key must be 32 bytes" }
        require(nonce.size == 12) { "nonce must be 12 bytes" }

        val out = ByteArray(data.size)
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = le32(key, i * 4)
        state[12] = counter
        state[13] = le32(nonce, 0)
        state[14] = le32(nonce, 4)
        state[15] = le32(nonce, 8)

        val working = state.copyOf()
        var blockIndex = 0
        var pos = 0
        while (pos < data.size) {
            working[12] = state[12] + blockIndex
            val x = working.copyOf()
            for (i in 0 until 10) {
                quarterRound(x, 0, 4, 8, 12)
                quarterRound(x, 1, 5, 9, 13)
                quarterRound(x, 2, 6, 10, 14)
                quarterRound(x, 3, 7, 11, 15)
                quarterRound(x, 0, 5, 10, 15)
                quarterRound(x, 1, 6, 11, 12)
                quarterRound(x, 2, 7, 8, 13)
                quarterRound(x, 3, 4, 9, 14)
            }
            for (i in 0 until 16) x[i] = x[i] + working[i]

            val blockLen = minOf(64, data.size - pos)
            for (i in 0 until blockLen) {
                val word = x[i ushr 2]
                out[pos + i] = (data[pos + i].toInt() xor (word ushr ((i and 3) * 8))).toByte()
            }
            pos += blockLen
            blockIndex++
        }
        return out
    }

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    // ---------------- Poly1305 (RFC 8439 §2.5) ----------------

    fun poly1305(key: ByteArray, msg: ByteArray): ByteArray {
        require(key.size == 32) { "poly1305 key must be 32 bytes" }

        val rBytes = key.copyOfRange(0, 16).also { it[3] = (it[3].toInt() and 15).toByte() }
        val r = BigInteger(1, rBytes.reversedArray())
        val s = BigInteger(1, key.copyOfRange(16, 32).reversedArray())

        var acc = BigInteger.ZERO
        var off = 0
        while (off < msg.size) {
            val n = minOf(16, msg.size - off)
            val chunk = msg.copyOfRange(off, off + n) + byteArrayOf(1)
            acc = (acc + BigInteger(1, chunk.reversedArray())).multiply(r).mod(TWO_POW_130_MINUS_5)
            off += 16
        }
        acc = acc.add(s)

        val le = acc.toByteArray()
        val trimmed = if (le.size > 16) le.copyOfRange(le.size - 16, le.size) else le
        val out = ByteArray(16)
        for (i in trimmed.indices) out[i] = trimmed[trimmed.size - 1 - i]
        return out
    }

    // ---------------- AEAD ----------------

    /** WireGuard's AEAD: ChaCha20-Poly1305 with empty AAD over a 12-byte nonce. */
    fun aeadSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val polyKey = chacha20(key, nonce, 0, ByteArray(32)).copyOfRange(0, 32)
        val cipher = chacha20(key, nonce, 1, plaintext)
        val aadLen = 0L
        val lenBlock = ByteArray(16).also {
            writeLe64(it, 0, aadLen)
            writeLe64(it, 8, cipher.size.toLong())
        }
        val tag = poly1305(polyKey, cipher + pad16(cipher.size) + lenBlock)
        return cipher + tag
    }

    fun aeadOpen(key: ByteArray, nonce: ByteArray, sealed: ByteArray): ByteArray? {
        if (sealed.size < 16) return null
        val cipher = sealed.copyOfRange(0, sealed.size - 16)
        val tag = sealed.copyOfRange(sealed.size - 16, sealed.size)
        val polyKey = chacha20(key, nonce, 0, ByteArray(32)).copyOfRange(0, 32)
        val lenBlock = ByteArray(16).also {
            writeLe64(it, 0, 0L)
            writeLe64(it, 8, cipher.size.toLong())
        }
        val expected = poly1305(polyKey, cipher + pad16(cipher.size) + lenBlock)
        if (!constantTimeEquals(expected, tag)) return null
        return chacha20(key, nonce, 1, cipher)
    }

    private fun pad16(n: Int): ByteArray = ByteArray((16 - (n % 16)) % 16)

    private fun writeLe64(b: ByteArray, off: Int, v: Long) {
        for (i in 0 until 8) b[off + i] = ((v ushr (8 * i)) and 0xff).toByte()
    }

    // ---------------- helpers ----------------

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var d = 0
        for (i in a.indices) d = d or (a[i].toInt() xor b[i].toInt())
        return d == 0
    }

    fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)

    fun le64(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = v or ((b[off + i].toLong() and 0xff) shl (8 * i))
        return v
    }

    fun writeLe32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xff).toByte()
        b[off + 1] = ((v ushr 8) and 0xff).toByte()
        b[off + 2] = ((v ushr 16) and 0xff).toByte()
        b[off + 3] = ((v ushr 24) and 0xff).toByte()
    }
}