package com.droidlan.vpn.engine.wireguard

/** WireGuard's KDF/hash extension helpers, whitepaper §5.4. */
object WireGuardKdf {

    /** HMAC-BLAKE2s based KDF: produces two 32-byte keys, one per output. */
    fun mixKdf(chainingKey: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val t0 = hmac(chainingKey, input)
        val t1 = hmac(t0, byteArrayOf(1))
        val t2 = hmac(t0, t1 + byteArrayOf(2))
        return t1 to t2
    }

    /** Single-output KDF, used for the psk2 step and transport key derivation. */
    fun kdf(chainingKey: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> = mixKdf(chainingKey, input)

    fun deriveTransportKeys(chainingKey: ByteArray): Pair<ByteArray, ByteArray> {
        val (send, recv) = mixKdf(chainingKey, ByteArray(0))
        return send to recv
    }

    fun mixHash(h: ByteArray, data: ByteArray): ByteArray =
        Crypto.blake2s(h + data, 32)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        // BLAKE2s keyed hashing, 64-byte block semantics
        var k = if (key.size > 32) Crypto.blake2s(key, 32) else key
        if (k.size < 32) k = k + ByteArray(32 - k.size)
        val inner = k + data
        return Crypto.blake2s(inner, 32, k)
    }

    /** WireGuard mac1: BLAKE2s-128 keyed with the recipient's static public key. */
    fun mac1(recipientStatic: ByteArray, message: ByteArray): ByteArray =
        Crypto.blake2s(message, 16, recipientStatic)

    /** mac2: keyed with the cookie; zero until a cookie reply arrives. */
    fun mac2(cookie: ByteArray, message: ByteArray): ByteArray =
        Crypto.blake2s(message, 16, cookie)
}