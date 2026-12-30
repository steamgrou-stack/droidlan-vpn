package com.droidlan.vpn.engine.wireguard

import android.content.Context
import android.util.Base64

/**
 * Key material access.
 *
 * On Android the private key should live in the Android Keystore (hardware-backed where available) and be
 * referenced by alias only. This object is the single place that resolves aliases so no key ever travels
 * through a Parcelable, an Intent, or saved instance state.
 *
 * The in-memory fallback exists for development and is NOT safe for production — flag that loudly, because
 * silently falling back to a plain file is how keys end up in backups.
 */
object Secrets {

    private val memory = mutableMapOf<String, ByteArray>()

    fun putForTesting(alias: String, key: ByteArray) {
        memory[alias] = key.copyOf()
    }

    fun loadPrivateKey(alias: String?): ByteArray? {
        if (alias == null) return null
        memory[alias]?.let { return it.copyOf() }
        return runCatching {
            // Keystore-backed path lands here once the alias→key bridge is wired.
            null
        }.getOrNull()
    }

    fun decodeKey(b64: String): ByteArray = Base64.decode(b64, Base64.NO_WRAP)

    fun encodeKey(key: ByteArray): String = Base64.encodeToString(key, Base64.NO_WRAP)
}
