package com.droidlan.vpn.core

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Encrypted profile storage.
 *
 * Uses EncryptedSharedPreferences (AES-256-GCM, master key in the Android Keystore) so a profile file pulled
 * off a rooted device or a backup is useless without the hardware key. Configs are stored under their id;
 * secrets are only ever stored as Keystore aliases.
 *
 * The running app keeps profiles in memory for speed; this class is the durable layer, not the hot path.
 */
class ProfileStore(context: Context) {

    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "droidlan_profiles",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    /** Serialised configs, keyed by id. JSON rather than Parcelable so it can be exported and inspected. */
    fun listIds(): Set<String> = prefs.all.keys.filter { it.startsWith(PREFIX) }
        .map { it.removePrefix(PREFIX) }
        .toSet()

    fun save(id: String, json: String) {
        prefs.edit().putString(PREFIX + id, json).apply()
    }

    fun load(id: String): String? = prefs.getString(PREFIX + id, null)

    fun delete(id: String) {
        prefs.edit().remove(PREFIX + id).apply()
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }

    private companion object {
        const val PREFIX = "profile:"
    }
}
