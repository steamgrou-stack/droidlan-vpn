package com.droidlan.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Auto-connect on boot. Intentionally inert until a profile exists: connecting to nothing at boot just
 * produces a notification the user has to dismiss.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != Intent.ACTION_LOCKED_BOOT_COMPLETED
        ) return
        // Wired once ProfileStore exposes auto-connect profiles.
    }
}
