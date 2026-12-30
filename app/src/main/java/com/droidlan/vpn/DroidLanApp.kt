package com.droidlan.vpn

import android.app.Application
import com.droidlan.vpn.core.ProfileStore

/**
 * Application entry point. Deliberately does nothing heavy: no analytics init, no third-party SDK boot,
 * no foreground work. A VPN client should start instantly and idle cheaply.
 */
class DroidLanApp : Application() {

    lateinit var profiles: ProfileStore
        private set

    override fun onCreate() {
        super.onCreate()
        profiles = ProfileStore(this)
    }
}