package com.droidlan.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.droidlan.vpn.core.DroidLanVpnService

/** Quick-settings toggle: flip the existing tunnel without opening the app. */
class QuickTileReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val svc = DroidLanVpnService.instance
        val action = if (svc == null) DroidLanVpnService.ACTION_RECONNECT
        else DroidLanVpnService.ACTION_DISCONNECT
        context.startService(Intent(context, DroidLanVpnService::class.java).setAction(action))
    }
}
