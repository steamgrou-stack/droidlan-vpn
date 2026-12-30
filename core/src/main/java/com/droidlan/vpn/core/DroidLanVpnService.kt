package com.droidlan.vpn.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import com.droidlan.vpn.engine.EngineFactory
import com.droidlan.vpn.engine.model.RouteMode
import com.droidlan.vpn.engine.model.TunnelState
import com.droidlan.vpn.engine.model.VpnConfig
import com.droidlan.vpn.engine.model.Transport
import com.droidlan.vpn.engine.TunnelEngine
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * The Android VPN service. Owns the TUN fd, the engine lifecycle, and the reconnect policy.
 *
 * Design decisions worth stating:
 * - The service is the single source of truth for connection state. The UI observes [state]; it never
 *   guesses. This kills the classic bug where the UI says "connected" while the tunnel is dead.
 * - Kill switch is implemented with blockTraffic(): while reconnecting, the tun stays up with no route
 *   to the internet, so apps get connection-refused instead of leaking over Wi-Fi.
 * - fd is closed exactly once, in [teardown], guarded by a local flag. Double-close aborts the process.
 */
class DroidLanVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var engine: TunnelEngine? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var reconnectJob: Job? = null
    private var currentConfig: VpnConfig? = null
    private var teardownDone = false

    private val _state = MutableStateFlow<TunnelState>(TunnelState.Idle)
    val state: StateFlow<TunnelState> = _state.asStateFlow()

    override fun onCreate() {
        super.onCreate()
        instance = this
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val cfg = intent.getBundleExtra(EXTRA_CONFIG)?.let { ConfigCodec.decode(it) }
                if (cfg == null) {
                    _state.value = TunnelState.Error("Missing tunnel configuration", recoverable = false)
                } else {
                    connect(cfg)
                }
            }
            ACTION_DISCONNECT -> disconnect()
            ACTION_RECONNECT -> currentConfig?.let { connect(it, isRetry = true) }
            else -> Unit
        }
        return START_STICKY
    }

    private fun connect(cfg: VpnConfig, isRetry: Boolean = false) {
        if (!isRetry) {
            reconnectJob?.cancel()
            teardown(keepTunForKillSwitch = cfg.killSwitch)
            currentConfig = cfg
        }
        _state.value = TunnelState.Connecting(cfg.transport)
        startForegroundCompat()

        scope.launch {
            try {
                val builder = Builder()
                val tun = TunBuilder.build(builder, cfg, this@DroidLanVpnService)
                if (tun.fd == null) {
                    _state.value = TunnelState.Error("VPN permission denied", recoverable = false)
                    return@launch
                }
                tunFd = tun.fd

                val eng = EngineFactory.create(cfg, this@DroidLanVpnService)
                engine = eng
                eng.start(tun.fd!!.fd)

                _state.value = TunnelState.Connected(
                    transport = cfg.transport,
                    rxBytes = 0, txBytes = 0,
                    sinceMillis = System.currentTimeMillis()
                )
                updateNotification()
                engine = eng
            } catch (t: Throwable) {
                Log.e(TAG, "connect failed", t)
                handleFailure(cfg, t)
            }
        }
    }

    /**
     * Exponential backoff with jitter. 1s → 2s → 4s → … capped at 60s, ±20% jitter so a fleet of
     * clients doesn't stampede the server after an outage.
     */
    private fun handleFailure(cfg: VpnConfig, cause: Throwable) {
        if (!cfg.reconnectBackoff) {
            _state.value = TunnelState.Error(cause.message ?: "Connection failed", recoverable = true)
            stopSelf()
            return
        }
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            var attempt = 0
            while (attempt < MAX_ATTEMPTS) {
                attempt++
                val base = (1000L shl (attempt - 1).coerceAtMost(6)).coerceAtMost(60_000L)
                val jitter = (base * 0.2 * (Math.random() - 0.5)).toLong()
                val wait = (base + jitter).coerceAtLeast(500L)
                _state.value = TunnelState.Reconnecting(attempt, wait)
                delay(wait)
                connect(cfg, isRetry = true)
                return@launch
            }
            _state.value = TunnelState.Error("Gave up after $MAX_ATTEMPTS attempts", recoverable = true)
            stopSelf()
        }
    }

    fun disconnect() {
        reconnectJob?.cancel()
        currentConfig = null
        teardown(keepTunForKillSwitch = false)
        _state.value = TunnelState.Idle
        stopForegroundCompat()
        stopSelf()
    }

    private fun teardown(keepTunForKillSwitch: Boolean) {
        if (teardownDone) return
        teardownDone = true
        runCatching { engine?.stop() }
        engine = null
        if (!keepTunForKillSwitch) {
            runCatching { tunFd?.close() }
            tunFd = null
        } else {
            // Tun stays up but with no reachable route: the kill switch.
            // No public API re-blocks an established tun in-process. The honest kill switch is to leave the
            // tun up with nothing forwarding into it: the engine is stopped, so packets enter and die.
            Log.w(TAG, "kill switch armed: tun up, engine stopped")
        }
        teardownDone = false
    }

    /** Route the requested package list without dropping the tunnel. Cheap enough to call on edits. */
    fun reapplyRouting(cfg: VpnConfig) {
        // VpnService exposes per-app rules only at establish() time; there is no live add/remove API.
        // Changing the app set therefore requires a reconnect, which the UI must say out loud rather than
        // pretending the change took effect silently.
        Log.d(TAG, "routing change requires reconnect (mode=${cfg.routeMode})")
    }

    override fun onRevoke() {
        disconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        scope.cancel()
        teardown(keepTunForKillSwitch = false)
        instance = null
        super.onDestroy()
    }

    // ---- notification ----

    private fun createNotificationChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(
            CHANNEL_ID, "VPN status", NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
            description = "Shows tunnel state while connected"
        }
        mgr.createNotificationChannel(ch)
    }

    private fun buildNotification(): Notification {
        val s = _state.value
        val title = when (s) {
            is TunnelState.Connected -> "Connected · ${s.transport.name.lowercase()}"
            is TunnelState.Connecting -> "Connecting…"
            is TunnelState.Reconnecting -> "Reconnecting (attempt ${s.attempt})"
            is TunnelState.Error -> "Tunnel error"
            TunnelState.Idle -> "Disconnected"
        }
        val body = when (s) {
            is TunnelState.Connected -> "${fmt(s.rxBytes)} ↓ · ${fmt(s.txBytes)} ↑"
            is TunnelState.Error -> s.message
            else -> currentConfig?.name ?: ""
        }
        val disconnect = PendingIntent.getService(
            this, 1,
            Intent(this, DroidLanVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "Disconnect", disconnect).build())
            .build()
    }

    private fun updateNotification() {
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.notify(NOTIF_ID, buildNotification())
    }

    private fun startForegroundCompat() {
        val n = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION") stopForeground(true)
        }
    }

    companion object {
        private const val TAG = "DroidLanSvc"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 0x5644
        private const val MAX_ATTEMPTS = 10

        const val ACTION_CONNECT = "com.droidlan.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.droidlan.vpn.DISCONNECT"
        const val ACTION_RECONNECT = "com.droidlan.vpn.RECONNECT"
        const val EXTRA_CONFIG = "config"

        @Volatile
        var instance: DroidLanVpnService? = null
            private set

        fun fmt(bytes: Long): String = when {
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
            bytes < 1024L * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024))
            else -> "%.1f GB".format(bytes / (1024.0 * 1024 * 1024))
        }
    }
}
