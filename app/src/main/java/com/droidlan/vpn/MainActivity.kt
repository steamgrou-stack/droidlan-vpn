package com.droidlan.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.droidlan.vpn.core.ConfigCodec
import com.droidlan.vpn.core.DroidLanVpnService
import com.droidlan.vpn.engine.model.RouteMode
import com.droidlan.vpn.engine.model.Transport
import com.droidlan.vpn.engine.model.TunnelState
import com.droidlan.vpn.engine.model.VpnConfig

/**
 * Home screen: one switch, live byte counters, and the route summary.
 *
 * The state shown is the service's state, never a local guess. That single rule is what keeps a VPN UI
 * honest — every "says connected but nothing works" bug lives in a UI that tracks its own belief.
 */
class MainActivity : ComponentActivity() {

    private var pendingConfig: VpnConfig? = null

    private val consentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            pendingConfig?.let { startTunnel(it) }
        }
        pendingConfig = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            DroidLanTheme {
                HomeScreen(
                    onToggle = { cfg, connected ->
                        if (connected) stopTunnel() else requestConnect(cfg)
                    },
                    onOpenTunnels = { startActivity(Intent(this, TunnelsActivity::class.java)) },
                    onOpenSettings = { startActivity(Intent(this, SettingsActivity::class.java)) }
                )
            }
        }
    }

    private fun requestConnect(cfg: VpnConfig) {
        val consent = VpnService.prepare(this)
        if (consent != null) {
            pendingConfig = cfg
            consentLauncher.launch(consent)
        } else {
            startTunnel(cfg)
        }
    }

    private fun startTunnel(cfg: VpnConfig) {
        val intent = Intent(this, DroidLanVpnService::class.java).apply {
            action = DroidLanVpnService.ACTION_CONNECT
            putExtra(DroidLanVpnService.EXTRA_CONFIG, ConfigCodec.encode(cfg))
        }
        startForegroundService(intent)
    }

    private fun stopTunnel() {
        val intent = Intent(this, DroidLanVpnService::class.java).apply {
            action = DroidLanVpnService.ACTION_DISCONNECT
        }
        startService(intent)
    }
}

@Composable
private fun DroidLanTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF4FC3F7),
            background = Color(0xFF0B1220),
            surface = Color(0xFF151D2C)
        ),
        content = content
    )
}

@Composable
private fun HomeScreen(
    onToggle: (VpnConfig, Boolean) -> Unit,
    onOpenTunnels: () -> Unit,
    onOpenSettings: () -> Unit
) {
    val ctx = LocalContext.current
    var state by remember { mutableStateOf<TunnelState>(TunnelState.Idle) }

    // Poll the service's published state. A Flow would be better; the service instance is only alive
    // while connected, so polling keeps the reconnect path simple and avoids a stale collector.
    LaunchedEffect(Unit) {
        while (true) {
            DroidLanVpnService.instance?.let { state = it.state.value }
            kotlinx.coroutines.delay(700)
        }
    }

    // Snapshot the state into a plain local: smart casts do not apply to `by remember` delegated
    // properties, which is why the first CI build failed here and the local one is not proof.
    val s = state
    val connected = s is TunnelState.Connected
    val connecting = s is TunnelState.Connecting || s is TunnelState.Reconnecting

    // Placeholder profile until the profile editor lands. Kept explicit so it's obvious in code review.
    val demo = remember {
        VpnConfig(id = "default", name = "My Tunnel", transport = Transport.WIREGUARD, routeMode = RouteMode.ALL_APPS)
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(48.dp))
        Text("DroidLAN", fontSize = 30.sp, fontWeight = FontWeight.Bold, color = Color.White)
        Text(
            when (s) {
                is TunnelState.Connected -> "Connected · ${s.transport.name.lowercase()}"
                is TunnelState.Connecting -> "Connecting…"
                is TunnelState.Reconnecting -> "Reconnecting (${s.attempt})"
                is TunnelState.Error -> s.message
                TunnelState.Idle -> "Disconnected"
            },
            color = if (connected) Color(0xFF69F0AE) else Color(0xFF90A4AE),
            modifier = Modifier.padding(top = 8.dp)
        )

        Spacer(Modifier.height(40.dp))

        Button(
            onClick = { onToggle(demo, connected) },
            enabled = !connecting,
            shape = RoundedCornerShape(50),
            modifier = Modifier.size(160.dp)
        ) {
            Text(if (connected) "STOP" else "START", fontSize = 22.sp, fontWeight = FontWeight.Bold)
        }

        if (s is TunnelState.Connected) {
            Spacer(Modifier.height(24.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(32.dp)) {
                Stat("↓", DroidLanVpnService.fmt(s.rxBytes))
                Stat("↑", DroidLanVpnService.fmt(s.txBytes))
            }
        }

        Spacer(Modifier.weight(1f))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceEvenly
        ) {
            OutlinedButton(onClick = onOpenTunnels) { Text("Tunnels") }
            OutlinedButton(onClick = onOpenSettings) { Text("Settings") }
        }
    }
}

@Composable
private fun Stat(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, color = Color(0xFF4FC3F7), fontSize = 18.sp)
        Text(value, color = Color.White, fontSize = 16.sp)
    }
}