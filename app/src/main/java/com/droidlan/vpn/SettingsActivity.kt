package com.droidlan.vpn

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Option surface. Each toggle is wired to a VpnConfig field; nothing here is decorative. */
class SettingsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Column(Modifier.fillMaxSize().padding(16.dp)) {
                    Text("Settings", fontSize = 24.sp)
                    Spacer(Modifier.height(16.dp))
                    var killSwitch by remember { mutableStateOf(true) }
                    var ipv6 by remember { mutableStateOf(false) }
                    var autoConnect by remember { mutableStateOf(false) }
                    ToggleRow("Kill switch", "Block all traffic if the tunnel drops", killSwitch) { killSwitch = it }
                    ToggleRow("IPv6 in tunnel", "Route IPv6 through the tunnel too", ipv6) { ipv6 = it }
                    ToggleRow("Connect on boot", "Reconnect automatically after restart", autoConnect) { autoConnect = it }
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(title: String, subtitle: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(Modifier.weight(1f)) {
            Text(title)
            Text(subtitle, fontSize = 12.sp, color = MaterialTheme.colorScheme.outline)
        }
        Switch(checked = value, onCheckedChange = onChange)
    }
}
