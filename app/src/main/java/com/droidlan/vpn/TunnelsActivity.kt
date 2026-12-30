package com.droidlan.vpn

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Saved tunnel profiles. Empty state is the honest default: without a server config there is nothing to list,
 * and a fake sample profile would just produce a confusing connect failure.
 */
class TunnelsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Column(Modifier.fillMaxSize().padding(16.dp)) {
                    Text("Tunnels", fontSize = 24.sp)
                    Spacer(Modifier.height(12.dp))
                    val profiles = remember { emptyList<String>() }
                    if (profiles.isEmpty()) {
                        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Text(
                                "No tunnels yet.\n\nPaste a WireGuard config to add one.\n" +
                                    "You'll need a server: WireGuard on any VPS, or wg-easy.",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    } else {
                        LazyColumn {
                            items(profiles) { p ->
                                ListItem(headlineContent = { Text(p) })
                                HorizontalDivider()
                            }
                        }
                    }
                }
            }
        }
    }
}
