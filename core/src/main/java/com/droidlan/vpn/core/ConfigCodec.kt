package com.droidlan.vpn.core

import android.os.Bundle
import com.droidlan.vpn.engine.model.Obfuscation
import com.droidlan.vpn.engine.model.RouteMode
import com.droidlan.vpn.engine.model.Transport
import com.droidlan.vpn.engine.model.VpnConfig

/**
 * Moves a [VpnConfig] through an Intent as primitives.
 *
 * Why not Parcelable: secrets are never in the config (they're aliases), but the config still describes the
 * user's tunnel topology. A Bundle of primitives is easy to validate and survives API differences between
 * OEMs in ways custom Parcelable code historically has not.
 */
object ConfigCodec {

    fun encode(cfg: VpnConfig): Bundle = Bundle().apply {
        putString("id", cfg.id)
        putString("name", cfg.name)
        putString("transport", cfg.transport.name)
        putString("mode", cfg.routeMode.name)
        putInt("mtu", cfg.mtu)
        putBoolean("ipv4", cfg.enableIpv4)
        putBoolean("ipv6", cfg.enableIpv6)
        putBoolean("killSwitch", cfg.killSwitch)
        putBoolean("autoConnect", cfg.autoConnect)
        putBoolean("obfuscate", cfg.obfuscate != Obfuscation.NONE)
        putString("wgEndpointHost", cfg.wgEndpointHost)
        putInt("wgEndpointPort", cfg.wgEndpointPort)
        putString("wgPeerPublicKey", cfg.wgPeerPublicKey)
        putStringArrayList("dns", ArrayList(cfg.dns))
        putStringArrayList("packages", ArrayList(cfg.selectedPackages))
        putStringArrayList("excluded", ArrayList(cfg.excludedPackages))
    }

    fun decode(b: Bundle): VpnConfig? {
        val id = b.getString("id") ?: return null
        return VpnConfig(
            id = id,
            name = b.getString("name") ?: "Tunnel",
            transport = runCatching { Transport.valueOf(b.getString("transport") ?: "WIREGUARD") }
                .getOrDefault(Transport.WIREGUARD),
            routeMode = runCatching { RouteMode.valueOf(b.getString("mode") ?: "ALL_APPS") }
                .getOrDefault(RouteMode.ALL_APPS),
            mtu = b.getInt("mtu", 1420),
            enableIpv4 = b.getBoolean("ipv4", true),
            enableIpv6 = b.getBoolean("ipv6", false),
            killSwitch = b.getBoolean("killSwitch", true),
            autoConnect = b.getBoolean("autoConnect", false),
            obfuscate = if (b.getBoolean("obfuscate", false)) Obfuscation.AMNEZIA else Obfuscation.NONE,
            wgEndpointHost = b.getString("wgEndpointHost"),
            wgEndpointPort = b.getInt("wgEndpointPort", 51820),
            wgPeerPublicKey = b.getString("wgPeerPublicKey"),
            dns = b.getStringArrayList("dns") ?: listOf("1.1.1.1", "9.9.9.9"),
            selectedPackages = b.getStringArrayList("packages") ?: emptyList(),
            excludedPackages = b.getStringArrayList("excluded") ?: emptyList()
        )
    }
}
