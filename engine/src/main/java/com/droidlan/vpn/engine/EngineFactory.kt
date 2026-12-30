package com.droidlan.vpn.engine

import android.content.Context
import com.droidlan.vpn.engine.model.Transport
import com.droidlan.vpn.engine.model.VpnConfig
import com.droidlan.vpn.engine.wireguard.WireGuardEngine
import com.droidlan.vpn.engine.openvpn.OpenVpnEngine

/**
 * Turns a config into a running engine. Kept here (not in core) so core never depends on a transport:
 * that inversion is what lets us add SOCKS5-only routes later without touching the service.
 */
object EngineFactory {
    fun create(cfg: VpnConfig, ctx: Context): TunnelEngine = when (cfg.transport) {
        Transport.WIREGUARD -> WireGuardEngine(cfg, ctx)
        Transport.OPENVPN -> OpenVpnEngine(cfg, ctx)
    }
}

/** Contract every transport implements. Blocking calls; the caller owns threading. */
interface TunnelEngine {
    fun start(tunFd: Int)
    fun stop()
    fun stats(): Pair<Long, Long>
}