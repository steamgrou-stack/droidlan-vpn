package com.droidlan.vpn.engine.openvpn

import android.content.Context
import com.droidlan.vpn.engine.model.VpnConfig
import com.droidlan.vpn.engine.TunnelEngine

/**
 * OpenVPN transport. Not implemented.
 *
 * Stated plainly rather than faked: OpenVPN is a large protocol (reliability layer, control/data channels,
 * 6 cipher suites, compression, TLS framing). Hand-rolling it is weeks of work with real security risk.
 * The correct move is wrapping libopenvpn3 via JNI, which needs the NDK and the library's build system.
 *
 * This stub exists so the config surface is already transport-agnostic and the UI can list OpenVPN profiles
 * without crashing; selecting one returns a clear error instead of a silent no-op.
 */
class OpenVpnEngine(
    private val cfg: VpnConfig,
    private val ctx: Context
) : TunnelEngine {

    override fun start(tunFd: Int) {
        throw UnsupportedOperationException(
            "OpenVPN transport is not implemented in this build. Use WireGuard, or rebuild with libopenvpn3 JNI bindings."
        )
    }

    override fun stop() = Unit

    override fun stats(): Pair<Long, Long> = 0L to 0L
}
