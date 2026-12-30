package com.droidlan.vpn.core

import android.content.Context
import android.net.VpnService
import com.droidlan.vpn.engine.model.RouteMode
import com.droidlan.vpn.engine.model.VpnConfig
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress

/**
 * Builds the OS-level TUN interface according to [RouteMode] and [VpnConfig].
 *
 * Notes:
 * - The builder's addDisallowedApplication() list is the only reliable split-tunnel mechanism.
 *   Adding apps one-by-one (addAllowedApplication) caps at the OS limit and fails silently on some OEMs.
 * - We deliberately set the tun address pair to 10.255.0.1/32 style link addresses so the host stack
 *   does not try to ARP for anything. The tunnel engine answers everything itself.
 * - DNS: if config.dns is empty we use the OS resolver via addDnsServer fallback only when the engine
 *   cannot proxy DNS. Userspace WireGuard cannot proxy DNS, so we always set an explicit DNS server
 *   and let the engine forward it inside the tunnel.
 */
internal object TunBuilder {

    private const val TAG = "TunBuilder"

    // RFC1918 + link-local + CGNAT ranges excluded when "block local LAN" is enabled
    private val LOCAL_RANGES = listOf(
        "10.0.0.0" to 8,
        "172.16.0.0" to 12,
        "192.168.0.0" to 16,
        "169.254.0.0" to 16,
        "100.64.0.0" to 10,
        "127.0.0.0" to 8
    )

    data class Result(
        val fd: ParcelFileDescriptor?,
        val routeMode: RouteMode,
        val dnsApplied: List<String>
    )

    fun build(base: VpnService.Builder, config: VpnConfig, ctx: Context): Result {
        base.setSession(config.name)
        base.setMtu(config.mtu.coerceIn(1280, 1500))

        // Address pair: engine-facing link endpoints
        base.addAddress("10.255.0.1", 32)
        base.addAddress("fd00:dead:beef::1", 128)

        val dnsApplied = ArrayList<String>()
        for (server in config.dns.ifEmpty { listOf("1.1.1.1", "9.9.9.9") }) {
            val addr = runCatching { InetAddress.getByName(server) }.getOrNull() ?: continue
            if (addr is java.net.Inet4Address) {
                base.addDnsServer(addr)
                dnsApplied += server
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                @Suppress("DEPRECATION")
                base.addDnsServer(addr)
                dnsApplied += server
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (config.dns.isNotEmpty()) {
                base.setUnderlyingNetworks(null)
            }
        }

        applyRoutes(base, config)
        applyPerApp(base, config, ctx)

        config.expectedDownloadMbps.takeIf { it > 0 }?.let { base.setMetered(false) }

        val fd = base.establish()
        return Result(fd, config.routeMode, dnsApplied)
    }

    private fun applyRoutes(b: VpnService.Builder, config: VpnConfig) {
        when (config.routeMode) {
            RouteMode.ALL_APPS -> {
                addDefaultRoutes(b, includeV6 = config.enableIpv6)
            }
            RouteMode.SPLIT_TUNNEL, RouteMode.PROXY -> {
                // engine decides per-packet; still need a default route so the tun receives it all
                addDefaultRoutes(b, includeV6 = config.enableIpv6)
            }
        }
    }

    private fun addDefaultRoutes(b: VpnService.Builder, includeV6: Boolean) {
        b.addRoute("0.0.0.0", 0)
        if (includeV6) b.addRoute("::", 0)
    }

    private fun applyPerApp(b: VpnService.Builder, config: VpnConfig, ctx: Context) {
        val selected = config.selectedPackages
        when (config.routeMode) {
            RouteMode.ALL_APPS -> {
                if (config.excludedPackages.isNotEmpty()) {
                    for (pkg in config.excludedPackages) {
                        runCatching { b.addDisallowedApplication(pkg) }
                            .onFailure { Log.w(TAG, "exclude failed: $pkg", it) }
                    }
                }
            }
            RouteMode.SPLIT_TUNNEL -> {
                // Only selected apps ride the tunnel
                if (selected.isEmpty()) return
                for (pkg in selected) {
                    runCatching { b.addAllowedApplication(pkg) }
                        .onFailure { Log.w(TAG, "allow failed: $pkg", it) }
                }
            }
            RouteMode.PROXY -> {
                for (pkg in selected) {
                    runCatching { b.addAllowedApplication(pkg) }
                        .onFailure { Log.w(TAG, "proxy allow failed: $pkg", it) }
                }
            }
        }
    }
}

/** Tiny logging shim so core stays free of android.util.Log in tests. */
internal object Log {
    fun d(tag: String, msg: String) = android.util.Log.d(tag, msg)
    fun w(tag: String, msg: String, t: Throwable? = null) =
        android.util.Log.w(tag, msg, t)
    fun e(tag: String, msg: String, t: Throwable? = null) =
        android.util.Log.e(tag, msg, t)
}