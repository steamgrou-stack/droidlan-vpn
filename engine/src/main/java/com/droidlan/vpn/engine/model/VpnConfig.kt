package com.droidlan.vpn.engine.model

/** How traffic reaches the tunnel. */
enum class RouteMode {
    /** Every app except an explicit exclusion list. */
    ALL_APPS,
    /** Only apps in [VpnConfig.selectedPackages]. */
    SPLIT_TUNNEL,
    /** No TUN at all; selected apps are pointed at a local SOCKS5/HTTP proxy. */
    PROXY
}

enum class Transport { WIREGUARD, OPENVPN }

/**
 * Immutable description of a tunnel. Built by the UI, handed to the service.
 *
 * Secrets (private key, password) are read from [SecretStore] by the engine at connect time so they
 * never sit in a Parcelable or in a saved instance state.
 */
data class VpnConfig(
    val id: String,
    val name: String,
    val transport: Transport,

    // WireGuard
    val wgPrivateKeyAlias: String? = null,   // Keystore alias, not the key
    val wgAddresses: List<String> = listOf("10.7.0.2/32"),
    val wgPeerPublicKey: String? = null,
    val wgEndpointHost: String? = null,
    val wgEndpointPort: Int = 51820,
    val wgPresharedKeyAlias: String? = null,
    val wgPersistentKeepalive: Int = 25,

    // OpenVPN
    val ovpnProfileUri: String? = null,
    val ovpnUsername: String? = null,
    val ovpnCertAlias: String? = null,

    // Proxy mode
    val proxyHost: String? = null,
    val proxyPort: Int = 1080,
    val proxyType: ProxyType = ProxyType.SOCKS5,

    // Routing
    val routeMode: RouteMode = RouteMode.ALL_APPS,
    val selectedPackages: List<String> = emptyList(),
    val excludedPackages: List<String> = emptyList(),
    val enableIpv4: Boolean = true,
    val enableIpv6: Boolean = false,
    val blockLocalLan: Boolean = false,
    val dns: List<String> = listOf("1.1.1.1", "9.9.9.9"),
    val mtu: Int = 1420,

    // Behaviour
    val autoConnect: Boolean = false,
    val autoConnectUntrustedOnly: Boolean = false,
    val trustSsidWhitelist: List<String> = emptyList(),
    val killSwitch: Boolean = true,
    val reconnectBackoff: Boolean = true,
    val batterySaver: Boolean = false,
    val obfuscate: Obfuscation = Obfuscation.NONE,
    val expectedDownloadMbps: Int = 0
)

enum class ProxyType { SOCKS5, HTTP }

/**
 * Obfuscation layers. AMNEZIA style = junk preambles + header tampering that defeats DPI
 * fingerprinting of a bare WireGuard handshake. UDP over TCP = TURN-style relay, costs ~15% throughput.
 */
enum class Obfuscation {
    NONE,
    AMNEZIA,        // junk packets, per-tunnel magic headers
    UDP_OVER_TCP,   // reliable carrier, survives hostile UDP filtering
    BOTH
}

/** Connection state surfaced to the UI and the notification. */
sealed interface TunnelState {
    data object Idle : TunnelState
    data class Connecting(val transport: Transport) : TunnelState
    data class Connected(
        val transport: Transport,
        val rxBytes: Long,
        val txBytes: Long,
        val sinceMillis: Long
    ) : TunnelState
    data class Reconnecting(val attempt: Int, val nextDelayMs: Long) : TunnelState
    data class Error(val message: String, val recoverable: Boolean) : TunnelState
}