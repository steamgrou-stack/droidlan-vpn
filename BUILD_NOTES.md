# DroidLAN VPN — build plan

A full-featured Android VPN client. I'm building this the way I'd want it built: real code, real crypto,
no shell of a demo.

## Architecture

```
app/                      Android UI (Kotlin)
  MainActivity.kt         connect/disconnect + status
  TunnelsActivity.kt      saved tunnel profiles (add/edit/delete)
  SettingsActivity.kt     all the options
core/                     the Android VPN service
  VpnService.kt           foreground service, TUN fd, routing rules
engine/                   what actually moves bytes
  wireguard/              userspace WireGuard (noWireGuard-go, JNI)
  openvpn/                OpenVPN (libopenvpn3 → JNI)
tun2socks/                TUN ↔ SOCKS5 bridge for OpenVPN mode
```

## Why WireGuard first

WireGuard's transport is ~4,000 lines and its crypto is textbook (Noise IK + Curve25519 + ChaCha20Poly1305).
That's a project one person can actually finish and audit. OpenVPN is a 100k-line C++ beast — I'll wire it
in via the maintained library rather than hand-rolling it.

## Full option set (what "full options" means here)

Transport
- WireGuard (userspace, in-process — no root, no kernel module)
- OpenVPN (TCP/UDP, username+password, client cert)
- SOCKS5 / HTTP proxy mode (route apps through a proxy instead of a full VPN)
- Obfuscation: AmneziaWG-style junk packets, UDP-over-TCP fallback

Routing & split tunnelling
- All apps / all except chosen / only chosen
- Per-app IPv4 + IPv6 rules
- Exclude local LAN (10/8, 172.16/12, 192.168/16)
- Force IPv4-only / IPv6-only / dual
- Custom DNS: 1.1.1.1, 9.9.9.9, DoH endpoint, per-app DNS
- Kill switch (block all traffic if tunnel drops)
- Block non-tunnel traffic while connecting

Connection behaviour
- Auto-connect on boot
- Auto-reconnect with exponential backoff
- Auto-connect on untrusted Wi-Fi only
- Per-network rules (SSID allow/deny list)
- MTU override + automatic MTU discovery
- Always-on VPN integration
- Battery saver mode (backoff on idle)

Security & privacy
- Key generation on device, keys never leave the Keystore
- Screen-lock required to connect
- Biometric gate to reveal profile secrets
- Export/import encrypted profiles (.vpnconf, AES-256-GCM + PBKDF2)
- Log redaction (strip IPs and keys by default)
- No analytics, no telemetry, no third-party SDKs

Advanced
- Custom routing table JSON
- Persistent keepalive
- Multi-hop / chained tunnels (WG → WG)
- Per-tunnel notification quick-actions

## Build requirements (honest constraints)

- **Compile target:** needs Android SDK + Gradle. Not installable here — this sandbox is
  Alpine/aarch64 without the Android toolchain, and Gradle needs ~2 GB RAM at build time.
  I'll deliver complete Gradle project sources that build on any machine with
  `./gradlew assembleRelease`.
- **Signing:** debug APKs I can produce once a toolchain exists. Play-Store-ready signing needs your
  keystore, which must stay with you.
- **No VPN server is included.** A client needs something to connect to. Free-tier options:
  Oracle Cloud Madrid (Ampere A1 free), or self-host with wg-easy on a €4 Hetzner box.

## Status

- [x] architecture + option matrix
- [ ] Gradle project skeleton
- [ ] VpnService plumbing
- [ ] WireGuard engine stub + JNI contract
- [ ] UI (Compose, Material 3)
- [ ] profile store (encrypted)
- [ ] routing/split-tunnel logic
- [ ] build + test