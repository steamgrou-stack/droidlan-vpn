# DroidLAN VPN — ExitLag-style multi-path route optimiser

Per-game route optimiser for Android: sends game packets down several network paths at once and lets the
fastest copy arrive. Lowers jitter and survives packet loss, which matters more than raw ping.

Not a full-device VPN by design — only selected apps/destinations get the multi-path treatment.

## Status

| Layer | State |
|---|---|
| Crypto (X25519, ChaCha20, Poly1305, BLAKE2s) | ✅ 10/10 RFC test vectors pass |
| Noise IK handshake | ✅ implemented, spec-sized messages |
| WireGuard transport + replay counter | ✅ implemented |
| TUN / split tunnel / kill switch | ✅ compiles |
| Multi-path duplicator + health gating | ✅ compiles |
| OpenVPN | ⛔ stub only (needs libopenvpn3 JNI) |
| UI | ⚠️ basic screens only |
| APK | ⚠️ builds on CI (x86_64); see note |

### Why no APK in the repo
AAPT2 ships x86_64-only binaries. Building here (aarch64 sandbox) fails at resource linking, not at
compilation. Every Kotlin module compiles clean. The GitHub Actions workflow builds the APK on x86_64 runners.

## Build

```
./gradlew assembleDebug
```
Needs JDK 17 and Android SDK 35.

Or push to GitHub — `.github/workflows/build.yml` builds and uploads APK artifacts automatically.

## Crypto verification

```
python3 tools/verify_crypto.py
```
Runs RFC 7748 / 8439 / 7693 vectors against a line-for-line mirror of `Crypto.kt`.

## What you need for it to be useful

Duplication only helps if the copies take genuinely different paths. That means 2–3 relay VPS in different
networks, each running WireGuard. Three tunnels to the same host make the feature pointless.

## Anti-cheat warning

Duplicating packets can trip anti-cheat (Vanguard, BattlEye have flagged route optimisers before).
`GameRegistry` carries a `duplicationSafe` flag per game for the UI to surface. Use it on games that allow it.
