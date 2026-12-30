# DroidLAN VPN → "ExitLag-style" game route optimiser

## What ExitLag actually is (and isn't)

ExitLag is **not a VPN**. It doesn't put your whole device behind one tunnel. It's a
**per-game, multi-path route optimiser**:

1. You pick a game. It knows that game's server IP ranges.
2. It opens **several simultaneous routes** to the game (up to ~4–8 paths), through
   private backbone nodes, using different carriers/peering.
3. It sends each game packet **duplicated down all paths**; the first copy to arrive wins,
   the rest are dropped by the destination.
4. Result: lower jitter and packet loss survive, which matters more than raw ping for
   most games.

The core insight is **duplication + race**, not encryption. That's what I need to build.

## Why the architecture changes

A single WireGuard tunnel (what I was building) gives you *one* path. That's the wrong
shape for this feature. So the engine becomes **rule-driven per-application routing with
optional packet duplication**, and WireGuard becomes just one of the link types a route
can use.

```
                    ┌─────────── Route A (WireGuard → FRA) ───────────┐
 app packets ──►   ├─────────── Route B (SOCKS5 → AMS) ──────────────┤ ──► game server
 (TUN, selected     └─────────── Route C (direct, baseline) ──────────┘
  apps only)
```

## Feature set, mapped to ExitLag's

| ExitLag feature | How I build it |
|---|---|
| Game library with server ranges | Bundled JSON of game → IP/CIDR lists, user-editable |
| Auto-detect running game | Read `/proc/net/*` on the TUN for traffic to a known range, or `UsageStatsManager` foreground app |
| Multi-path routing | `MultiPathRouter` — N concurrent links, per-link health + RTT |
| Packet duplication (their "Multipath") | `Duplicator` — every game packet cloned to all healthy links; receiver side dedups by seq |
| Region selection | Node picker; each node = one link endpoint |
| Route optimisation / "smart route" | Periodic RTT probe per link, drop links > (best + threshold) |
| Per-game profiles | Profile = game + node set + duplication on/off + DNS |
| Ping / RTT graph live in app | `RttProbe` ICMP-free UDP echo to the node, 100ms sampling |
| Kill switch, split tunnel | reuse what I already wrote |

## Honest constraints — read this before expecting magic

1. **You need relay nodes.** ExitLag runs ~150 private nodes worldwide. Duplication only
   helps if the copies take *genuinely different* network paths. Three tunnels to the same
   host in the same datacenter all fail together. Minimum viable: 2–3 cheap VPS in
   different cities/providers (Hetzner FRA + OVH GRA + Oracle Madrid, say).
2. **Duplication doubles/triples your upload.** On mobile with a 10 GB cap, that's real money.
   Off by default, opt-in per profile, with a data budget counter.
3. **Some games ban it.** Anti-cheat (Vanguard, EAC, BattlEye) can treat duplicated packets
   or odd routes as tampering. ExitLag has ban reports too. I'll warn per game in the UI.
4. **No server IP bypass.** Their "Server Opt" tricks work on the server side; a client can't
   replicate that.
5. **Still can't build the APK here** — no Android SDK in this sandbox. Sources only.

## Revised module layout

```
app/            UI: game library, node picker, live RTT chart, profiles
core/           VpnService, TUN, split-tunnel, kill switch, state
engine/
  link/         Link interface: WireGuardLink, Socks5Link, DirectLink
  multipath/    MultiPathRouter, Duplicator, Deduplicator, health scoring
  probe/        RttProbe, RouteBenchmark
routes/         Game registry + CIDR matcher
```

## Status

- [x] architecture rethink
- [ ] core TUN/service (mostly done, needs proxy-mode + per-dest routing hook)
- [ ] Link interface + Direct/SOCKS5 links
- [ ] MultiPathRouter + Duplicator
- [ ] Game registry + CIDR matcher
- [ ] RTT probe + UI chart
- [ ] node setup docs (how to run 3 cheap relays)