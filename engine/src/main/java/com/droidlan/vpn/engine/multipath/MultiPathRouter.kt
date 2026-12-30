package com.droidlan.vpn.engine.multipath

import com.droidlan.vpn.engine.link.Link

/**
 * Sends every matched packet down N links at once and lets the fastest copy win at the destination.
 *
 * This is the whole trick behind ExitLag-style services. On a single path, one dropped packet = one hitch.
 * On three paths, all three must drop before you feel anything, and latency is the minimum of the three
 * instead of whatever the one path happened to give you. Costs bandwidth, buys stability.
 *
 * Design constraints that actually matter:
 * - **Never duplicate without a budget check.** Mobile caps are real; 3x on a 10 GB plan is a surprise bill.
 *   [DuplicationBudget] gates it per-session.
 * - **Health-gated.** A link that is failing 80% of sends gets suspended for [SUSPEND_MS], not retried forever.
 *   Otherwise three dead relays feel like a working tunnel with terrible loss.
 * - **Ordering is the destination's problem.** We don't sequence-dedup on the client for UDP game traffic —
 *   there's no useful ordering guarantee to restore, and buffering would add the exact latency we're buying.
 */
class MultiPathRouter(
    private val links: List<Link>,
    private val budget: DuplicationBudget = DuplicationBudget.unlimited()
) {

    /** Per-link suspension bookkeeping. */
    private class LinkState(
        var failures: Int = 0,
        var suspendedUntil: Long = 0L,
        var sent: Long = 0L,
        var lost: Long = 0L
    )

    private val states = links.associateWith { LinkState() }.toMutableMap()

    data class Stats(
        val activeLinks: Int,
        val totalSends: Long,
        val bytesDuplicated: Long,
        val budgetExhausted: Boolean
    )

    private var bytesDuplicated = 0L
    private var totalSends = 0L

    /**
     * Fan a payload out to every healthy link.
     *
     * Returns the number of links that accepted it. Zero means the route is fully down — the caller should
     * surface that as a connection error, not silently blackhole.
     */
    fun send(payload: ByteArray, wantCopies: Int): Int {
        val now = System.currentTimeMillis()
        val healthy = links.filter { link ->
            val st = states.getValue(link)
            val notSuspended = now >= st.suspendedUntil
            val h = link.health()
            notSuspended && h.reachable
        }

        if (healthy.isEmpty()) return 0

        // Send the best link first: if the budget only allows one, make it the lowest-RTT one.
        val ordered = healthy.sortedBy { link ->
            link.health().rttMs.let { if (it < 0) Int.MAX_VALUE else it }
        }

        val allowed = if (wantCopies <= 1) 1 else minOf(wantCopies, ordered.size)
        var accepted = 0

        for ((i, link) in ordered.withIndex()) {
            if (i >= allowed) break
            if (i > 0 && !budget.tryConsume(payload.size)) continue

            val ok = link.write(payload)
            val st = states.getValue(link)
            totalSends++
            st.sent++
            if (ok) {
                accepted++
                if (i > 0) bytesDuplicated += payload.size
                st.failures = 0
            } else {
                st.lost++
                st.failures++
                if (st.failures >= FAILURE_THRESHOLD) {
                    st.suspendedUntil = now + SUSPEND_MS
                }
            }
        }
        return accepted
    }

    fun activeLinks(): Int = links.count { st(it) }

    private fun st(link: Link): Boolean {
        val s = states.getValue(link)
        return System.currentTimeMillis() >= s.suspendedUntil && link.health().reachable
    }

    fun stats(): Stats = Stats(
        activeLinks = activeLinks(),
        totalSends = totalSends,
        bytesDuplicated = bytesDuplicated,
        budgetExhausted = budget.exhausted
    )

    fun closeAll() = links.forEach { runCatching { it.close() } }

    companion object {
        const val FAILURE_THRESHOLD = 5
        const val SUSPEND_MS = 10_000L
    }
}

/**
 * Caps how many extra copies we're willing to pay for.
 *
 * Two limits, both needed: a byte ceiling (the thing that costs money) and a throughput ceiling
 * (so a burst doesn't eat the whole allowance in one second).
 */
class DuplicationBudget private constructor(
    private val maxBytes: Long,
    private val maxBytesPerSec: Long
) {
    private var usedBytes = 0L
    private var windowStart = System.currentTimeMillis()
    private var windowBytes = 0L

    val exhausted: Boolean get() = usedBytes >= maxBytes

    fun tryConsume(n: Int): Boolean {
        val now = System.currentTimeMillis()
        if (now - windowStart >= 1000) {
            windowStart = now
            windowBytes = 0
        }
        if (usedBytes + n > maxBytes) return false
        if (windowBytes + n > maxBytesPerSec) return false
        usedBytes += n
        windowBytes += n
        return true
    }

    fun remaining(): Long = (maxBytes - usedBytes).coerceAtLeast(0)

    companion object {
        fun unlimited() = DuplicationBudget(Long.MAX_VALUE, Long.MAX_VALUE)

        /** @param megabitsPerSecond cap on duplicated traffic, e.g. 20 means 20 Mbps of *extra* copies. */
        fun withCap(megabytes: Long, megabitsPerSecond: Int): DuplicationBudget =
            DuplicationBudget(
                maxBytes = megabytes * 1024 * 1024,
                maxBytesPerSec = megabitsPerSecond.toLong() * 1_000_000 / 8
            )
    }
}

/**
 * Which apps/packets get the multi-path treatment. Everything else goes out [DirectLink] untouched.
 *
 * Matching is on destination CIDR, not on the app, at the packet layer: Android tells us the originating
 * UID for TUN traffic only indirectly, and games happily talk to multiple ranges. CIDR matching is what the
 * real services do.
 */
class RouteRules(
    private val tunnels: List<Cidr>,
    private val bypass: List<Cidr>
) {
    fun shouldDuplicate(dest: java.net.InetAddress): Boolean {
        val bytes = dest.address
        if (bypass.any { it.contains(bytes) }) return false
        if (tunnels.isEmpty()) return false
        return tunnels.any { it.contains(bytes) }
    }

    class Cidr(private val network: ByteArray, val prefix: Int) {

        fun contains(address: ByteArray): Boolean {
            if (address.size != network.size) return false
            var bits = prefix
            var i = 0
            while (bits >= 8) {
                if (address[i] != network[i]) return false
                i++; bits -= 8
            }
            if (bits == 0) return true
            val mask = (0xff shl (8 - bits)) and 0xff
            return (address[i].toInt() and mask) == (network[i].toInt() and mask)
        }

        companion object {
            fun parse(s: String): Cidr {
                val (addr, pfx) = s.split("/").let {
                    it[0] to (it.getOrNull(1)?.toIntOrNull() ?: 32)
                }
                return Cidr(java.net.InetAddress.getByName(addr).address, pfx)
            }
        }
    }
}