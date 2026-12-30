package com.droidlan.vpn.routes

import org.json.JSONArray
import org.json.JSONObject
import com.droidlan.vpn.engine.multipath.RouteRules

/**
 * Game → server CIDR registry.
 *
 * The file format is deliberately dumb JSON so users can add their own entries without a rebuild:
 *
 *   { "games": [ { "name": "Valorant", "publisher": "Riot",
 *                  "ranges": ["192.0.2.0/24"],
 *                  "antiCheat": "Vanguard",
 *                  "duplicationSafe": false, "note": "..." } ] }
 *
 * Why anti-cheat flags are in the data: duplicating packets to a Vanguard-protected game is the kind of
 * thing that ends in a ban, and that decision shouldn't be buried in code. The UI reads this field.
 */
class GameRegistry(private val json: String) {

    data class Game(
        val name: String,
        val publisher: String,
        val ranges: List<RouteRules.Cidr>,
        val antiCheat: String?,
        val duplicationSafe: Boolean,
        val note: String?
    )

    private val games: List<Game> by lazy { parse(json) }

    fun all(): List<Game> = games

    fun search(query: String): List<Game> {
        val q = query.lowercase().trim()
        if (q.isEmpty()) return games
        return games.filter { it.name.lowercase().contains(q) || it.publisher.lowercase().contains(q) }
    }

    /** Which registered game owns this destination address, if any. */
    fun match(dest: ByteArray): Game? =
        games.firstOrNull { g -> g.ranges.any { it.contains(dest) } }

    fun rulesFor(game: Game): RouteRules =
        RouteRules(tunnels = game.ranges, bypass = emptyList())

    private fun parse(src: String): List<Game> {
        val root = JSONObject(src)
        val arr = root.optJSONArray("games") ?: JSONArray()
        return (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            if (o.optBoolean("placeholder", false)) return@mapNotNull null
            val r = o.optJSONArray("ranges") ?: JSONArray()
            val ranges = (0 until r.length()).mapNotNull { j ->
                runCatching { RouteRules.Cidr.parse(r.getString(j)) }.getOrNull()
            }
            if (ranges.isEmpty()) return@mapNotNull null
            Game(
                name = o.getString("name"),
                publisher = o.optString("publisher", ""),
                ranges = ranges,
                antiCheat = o.optString("antiCheat", "").ifBlank { null },
                duplicationSafe = o.optBoolean("duplicationSafe", true),
                note = o.optString("note", "").ifBlank { null }
            )
        }
    }
}