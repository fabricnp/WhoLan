package app.wholan.android.core

import java.util.Locale

/**
 * Valid Linux `ip neigh show` reachability states usable for ARP/NDP enrichment.
 */
enum class NeighborState(internal val priority: Int) {
    REACHABLE(priority = 4),
    DELAY(priority = 3),
    PROBE(priority = 2),
    STALE(priority = 1),
}

/**
 * Single validated neighbor cache row parsed from `ip neigh show`.
 */
data class NeighborEntry(
    val ip: String,
    val mac: String,
    val state: NeighborState,
)

/**
 * Pure parser for Linux `ip neigh show` IPv4 and IPv6 neighbor tables.
 *
 * Validates IP literals syntactically without invoking DNS lookups (`InetAddress.getByName`).
 */
object NeighborParser {

    private val WHITESPACE_REGEX = Regex("\\s+")
    private val ACCEPTED_STATES = mapOf(
        "REACHABLE" to NeighborState.REACHABLE,
        "DELAY" to NeighborState.DELAY,
        "PROBE" to NeighborState.PROBE,
        "STALE" to NeighborState.STALE,
    )
    private val IGNORED_STATES = setOf("FAILED", "INCOMPLETE", "NONE")

    /**
     * Parses raw `ip neigh show` output lines into validated [NeighborEntry] records.
     */
    fun parse(rawOutput: String): List<NeighborEntry> {
        if (rawOutput.isBlank()) return emptyList()

        val entries = ArrayList<NeighborEntry>()
        rawOutput.lineSequence().forEach { line ->
            parseLine(line)?.let(entries::add)
        }
        return entries
    }

    /**
     * Parses `ip neigh show` output into an IP -> normalized uppercase MAC map.
     * When duplicate IPs exist across interfaces, keeps the highest-confidence state.
     */
    fun toIpMacMap(rawOutput: String): Map<String, String> {
        val entries = parse(rawOutput)
        if (entries.isEmpty()) return emptyMap()

        val bestByIp = LinkedHashMap<String, NeighborEntry>(entries.size)
        for (entry in entries) {
            val existing = bestByIp[entry.ip]
            if (existing == null || entry.state.priority > existing.state.priority) {
                bestByIp[entry.ip] = entry
            }
        }
        return bestByIp.mapValues { (_, entry) -> entry.mac }
    }

    internal fun parseLine(line: String): NeighborEntry? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null

        val tokens = trimmed.split(WHITESPACE_REGEX)
        if (tokens.size < 4) return null

        // Expect `ip dev <iface> ... lladdr <mac> ... <STATE>`
        if (tokens[1] != "dev" || tokens[2].isBlank()) return null

        val ip = normalizeAndValidateIp(tokens[0]) ?: return null
        val state = extractNeighborState(tokens) ?: return null
        val mac = extractMac(tokens) ?: return null

        return NeighborEntry(ip = ip, mac = mac, state = state)
    }

    private fun extractNeighborState(tokens: List<String>): NeighborState? {
        for (index in tokens.lastIndex downTo 1) {
            val upper = tokens[index].uppercase(Locale.US)
            if (upper in IGNORED_STATES) return null
            val matched = ACCEPTED_STATES[upper]
            if (matched != null) return matched
        }
        return null
    }

    private fun extractMac(tokens: List<String>): String? {
        for (index in 1 until tokens.lastIndex) {
            if (tokens[index] == "lladdr") {
                return OfflineOuiLookup.normalizeMac(tokens[index + 1])
            }
        }
        return null
    }

    private fun normalizeAndValidateIp(rawToken: String): String? {
        val candidate = rawToken.trim()
        if (candidate.isEmpty()) return null

        if ('.' in candidate && ':' !in candidate) {
            return if (isValidIpv4(candidate)) candidate else null
        }

        // Strip optional link-local interface zone suffix (e.g., `fe80::1%wlan0`).
        val percentIndex = candidate.indexOf('%')
        val addrPart = if (percentIndex >= 0) candidate.substring(0, percentIndex) else candidate
        val zonePart = if (percentIndex >= 0) candidate.substring(percentIndex + 1) else null
        if (zonePart != null && zonePart.isEmpty()) return null

        return if (isValidIpv6(addrPart)) addrPart else null
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (part.isEmpty() || part.length > 3) return false
            if (part.length > 1 && part[0] == '0') return false
            var octet = 0
            for (ch in part) {
                if (ch !in '0'..'9') return false
                octet = octet * 10 + (ch - '0')
            }
            if (octet > 255) return false
        }
        return true
    }

    private fun isValidIpv6(value: String): Boolean {
        if (value.length < 2 || ':' !in value) return false
        val doubleColonIndex = value.indexOf("::")
        if (doubleColonIndex >= 0 && value.indexOf("::", doubleColonIndex + 2) >= 0) {
            return false
        }

        val sides = if (doubleColonIndex >= 0) {
            val left = value.substring(0, doubleColonIndex)
            val right = value.substring(doubleColonIndex + 2)
            left to right
        } else {
            value to null
        }

        val leftGroups = if (sides.first.isEmpty()) emptyList() else sides.first.split(':')
        val rightGroups = when (val right = sides.second) {
            null -> emptyList()
            "" -> emptyList()
            else -> right.split(':')
        }

        var hasEmbeddedIpv4 = false
        val lastGroup = when {
            sides.second != null && rightGroups.isNotEmpty() -> rightGroups.last()
            sides.second == null && leftGroups.isNotEmpty() -> leftGroups.last()
            else -> null
        }
        if (lastGroup != null && '.' in lastGroup) {
            if (!isValidIpv4(lastGroup)) return false
            hasEmbeddedIpv4 = true
        }

        val leftHextets = if (sides.second == null && hasEmbeddedIpv4) {
            leftGroups.dropLast(1)
        } else {
            leftGroups
        }
        val rightHextets = if (sides.second != null && hasEmbeddedIpv4) {
            rightGroups.dropLast(1)
        } else {
            rightGroups
        }

        for (group in leftHextets + rightHextets) {
            if (!isValidHextet(group)) return false
        }

        val groupCount = leftHextets.size + rightHextets.size + if (hasEmbeddedIpv4) 2 else 0
        return if (doubleColonIndex >= 0) {
            groupCount < 8
        } else {
            groupCount == 8
        }
    }

    private fun isValidHextet(group: String): Boolean {
        if (group.isEmpty() || group.length > 4) return false
        for (ch in group) {
            val isHex = ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'
            if (!isHex) return false
        }
        return true
    }
}
