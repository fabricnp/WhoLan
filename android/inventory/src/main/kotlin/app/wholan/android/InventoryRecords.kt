package app.wholan.android

/** Storage keys only. An empty subnet identifies an unscoped list, including v1 imports. */
class NetworkKey private constructor(val gateway: String, val subnet: String) {
    override fun equals(other: Any?) = other is NetworkKey && gateway == other.gateway && subnet == other.subnet
    override fun hashCode() = 31 * gateway.hashCode() + subnet.hashCode()

    companion object {
        fun of(rawGateway: String, cidr: String = ""): NetworkKey {
            val gateway = localLiteral(rawGateway) ?: throw IllegalArgumentException("Enter a local gateway address.")
            if (cidr.isBlank()) return NetworkKey(gateway, "")
            val parts = cidr.trim().split('/')
            val bits = parts.getOrNull(1)?.takeIf { it.matches(Regex("[1-9][0-9]?")) }?.toIntOrNull()
            require(parts.size == 2 && bits != null && bits in 1..32) { "Enter an IPv4 subnet with a prefix length." }
            val ip = ipv4(parts[0]) ?: throw IllegalArgumentException("Invalid IPv4 subnet.")
            val router = ipv4(gateway) ?: throw IllegalArgumentException("Supply an IPv4 gateway for this subnet.")
            val mask = -1 shl (32 - bits)
            val network = ip and mask
            require(router and mask == network && isLocal(network) && isLocal(network or mask.inv())) {
                "The whole subnet must be local and include its gateway."
            }
            val base = (3 downTo 0).joinToString(".") { ((network ushr (8 * it)) and 255).toString() }
            return NetworkKey(gateway, base + "/" + bits)
        }
    }

    internal fun contains(ip: String): Boolean {
        if (subnet.isEmpty()) return true
        val address = ipv4(ip) ?: return false
        val mask = -1 shl (32 - subnet.substringAfter('/').toInt())
        return (address and mask) == ipv4(subnet.substringBefore('/'))
    }
}

private fun ipv4(s: String): Int? {
    val parts = s.split('.')
    if (parts.size != 4) return null
    var ip = 0
    for (o in parts) {
        if (o.length !in 1..3 || o.any { it !in '0'..'9' } || (o.length > 1 && o[0] == '0')) return null
        val n = o.toInt()
        if (n > 255) return null
        ip = (ip shl 8) or n
    }
    return ip
}

private fun isLocal(ip: Int) = ip ushr 24 == 10 || ip ushr 20 == 0xac1 ||
    ip ushr 16 == 0xc0a8 || ip ushr 16 == 0xa9fe

internal fun localLiteral(raw: String): String? {
    val s = raw.trim()
    if (s.length !in 2..39) return null
    if (':' !in s) return s.takeIf { ipv4(s)?.let(::isLocal) == true }
    // Parse literals without allowing DNS resolution. Use the longest, leftmost zero run.
    val halves = s.lowercase().split("::")
    if (halves.size > 2) return null
    fun groups(half: String) = if (half.isEmpty()) emptyList() else half.split(':')
    val left = groups(halves.first())
    val right = groups(halves.getOrNull(1).orEmpty())
    val gap = 8 - left.size - right.size
    if (if (halves.size == 1) gap != 0 else gap <= 0) return null
    val parts = (left + List(gap) { "0" } + right).map { group ->
        if (group.length !in 1..4 || group.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        group.toInt(16)
    }
    if (parts[0] !in 0xfc00..0xfdff && parts[0] !in 0xfe80..0xfebf) return null
    val words = parts.map { it.toString(16) }
    var bestStart = -1
    var length = 1
    var run = 0
    for (i in words.indices) {
        run = if (words[i] == "0") run + 1 else 0
        if (run > length) {
            bestStart = i - run + 1
            length = run
        }
    }
    if (bestStart == -1) return words.joinToString(":")
    return words.take(bestStart).joinToString(":") + "::" + words.drop(bestStart + length).joinToString(":")
}

private val macPattern = Regex("[a-fA-F0-9]{12}|(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}|" +
    "(?:[a-fA-F0-9]{2}-){5}[a-fA-F0-9]{2}|(?:[a-fA-F0-9]{4}\\.){2}[a-fA-F0-9]{4}")

internal fun deviceMac(raw: String): String? {
    val s = raw.trim()
    if (!macPattern.matches(s)) return null
    val hex = s.filter { it.isLetterOrDigit() }.uppercase()
    if (hex == "000000000000" || hex.take(2).toInt(16) and 1 != 0) return null
    return hex.chunked(2).joinToString(":")
}

/** Optional measurements are supplied by the caller and never inferred from a saved label. */
data class InventoryDevice(
    val address: String,
    val label: String,
    val camera: Boolean = false,
    val mac: String? = null,
    val vendor: String? = null,
    val ports: List<Int> = emptyList(),
    val rttMs: Int? = null,
) {
    val localMac get() = mac?.getOrNull(1)?.uppercaseChar() in listOf('2', '6', 'A', 'E')
    internal val stableMac get() = mac?.takeUnless { localMac }
    internal fun line() = address + " " + (mac?.let { it + " " } ?: "") + (if (camera) "*" else "") + label
}

private val spaces = Regex("\\s+")
internal fun decodeLine(line: String): InventoryDevice {
    val parts = line.trim().split(spaces, limit = 2)
    val tail = parts.getOrNull(1).orEmpty()
    val fields = tail.split(spaces, limit = 2)
    val second = fields.first()
    val hasMac = macPattern.matches(second)
    val label = if (hasMac) fields.getOrNull(1).orEmpty() else tail
    return InventoryDevice(parts.first(), label.removePrefix("*").trim(), label.startsWith('*'),
        second.takeIf { hasMac }?.let { deviceMac(it) ?: it })
}

internal fun parseList(text: String): List<InventoryDevice> {
    require(text.length <= 512 * 1024) { "This device list exceeds the text limit." }
    val rows = text.lineSequence().filter { it.isNotBlank() }.take(1025).map(::decodeLine).toList()
    require(rows.size <= 1024) { "Each list can contain up to 1,024 devices." }
    return rows
}

private fun validText(text: String) = text.length in 1..256 && text.none {
    it.isISOControl() || it == '\u2028' || it == '\u2029'
}

fun parseInventory(key: NetworkKey, text: String): List<InventoryDevice> = validateList(key, parseList(text))

internal fun validateList(key: NetworkKey, devices: List<InventoryDevice>): List<InventoryDevice> {
    require(devices.size <= 1024) { "Each list can contain up to 1,024 devices." }
    val addresses = HashSet<String>()
    var totalPorts = 0L
    return devices.mapIndexed { i, device ->
        val prefix = "Record " + (i + 1)
        val ip = localLiteral(device.address)
        require(ip != null && key.contains(ip) && addresses.add(ip)) { "$prefix needs a unique local IP in this network." }
        val mac = device.mac?.let { requireNotNull(deviceMac(it)) { "$prefix needs a valid unicast MAC." } }
        val label = device.label.trim()
        require(device.label.none { it == '\n' || it == '\r' }) { "$prefix contains a line break." }
        require(validText(label) && !label.startsWith('*') &&
            (mac != null || device.camera || !macPattern.matches(label.substringBefore(' ')))) {
            "$prefix needs an unambiguous device name of at most 256 characters."
        }
        val vendor = device.vendor?.trim()?.takeUnless { it.isBlank() }
        require(vendor == null || validText(vendor)) { "$prefix has an invalid vendor." }
        totalPorts += device.ports.size
        require(totalPorts <= 65535 && device.ports.all { it in 1..65535 }) { "$prefix exceeds the valid port range or list limit." }
        require(device.rttMs == null || device.rttMs >= 0) { "$prefix has a negative round trip time." }
        val normalized = device.copy(address = ip, label = label, mac = mac,
            ports = device.ports.distinct().sorted(), vendor = vendor)
        if (normalized.localMac) normalized.copy(vendor = null) else normalized
    }
}

enum class Presence { NEW, KNOWN, GONE }
enum class EventKind { JOINED, LEFT, IP_CHANGED, UPDATED }

data class DeviceChange(
    val device: InventoryDevice,
    val status: Presence,
    val event: EventKind?,
    val previousIp: String? = null,
    val lastSeenAt: Long,
)

/** Compare two complete lists on the same network. Ambiguous or private MACs never bridge IPs. */
internal fun compareLists(
    previous: List<InventoryDevice>, current: List<InventoryDevice>, previousTime: Long, time: Long,
): List<DeviceChange> {
    fun unique(records: List<InventoryDevice>) = records.filter { it.stableMac != null }
        .groupBy { it.stableMac }.filterValues { it.size == 1 }.mapValues { it.value.single() }
    val oldMacs = unique(previous)
    val newMacs = unique(current)
    val oldIps = previous.associateBy { it.address }
    val matched = mutableSetOf<String>()
    val changes = current.map { device ->
        val match = device.stableMac?.takeIf { it in newMacs }?.let { oldMacs[it] }
            ?: oldIps[device.address]?.takeIf { it.mac == device.mac }
        val event = when {
            match == null -> EventKind.JOINED
            match.address != device.address -> EventKind.IP_CHANGED
            match.label != device.label || match.camera != device.camera || match.vendor != device.vendor ||
                match.ports != device.ports -> EventKind.UPDATED
            else -> null
        }
        if (match != null) matched.add(match.address)
        DeviceChange(device, if (match == null) Presence.NEW else Presence.KNOWN, event,
            match?.address?.takeIf { event == EventKind.IP_CHANGED }, time)
    }
    return changes.sortedBy { it.status.ordinal } + previous.filterNot { it.address in matched }.map {
        DeviceChange(it, Presence.GONE, EventKind.LEFT, lastSeenAt = previousTime)
    }
}
