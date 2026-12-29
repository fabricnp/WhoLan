package app.wholan.android

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import java.io.Writer
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

data class InventoryReport(
    val key: NetworkKey, val revisionId: Long, val savedAt: Long, val rows: List<DeviceChange>,
) {
    val present get() = rows.filter { it.status != Presence.GONE }
    val newCount get() = rows.count { it.status == Presence.NEW }
    val goneCount get() = rows.count { it.status == Presence.GONE }
    val cameraCount get() = present.count { it.device.camera }
    val portCount get() = present.sumOf { it.device.ports.size }
    val gatewayRttMs get() = present.find { it.device.address == key.gateway }?.device?.rttMs
    val meanRttMs get() = present.mapNotNull { it.device.rttMs }.takeIf { it.isNotEmpty() }?.average()
    val repeatedMacs get() = present.mapNotNull { it.device.stableMac }.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
    fun filtered(filter: SavedFilter) = copy(rows = rows.filter { filter.matches(key, it) })
}

enum class ReportFormat(val mime: String, val extension: String) {
    JSON("application/json", "json"), CSV("text/csv", "csv"), MARKDOWN("text/markdown", "md");

    fun createDocument() = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = mime
        putExtra(Intent.EXTRA_TITLE, "wholan-inventory.$extension")
    }
}

/** A document URI comes from the user's picker. No file, HTTP or implicit share destinations. */
suspend fun InventoryReport.writeDocument(
    resolver: ContentResolver, uri: Uri, format: ReportFormat, includeMac: Boolean = false,
) = withContext(Dispatchers.IO) {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank())
    ensureActive()
    val output = checkNotNull(resolver.openOutputStream(uri, "wt")) { "Document provider unavailable." }
    output.bufferedWriter(Charsets.UTF_8).use { writer -> writeTo(writer, format, includeMac) }
}

private fun csv(value: String): String {
    val dangerous = value.trimStart { it.isWhitespace() || it.isISOControl() || it == '\uFEFF' }
        .firstOrNull() in listOf('=', '+', '-', '@', '＝', '＋', '－', '＠')
    val safe = (if (dangerous) "'" else "") + value
    return "\"" + safe.replace("\"", "\"\"") + "\""
}

private fun markdown(value: String) = buildString {
    for (ch in value) when (ch) {
        '\r', '\n' -> append(' ')
        '&' -> append("&amp;")
        '<' -> append("&lt;")
        '>' -> append("&gt;")
        in "\\|[]()*_~!\u0060" -> append('\\').append(ch)
        else -> append(ch)
    }
}

private fun Long.asDate() = if (this == 0L) "" else Instant.ofEpochMilli(this).toString()

// Users sometimes paste identifiers into a name. Redact the four supported forms there too.
private val embeddedMac = Regex("(?i)(?<![a-f0-9])(?:[a-f0-9]{12}|(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}|" +
    "(?:[a-f0-9]{4}\\.){2}[a-f0-9]{4})(?![a-f0-9])")

private fun String.exportText(includeMac: Boolean) = if (includeMac) this else embeddedMac.replace(this, "[redacted]")

/** Stream rows so a large report does not need a second complete copy in memory. */
fun InventoryReport.writeTo(writer: Writer, format: ReportFormat, includeMac: Boolean = false) {
    val columns = listOf("address", "label", "status", "event", "previous_ip", "last_seen_utc", "camera",
        "vendor", "ports", "rtt_ms") + if (includeMac) listOf("mac") else emptyList()
    val network = listOf(key.gateway, key.subnet, savedAt.asDate(), revisionId.toString())
    when (format) {
        ReportFormat.JSON -> {
            val meta = buildJsonObject {
                put("version", 1)
                put("gateway", key.gateway)
                put("subnet", key.subnet.ifEmpty { null })
                put("saved_utc", savedAt.asDate())
                put("revision_id", revisionId)
                put("present", present.size)
                put("new", newCount)
                put("gone", goneCount)
                put("camera_markers", cameraCount)
                put("reported_ports", portCount)
                put("mean_rtt_ms", meanRttMs)
                put("gateway_rtt_ms", gatewayRttMs)
                put("repeated_mac_count", repeatedMacs.size)
            }
            writer.write("{\"summary\":" + meta + ",\"devices\":[")
        }
        ReportFormat.CSV -> writer.write((listOf("gateway", "subnet", "saved_utc", "revision_id") + columns)
            .joinToString(",") + "\r\n")
        ReportFormat.MARKDOWN -> {
            writer.write("# WhoLan inventory\n\n")
            writer.write(network.filter(String::isNotBlank).dropLast(1).joinToString(" · ") + "\n\n")
            writer.write(present.size.toString() + " present · $newCount new · $goneCount gone · $cameraCount camera markers\n\n")
            writer.write(columns.joinToString(" | ", "| ", " |\n") + "| --- ".repeat(columns.size) + "|\n")
        }
    }
    rows.forEachIndexed { index, row ->
        val d = row.device
        val label = d.label.exportText(includeMac)
        val vendor = d.vendor?.exportText(includeMac)
        if (format == ReportFormat.JSON) {
            if (index != 0) writer.write(",")
            writer.write(buildJsonObject {
                put("address", d.address)
                put("label", label)
                put("status", row.status.name)
                put("event", row.event?.name)
                put("previous_ip", row.previousIp)
                put("last_seen_utc", row.lastSeenAt.asDate().ifEmpty { null })
                put("camera", d.camera)
                put("vendor", vendor)
                put("ports", JsonArray(d.ports.map(::JsonPrimitive)))
                put("rtt_ms", d.rttMs)
                if (includeMac) put("mac", d.mac)
            }.toString())
        } else {
            val cells = listOf(d.address, label, row.status.name, row.event?.name.orEmpty(), row.previousIp.orEmpty(),
                row.lastSeenAt.asDate(), d.camera.toString(), vendor.orEmpty(), d.ports.joinToString(" "),
                d.rttMs?.toString().orEmpty()) + if (includeMac) listOf(d.mac.orEmpty()) else emptyList()
            if (format == ReportFormat.CSV) writer.write((network + cells).joinToString(",", transform = ::csv) + "\r\n")
            else writer.write(cells.joinToString(" | ", "| ", " |\n", transform = ::markdown))
        }
    }
    if (format == ReportFormat.JSON) writer.write("]}\n")
}
