package app.wholan.android

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import kotlinx.serialization.json.*

/** Only current device rows are editable. A report's historical events stay in its source file. */
data class InventoryImport(val network: NetworkKey?, val text: String, val count: Int)

private const val IMPORT_BYTES = 512 * 1024

fun readInventory(input: InputStream): InventoryImport {
    val bytes = ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    while (true) {
        val n = input.read(buffer, 0, minOf(buffer.size, IMPORT_BYTES + 1 - bytes.size()))
        if (n == -1) break
        require(n > 0 && n <= IMPORT_BYTES - bytes.size()) { "Choose a file of 512 KiB or less. Nothing was imported." }
        bytes.write(buffer, 0, n)
    }
    val text = try {
        Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes.toByteArray())).toString().removePrefix("\uFEFF").trim()
    } catch (_: CharacterCodingException) { throw IllegalArgumentException("Choose a UTF-8 text file or WhoLan report.") }
    require(text.isNotEmpty() && '\u0000' !in text) { "Choose a nonempty UTF-8 file." }
    var network: NetworkKey? = null
    val devices = mutableListOf<InventoryDevice>()
    fun add(address: String, label: String, camera: String?, mac: String?, status: String?) {
        require(status.isNullOrBlank() || status in listOf("NEW", "KNOWN", "GONE")) { "Unknown device status in report." }
        if (status == "GONE") return
        require(devices.size < 1024) { "Each list can contain up to 1,024 devices." }
        val flagged = when (camera?.lowercase()) {
            null, "", "false", "0" -> false
            "true", "1" -> true
            else -> throw IllegalArgumentException("Use true or false for camera flags.")
        }
        devices.add(InventoryDevice(address, label, flagged, mac?.takeIf { it.isNotBlank() }))
    }
    val first = text.lineSequence().first()
    when {
        text.startsWith('{') -> {
            fun JsonObject.field(name: String) = get(name)?.jsonPrimitive?.contentOrNull
            try {
                val root = Json.parseToJsonElement(text).jsonObject
                val summary = root.getValue("summary").jsonObject
                check(summary.field("version") == "1")
                network = NetworkKey.of(summary.getValue("gateway").jsonPrimitive.content, summary.field("subnet").orEmpty())
                for (item in root.getValue("devices").jsonArray) with(item.jsonObject) {
                    add(getValue("address").jsonPrimitive.content, requireNotNull(field("label")), field("camera"), field("mac"), field("status"))
                }
            } catch (_: Exception) { throw IllegalArgumentException("Choose a valid WhoLan JSON report.") }
        }
        first.substringBefore(',').trim().trim('"').lowercase() in listOf("gateway", "address", "label", "mac", "camera", "status", "subnet") -> {
            val columns = csvFields(first).map { it.trim().lowercase() }
            require("address" in columns && "label" in columns && columns.distinct().size == columns.size) {
                "CSV needs unique column names including address and label."
            }
            val positions = columns.withIndex().associate { it.value to it.index }
            for (line in text.lineSequence().drop(1).filter(String::isNotBlank)) {
                val cells = csvFields(line)
                require(cells.size == columns.size) { "Each CSV row must match its header." }
                fun field(name: String) = positions[name]?.let { cells[it] }
                if ("gateway" in columns) {
                    val key = NetworkKey.of(field("gateway").orEmpty(), field("subnet").orEmpty())
                    require(network == null || network == key) { "Import one network at a time." }
                    network = key
                }
                add(field("address").orEmpty(), field("label").orEmpty(), field("camera"), field("mac"), field("status"))
            }
        }
        else -> devices.addAll(parseList(text))
    }
    require(devices.isNotEmpty()) { "This file contains no current devices." }
    val normalized = validateList(network ?: NetworkKey.of(devices.first().address), devices)
    return InventoryImport(network, normalized.joinToString("\n") { it.line() }, normalized.size)
}

// Inventory names cannot span lines. Fail closed on malformed quotes or inconsistent columns.
private fun csvFields(line: String): List<String> {
    val fields = mutableListOf<String>()
    var cursor = 0
    do {
        require(fields.size < 64) { "Too many CSV columns." }
        if (line.getOrNull(cursor) == '"') {
            cursor++
            val field = StringBuilder()
            while (true) {
                require(cursor < line.length) { "Unclosed CSV quote. Keep one device per line." }
                val ch = line[cursor++]
                if (ch == '"') {
                    if (line.getOrNull(cursor) != '"') break
                    cursor++
                }
                field.append(ch)
            }
            fields.add(field.toString())
        } else {
            val start = cursor
            while (cursor < line.length && line[cursor] != ',') cursor++
            val field = line.substring(start, cursor)
            require('"' !in field) { "Unexpected quote in CSV field." }
            fields.add(field)
        }
        require(cursor == line.length || line[cursor] == ',') { "Invalid CSV separator." }
    } while (cursor++ < line.length)
    return fields
}
