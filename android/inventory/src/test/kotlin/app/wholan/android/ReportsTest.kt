package app.wholan.android

import java.io.IOException
import java.io.StringWriter
import java.io.Writer
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ReportsTest {
    private val key = NetworkKey.of("10.1.0.1", "10.1.0.0/16")
    private val mac = "00:11:22:33:44:55"
    private val desk = InventoryDevice("10.1.0.2", "Desk 名称 \"Café\" 🪴", true, mac, "Example", listOf(45, 60), 7)
    private val router = InventoryDevice(key.gateway, "Gateway", mac = mac, rttMs = 3)
    private val gone = desk.copy(address = "10.1.0.4", mac = null, rttMs = 100)
    private fun report(vararg rows: InventoryDevice) = InventoryReport(key, 86, 1000,
        compareLists(listOf(gone), rows.toList(), 0, 1000))
    private fun InventoryReport.export(format: ReportFormat, withMac: Boolean = false) =
        StringWriter().also { writeTo(it, format, withMac) }.toString()

    @Test fun countsOnlyCurrentObservations() {
        val r = report(desk, router, desk.copy(address = "10.1.0.3", camera = false, mac = null, ports = emptyList(), rttMs = null))
        assertEquals(3, r.newCount)
        assertEquals(1, r.goneCount)
        assertEquals(1, r.cameraCount)
        assertEquals(2, r.portCount)
        assertEquals(setOf(mac), r.repeatedMacs)
        assertEquals(5.0, r.meanRttMs!!, 0.0)
        assertEquals(3, r.gatewayRttMs)
        assertNull(report().meanRttMs)
        assertNull(report().gatewayRttMs)
        assertEquals(0, report().portCount)
    }

    @Test fun allPresetCriteriaIntersectAndRecalculateSummary() {
        val r = report(desk, router)
        val filter = SavedFilter("Example", "  CAFÉ ", "exa", 45, true, Presence.NEW, key.subnet, desk.address)
        assertEquals(desk, r.filtered(filter).rows.single().device)
        assertEquals(0, r.filtered(filter).goneCount)
        for (mismatch in listOf(filter.copy(search = "unavailable"), filter.copy(vendor = "other"), filter.copy(port = 1),
            filter.copy(camera = false), filter.copy(status = Presence.GONE), filter.copy(subnet = "10.1.0.0/24"),
            filter.copy(address = router.address))) assertTrue(r.filtered(mismatch).rows.isEmpty())
        assertEquals(2, r.filtered(SavedFilter("identifier", search = mac)).rows.size)
        assertEquals(1, r.filtered(SavedFilter("left", status = Presence.GONE)).rows.size)
    }

    @Test fun invalidPresetCannotBeStored() {
        for (s in listOf(" ", "x".repeat(101))) assertThrows(IllegalArgumentException::class.java) { SavedFilter(s) }
        for (cidr in listOf("invalid", "1.1.1.0/24", "10.3.4.1/16"))
            assertThrows(IllegalArgumentException::class.java) { SavedFilter("Invalid", subnet = cidr) }
        assertThrows(IllegalArgumentException::class.java) { SavedFilter("Invalid", port = 65536) }
        assertThrows(IllegalArgumentException::class.java) { SavedFilter("Invalid", address = "10.2.0.1", subnet = key.subnet) }
    }

    @Test fun jsonRoundTripsNamesAndPreservesNumbersAndMissingTimes() {
        val root = Json.parseToJsonElement(report(desk, router).export(ReportFormat.JSON)).jsonObject
        val summary = root.getValue("summary").jsonObject
        assertEquals(2, summary.getValue("present").jsonPrimitive.int)
        assertEquals(5.0, summary.getValue("mean_rtt_ms").jsonPrimitive.double, 0.0)
        assertEquals(3, summary.getValue("gateway_rtt_ms").jsonPrimitive.int)
        val rows = root.getValue("devices").jsonArray
        assertEquals(desk.label, rows.first().jsonObject.getValue("label").jsonPrimitive.content)
        assertEquals(desk.ports, rows.first().jsonObject.getValue("ports").jsonArray.map { it.jsonPrimitive.int })
        assertEquals(JsonNull, rows.last().jsonObject["last_seen_utc"])
        assertEquals("1970-01-01T00:00:01Z", summary.getValue("saved_utc").jsonPrimitive.content)
        assertTrue(rows.none { "mac" in it.jsonObject })
    }

    @Test fun emptyReportHasValidHeadersAndNoInventedValues() {
        val empty = InventoryReport(NetworkKey.of("fd00::1"), 1, 1, emptyList())
        val root = Json.parseToJsonElement(empty.export(ReportFormat.JSON)).jsonObject
        assertTrue(root.getValue("devices").jsonArray.isEmpty())
        assertEquals(JsonNull, root.getValue("summary").jsonObject["subnet"])
        assertEquals(JsonNull, root.getValue("summary").jsonObject["mean_rtt_ms"])
        assertEquals(1, empty.export(ReportFormat.CSV).trim().lines().size)
        assertTrue(empty.export(ReportFormat.MARKDOWN).contains("0 present"))
    }

    @Test fun allFormatsRedactMacFieldsAndIdentifiersPastedIntoNamesByDefault() {
        val identifiers = listOf(mac, "00-11-22-33-44-55", "0011.2233.4455", "001122334455")
        val r = report(desk.copy(label = identifiers.joinToString(" / "), vendor = mac))
        for (format in ReportFormat.entries) {
            val redacted = r.export(format)
            val original = r.export(format, true)
            for (id in identifiers) {
                assertFalse(redacted.contains(id))
                assertTrue(original.contains(id))
            }
        }
    }

    @Test fun csvQuotesAndDefusesSpreadsheetFormulas() {
        for (trigger in listOf("=", "+", "-", "@", "\uFEFF  =", "\t@", "＋")) {
            val csv = report(desk.copy(label = trigger + "x,\"y\"", vendor = "@vendor")).export(ReportFormat.CSV)
            assertTrue(csv.contains("\"'" + trigger + "x,\"\"y\"\"\""))
            assertTrue(csv.contains("\"'@vendor\""))
            assertTrue(csv.endsWith("\r\n"))
        }
    }

    @Test fun markdownEscapesPipesMarkupAndInjectedLines() {
        val md = report(desk.copy(label = "<b>&| [t](a) *bold*\nnext")).export(ReportFormat.MARKDOWN)
        assertTrue(md.contains("&lt;b&gt;&amp;\\| \\[t\\]\\(a\\) \\*bold\\* next"))
        assertFalse(md.contains("<b>"))
    }

    @Test fun ioFailureIsNeverReportedAsSuccessfulExport() {
        val broken = object : Writer() {
            override fun close() = Unit
            override fun flush() = Unit
            override fun write(buffer: CharArray, offset: Int, length: Int) { throw IOException("No space") }
        }
        for (format in ReportFormat.entries)
            assertThrows(IOException::class.java) { report(desk).writeTo(broken, format) }
    }
}
