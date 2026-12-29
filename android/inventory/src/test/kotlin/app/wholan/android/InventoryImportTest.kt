package app.wholan.android

import java.io.StringWriter
import org.junit.Assert.*
import org.junit.Test

class InventoryImportTest {
    private fun read(text: String) = readInventory(text.byteInputStream())
    private val network = NetworkKey.of("192.168.1.1", "192.168.1.0/24")
    private val present = InventoryDevice("192.168.1.3", "Café, \"Hall\" 🪴", true, "00:11:22:33:44:55")
    private val gone = InventoryDevice("192.168.1.4", "Old tablet")
    private val report = InventoryReport(network, 7, 1234, compareLists(listOf(gone), listOf(present), 1, 1234))

    @Test fun whoLanReportsReadBackOnlyCurrentRowsAndRespectRedaction() {
        for (format in listOf(ReportFormat.CSV, ReportFormat.JSON)) for (identifiers in listOf(true, false)) {
            val text = StringWriter().also { report.writeTo(it, format, identifiers) }.toString()
            val result = read("\uFEFF$text")
            assertEquals(1, result.count)
            assertEquals(network, result.network)
            val expected = if (identifiers) present else present.copy(mac = null)
            assertEquals(listOf(expected), parseInventory(network, result.text))
        }
    }

    @Test fun plainTextSupportsCommasAndMacs() {
        val result = read("\uFEFF192.168.1.3 00-11-22-33-44-55 *Café, \"Hall\" 🪴\r\n")
        assertNull(result.network)
        assertEquals(listOf(present), parseInventory(network, result.text))
    }

    @Test fun csvAcceptsReorderedHeadersAndEmptyTrailingColumns() {
        val result = read("label,address,camera,mac\r\n\"Hall, east\",192.168.1.2,1,")
        assertEquals("192.168.1.2 *Hall, east", result.text)
    }

    @Test fun noPartialOrAmbiguousImports() {
        val header = "address,label\n"
        for (invalid in listOf("", "{}", header, "a,b\n1,2", "address,label,label\n10.0.0.1,a,b",
            header + "10.0.0.2,\"unterminated", header + "10.0.0.2,\"label\"junk", header + "10.0.0.2,one,two",
            header + "10.0.0.2,ok\n10.0.0.2,duplicate", "10.0.0.1 test\nnot an address",
            "gateway,address,label\n10.0.0.1,10.0.0.2,One\n10.0.1.1,10.0.1.2,Two",
            "address,label,status\n10.0.0.2,A,GONE", "address,label,camera\n10.0.0.2,A,maybe",
            "address,label\n1.1.1.1,external")) {
            assertThrows(IllegalArgumentException::class.java) { read(invalid) }
        }
    }

    @Test fun exactByteLimitIsAcceptedButOversizedOrCorruptFilesAreRejected() {
        val boundary = "10.0.0.2 Desk".padEnd(512 * 1024)
        assertEquals(1, read(boundary).count)
        assertThrows(IllegalArgumentException::class.java) { read(boundary + " ") }
        assertThrows(IllegalArgumentException::class.java) {
            readInventory(("10.0.0.2 Name".toByteArray() + 0xff.toByte()).inputStream())
        }
    }
}
