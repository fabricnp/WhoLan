package app.wholan.android

import java.io.ByteArrayOutputStream
import java.util.zip.DeflaterOutputStream
import org.junit.Assert.*
import org.junit.Test

class OfflineOuiLookupTest {
    @Test fun fourFormatsNormalizeToTheSameAddress() {
        for (s in listOf("28:6f:b9:00:00:01", "28-6F-B9-00-00-01", "286F.B900.0001", " 286FB9000001 ")) {
            val mac = MacAddress.parse(s)
            assertEquals(MacKind.GLOBAL, mac.kind)
            assertEquals("28:6F:B9:00:00:01", mac.value)
        }
    }

    @Test fun noVendorForPrivateOrInvalidAddresses() {
        for ((s, kind) in listOf(
            null to MacKind.MISSING, " " to MacKind.MISSING, "0" to MacKind.INVALID,
            "28:6F-B9:00:00:01" to MacKind.INVALID, "0x286fb9000001" to MacKind.INVALID,
            "１２3456789012" to MacKind.INVALID, "xx0000000000" to MacKind.INVALID,
            "00:00:00:00:00:00" to MacKind.ZERO, "ffffffffffff" to MacKind.BROADCAST,
            "01:02:03:04:05:06" to MacKind.MULTICAST, "33:33:00:00:00:01" to MacKind.MULTICAST,
            "02:00:00:00:00:00" to MacKind.LOCAL, "06-00-00-00-00-01" to MacKind.LOCAL,
            "aa00.0000.0000" to MacKind.LOCAL, "fe0000000000" to MacKind.LOCAL,
        )) {
            val mac = MacAddress.parse(s)
            assertEquals(s, kind, mac.kind)
            assertTrue(s, mac.candidates().isEmpty())
        }
    }

    @Test fun prefixKeysPreserveLeadingZeroesAndSpecificity() {
        assertEquals(listOf(0x18c1f64afaL, 0x18c1f64aL, 0x18c1f64L), MacAddress.parse("8C1F64AFA123").candidates())
        assertEquals(listOf(0x10001c8000L, 0x10001c80L, 0x10001c8L), MacAddress.parse("0001C8000000").candidates())
    }

    private fun encode(data: ByteArray): ByteArray = ByteArrayOutputStream().also { stream ->
        DeflaterOutputStream(stream).use { it.write(data) }
    }.toByteArray()

    @Test fun preservesAmbiguousOrganizationsAndUnicode() {
        val owners = listOf("CONRAD CORP. / THOMAS CONRAD CORP.", "Télécom", "株式会社")
        assertEquals(owners, decodeNames(encode(owners.joinToString("\u0000").encodeToByteArray())))
    }

    @Test fun rejectsMalformedAndOversizeBlocks() {
        for (blob in listOf(
            byteArrayOf(1, 2, 3), encode(byteArrayOf(-1)), encode(ByteArray(0)),
            encode("x".repeat(32_769).encodeToByteArray()), encode("a\u0000".repeat(65).encodeToByteArray()),
            encode("x\u0000\u0000y".encodeToByteArray()), encode("abc".encodeToByteArray()).dropLast(2).toByteArray(),
        )) assertThrows(Exception::class.java) { decodeNames(blob) }
    }
}
