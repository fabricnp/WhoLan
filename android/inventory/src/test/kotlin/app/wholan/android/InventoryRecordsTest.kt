package app.wholan.android

import org.junit.Assert.*
import org.junit.Test

class InventoryRecordsTest {
    private val key = NetworkKey.of("192.168.20.1", "192.168.20.9/24")
    private val a = InventoryDevice("192.168.20.2", "Desk", mac = "00:11:22:33:44:55")
    private val b = InventoryDevice("192.168.20.3", "Hall", mac = "00:11:22:33:44:66")
    private fun reject(block: () -> Unit) { assertThrows(IllegalArgumentException::class.java, block) }
    private fun diff(old: List<InventoryDevice>, new: List<InventoryDevice>) = compareLists(old, new, 10L, 20L)

    @Test fun acceptsOnlyLocalIpv4Literals() {
        for (s in listOf("10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0",
            "192.168.255.255", "169.254.0.0", "169.254.255.255")) assertEquals(s, localLiteral(" $s "))
        for (s in listOf("", "example.org", "127.0.0.1", "0.0.0.0", "10.01.0.1", "192.168.1.256", "10.0.0.+1",
            "10.0.0.1:80", "10.1", "172.15.255.255", "172.32.0.0", "169.253.0.1", "169.255.0.0", "192.169.0.0",
            "192.168.1.０", "10.0.0.1/30", "224.0.0.251", "255.255.255.255")) assertNull(s, localLiteral(s))
    }

    @Test fun compressesIpv6UsingLongestLeftmostZeroRun() {
        assertEquals("fd00::1:0:0:2:3", localLiteral(" FD00:0:0:1:0:0:2:03 "))
        assertEquals("fe80:1:0:2::", localLiteral("FE80:1:0:2:0:0:0:0"))
        for (s in listOf("fc00::", "fdff::1", "febf::1", "fe80:1:2:3:4:5:0:6")) assertEquals(s, localLiteral(s))
        for (s in listOf("::1", "::ffff:10.0.0.1", "fec0::", "fe7f::", "ff02::1", "fc00::1::1", "fe80:::1",
            "fc00:1:2:3:4:5:6:7:8", "fd00:1:2:3:4:5:6::7", "fe80::1%lo", "[fe80::1]", "fd00:1:zz::"))
            assertNull(s, localLiteral(s))
    }

    @Test fun checksAllLocalPrefixBoundaries() {
        for ((gateway, minimum) in listOf("10.23.45.6" to 8, "172.25.5.6" to 12, "192.168.1.1" to 16,
            "169.254.2.3" to 16)) {
            for (bits in 1..32) {
                if (bits < minimum) reject { NetworkKey.of(gateway, "$gateway/$bits") }
                else {
                    val network = NetworkKey.of(gateway, "$gateway/$bits")
                    assertEquals(network, NetworkKey.of(gateway, network.subnet))
                    assertTrue(network.contains(gateway))
                }
            }
        }
        assertEquals("192.168.20.0/24", key.subnet)
        assertTrue(key.contains("192.168.20.255"))
        assertFalse(key.contains("192.168.21.0"))
        assertFalse(key.contains("fd00::1"))
    }

    @Test fun rejectsInvalidAndForeignNetworkKeys() {
        for (s in listOf("192.168.0.0/24", "10.1.2.3/8", "192.168.20.1/0", "192.168.20.1/33", "192.168.20.1/024",
            "192.168.20.1/24/2", "fd00::1/64", "wrong", "bad/28")) reject { NetworkKey.of(key.gateway, s) }
        reject { NetworkKey.of("fd00::1", key.subnet) }
        reject { NetworkKey.of("8.8.8.8") }
    }

    @Test fun rejectsDuplicateAddressesAfterCanonicalization() {
        reject { validateList(key, listOf(a, b.copy(address = " " + a.address))) }
        reject { validateList(key, listOf(a.copy(address = "192.168.21.1"))) }
        reject { validateList(NetworkKey.of("fd00::a"), listOf(a.copy(address = "fd00::1"), b.copy(address = "FD00:0::01"))) }
    }

    @Test fun textRoundTripsNamesMarkersAndMacForms() {
        val row = decodeLine("192.168.20.2\t0011.2233.4455   *Hall   camera")
        assertEquals(a.copy(label = "Hall   camera", camera = true), row)
        val noMac = b.copy(label = "One   two", mac = null)
        assertEquals(listOf(row, noMac), parseList("\n" + row.line() + "\r\n\r\n" + noMac.line()))
        assertEquals(a, decodeLine("192.168.20.2 00-11-22-33-44-55 Desk"))
        reject { validateList(key, parseList(a.address + " 001122334455")) }
        reject { validateList(key, listOf(noMac.copy(label = "001122334455 Desk"))) }
    }

    @Test fun rejectsInvalidUnicastAndMalformedIdentifiers() {
        for (s in listOf("", "FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "01:23:45:67:89:AB", "00:11-22:33:44:55", "abc"))
            reject { validateList(key, listOf(a.copy(mac = s))) }
    }

    @Test fun privateIdentifiersNeverCarryVendorOrBridgeAddresses() {
        for (digit in "26ae") {
            val private = validateList(key, listOf(a.copy(mac = "0" + digit + "1122334455", vendor = "Ignore"))).single()
            assertTrue(private.localMac)
            assertNull(private.vendor)
            assertNull(private.stableMac)
            assertEquals(listOf(Presence.NEW, Presence.GONE), diff(listOf(private), listOf(private.copy(address = b.address))).map { it.status })
            assertEquals(Presence.KNOWN, diff(listOf(private), listOf(private)).single().status)
        }
    }

    @Test fun uniqueMacFollowsAnAddressSwap() {
        val rows = diff(listOf(a, b), listOf(a.copy(address = b.address), b.copy(address = a.address)))
        assertEquals(listOf(a.address, b.address), rows.map { it.previousIp })
        assertTrue(rows.all { it.event == EventKind.IP_CHANGED && it.status == Presence.KNOWN && it.lastSeenAt == 20L })
    }

    @Test fun ambiguousMacNeverMergesTwoRecords() {
        val duplicate = a.copy(address = b.address)
        for ((old, new) in listOf(listOf(a, duplicate) to listOf(a), listOf(a) to listOf(a, duplicate))) {
            val rows = diff(old, new)
            assertEquals(1, rows.count { it.status == Presence.KNOWN })
            assertFalse(rows.any { it.event == EventKind.IP_CHANGED })
            assertEquals(2, rows.size)
        }
    }

    @Test fun sameIpReplacementKeepsBothEventsAndPriorTime() {
        val changes = diff(listOf(a), listOf(b.copy(address = a.address)))
        assertEquals(listOf(EventKind.JOINED, EventKind.LEFT), changes.map { it.event })
        assertEquals(listOf(20L, 10L), changes.map { it.lastSeenAt })
    }

    @Test fun changesToMetadataDifferFromTimingNoise() {
        for (edited in listOf(a.copy(label = "Other"), a.copy(camera = true), a.copy(ports = listOf(42)), a.copy(vendor = "Other")))
            assertEquals(EventKind.UPDATED, diff(listOf(a), listOf(edited)).single().event)
        assertNull(diff(listOf(a), listOf(a.copy(rttMs = 12))).single().event)
        assertEquals(listOf(Presence.NEW, Presence.KNOWN), diff(listOf(a), listOf(a, b)).map { it.status })
    }

    @Test fun emptyListsAndMissingMacAreExplicit() {
        assertTrue(diff(emptyList(), emptyList()).isEmpty())
        assertEquals(Presence.GONE, diff(listOf(a), emptyList()).single().status)
        val anonymous = a.copy(mac = null)
        assertEquals(Presence.KNOWN, diff(listOf(anonymous), listOf(anonymous)).single().status)
        assertEquals(2, diff(listOf(a), listOf(anonymous)).size)
    }

    @Test fun normalizesAndBoundsMeasurements() {
        assertEquals(listOf(1, 65535), validateList(key, listOf(a.copy(ports = listOf(65535, 1, 1), rttMs = 0))).single().ports)
        for (ports in listOf(listOf(0), listOf(65536), listOf(-1), List(65536) { 1 }))
            reject { validateList(key, listOf(a.copy(ports = ports))) }
        reject { validateList(key, listOf(a.copy(rttMs = -1))) }
    }

    @Test fun rejectsOversizeOrAmbiguousLists() {
        for (bad in listOf(" ", "*", "*Ambiguous", "Bad\nname", "Bad\tname", "x".repeat(257), "Bad\u2028name"))
            reject { validateList(key, listOf(a.copy(label = bad))) }
        reject { validateList(key, listOf(a.copy(vendor = "x".repeat(257)))) }
        reject { parseList(" ".repeat(512 * 1024 + 1)) }
        reject { parseList((a.line() + "\n").repeat(1025)) }
        reject { validateList(key, List(1025) { a }) }
        val rows = List(1024) { a.copy(address = "10.0." + (it / 256) + "." + (it % 256), label = "x".repeat(256)) }
        assertEquals(rows, validateList(NetworkKey.of("10.0.0.1"), rows))
    }
}
