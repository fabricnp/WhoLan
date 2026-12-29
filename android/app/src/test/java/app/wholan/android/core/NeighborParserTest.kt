package app.wholan.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NeighborParserTest {

    @Test
    fun parsesMixedIpv4AndIpv6AndNormalizesMacs() {
        val raw = """
            192.168.1.1 dev wlan0 lladdr a4:cf:12:34:56:78 REACHABLE
            192.168.1.25 dev wlan0 lladdr 00-11-22-aa-bb-cc stale
            192.168.1.33 dev wlan0 lladdr bc:5f:f4:01:02:03 used 4/1/2 probes 1 PROBE
            192.168.1.44 dev wlan0 lladdr d8:eb:97:aa:bb:cc DELAY
            fe80::1 dev wlan0 lladdr 14:dd:a9:90:80:70 router REACHABLE
            2001:db8:85a3::8a2e:370:7334%wlan0 dev wlan0 lladdr 70:b3:d5:11:22:33 STALE
            ::ffff:192.168.1.50 dev wlan0 lladdr 04:bf:1b:01:02:03 PROBE
        """.trimIndent()

        val entries = NeighborParser.parse(raw)
        assertEquals(7, entries.size)

        assertEquals(
            NeighborEntry("192.168.1.1", "A4:CF:12:34:56:78", NeighborState.REACHABLE),
            entries[0],
        )
        assertEquals(
            NeighborEntry("192.168.1.25", "00:11:22:AA:BB:CC", NeighborState.STALE),
            entries[1],
        )
        assertEquals(
            NeighborEntry("192.168.1.33", "BC:5F:F4:01:02:03", NeighborState.PROBE),
            entries[2],
        )
        assertEquals(
            NeighborEntry("192.168.1.44", "D8:EB:97:AA:BB:CC", NeighborState.DELAY),
            entries[3],
        )
        assertEquals(
            NeighborEntry("fe80::1", "14:DD:A9:90:80:70", NeighborState.REACHABLE),
            entries[4],
        )
        assertEquals(
            NeighborEntry("2001:db8:85a3::8a2e:370:7334", "70:B3:D5:11:22:33", NeighborState.STALE),
            entries[5],
        )
        assertEquals(
            NeighborEntry("::ffff:192.168.1.50", "04:BF:1B:01:02:03", NeighborState.PROBE),
            entries[6],
        )
    }

    @Test
    fun ignoresFailedIncompleteAndMalformedLines() {
        val raw = """
            
            192.168.1.10 dev wlan0 FAILED
            192.168.1.11 dev wlan0 lladdr 11:22:33:44:55:66 FAILED
            192.168.1.12 dev wlan0 INCOMPLETE
            192.168.1.13 dev wlan0 lladdr aa:bb:cc:dd:ee:ff INCOMPLETE
            192.168.1.14 dev wlan0 lladdr 00:00:00:00:00:00 NOARP
            192.168.1.15 dev wlan0 REACHABLE
            999.168.1.16 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            192.168.01.17 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            fe80:::1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            192.168.1.18 dev wlan0 lladdr zz:bb:cc:dd:ee:ff REACHABLE
            192.168.1.19 dev wlan0 lladdr aa:bb:cc REACHABLE
            not-an-ip dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            192.168.1.20 eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            192.168.1.21 dev wlan0 lladdr 08:00:27:12:34:56 REACHABLE
        """.trimIndent()

        val entries = NeighborParser.parse(raw)
        assertEquals(1, entries.size)
        assertEquals(
            NeighborEntry("192.168.1.21", "08:00:27:12:34:56", NeighborState.REACHABLE),
            entries[0],
        )
    }

    @Test
    fun toIpMacMapPrefersHigherConfidenceStateOnDuplicateIp() {
        val raw = """
            192.168.1.5 dev eth0 lladdr 00:11:22:33:44:55 STALE
            192.168.1.5 dev wlan0 lladdr 00:11:22:33:44:66 REACHABLE
            192.168.1.6 dev wlan0 lladdr 04:11:22:33:44:77 DELAY
        """.trimIndent()

        val map = NeighborParser.toIpMacMap(raw)
        assertEquals(2, map.size)
        assertEquals("00:11:22:33:44:66", map["192.168.1.5"])
        assertEquals("04:11:22:33:44:77", map["192.168.1.6"])
        assertTrue(NeighborParser.toIpMacMap("").isEmpty())
    }
}
