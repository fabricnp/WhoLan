package app.wholan.android

import org.junit.Assert.*
import org.junit.Test

class PresentationTest {
    private fun entry(name: String, status: Change = Change.KNOWN, camera: Boolean = false) =
        Entry(Device("10.0.0.2", name, camera, vendor = "CIMSYS Inc"), status, 100L, null)

    @Test fun savedDevicesUseDistinctIconsAndSearchableTypes() {
        val entries = listOf("Eva-iPhone", "Office_MacBookPro", "Galaxy Tab S9").map { entry(it) }
        assertEquals(listOf(DeviceAppearance.PHONE, DeviceAppearance.LAPTOP, DeviceAppearance.TABLET),
            entries.map { it.appearance })
        assertEquals(3, entries.map { it.appearance.icon }.distinct().size)
        assertEquals(listOf(entries.last()), entries.matching("tablet", null))
        assertEquals(listOf(entries[1]), entries.matching(" LAPTOP ", null))
    }

    @Test fun privateLabelsAndExplicitFlagsAreRespected() {
        assertEquals(DeviceAppearance.OTHER, entry("Headphones").appearance)
        assertEquals(DeviceAppearance.CAMERA, entry("Tablet", camera = true).appearance)
        assertEquals(DeviceAppearance.TABLET, entry("iPad Air").appearance)
        assertEquals(DeviceAppearance.PHONE, entry("Pixel 9a").appearance)
        assertEquals(DeviceAppearance.LAPTOP, entry("LAPTOP-ABC").appearance)
        assertEquals(DeviceAppearance.COMPUTER, entry("Desktop").appearance)
    }

    @Test fun searchIntersectsStatusAndIncludesVendorAddressAndName() {
        val entries = listOf(entry("Door", Change.NEW), entry("Desk", Change.GONE))
        assertEquals(entries.take(1), entries.matching("  DoOr ", Change.NEW))
        assertEquals(entries, entries.matching("cimsys", null))
        assertEquals(entries.takeLast(1), entries.matching("0.0.2", Change.GONE))
        assertTrue(entries.matching("Desk", Change.KNOWN).isEmpty())
    }

    @Test fun systemThemeCanBeOverridden() {
        for (dark in listOf(false, true)) {
            for (value in listOf(null, "invalid", "SYSTEM")) assertEquals(dark, ThemeMode.saved(value).isDark(dark))
            assertTrue(ThemeMode.saved("DARK").isDark(dark))
            assertFalse(ThemeMode.saved("LIGHT").isDark(dark))
        }
    }

    @Test fun currentNetworkUsesAValidatedSubnet() {
        assertEquals("10.0.0.0/24", LanInterface("10.0.0.5", 24, "10.0.0.1", "wlan0").networkKey()?.subnet)
        assertNull(LanInterface("10.0.0.5", 24, "10.0.1.1", "wlan0").networkKey())
        assertNull(LanInterface(null, null, null, null).networkKey())
    }
}
