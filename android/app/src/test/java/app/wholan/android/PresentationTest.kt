package app.wholan.android

import org.junit.Assert.*
import org.junit.Test
import uniffi.wholan_core.DeviceCategory

class PresentationTest {
    private val saved = Snapshot("192.168.1.1", "192.168.1.2 aa-bb-cc-dd-ee-ff *Front door\n192.168.1.3 Laptop",
        "192.168.1.3 Laptop\n192.168.1.4 Tablet", 0)

    @Test fun inventoryCountsUseSingularOnlyForOne() {
        assertEquals("0 networks", countLabel(0, "network"))
        assertEquals("1 network", countLabel(1, "network"))
        assertEquals("4 versions", countLabel(4, "version"))
        assertEquals("1 event", countLabel(1, "event"))
        assertEquals("2 current devices", countLabel(2, "current device"))
    }

    @Test fun themeFollowsAndroidUnlessOverridden() {
        for (systemDark in listOf(false, true)) {
            assertEquals(systemDark, ThemeMode.saved(null).isDark(systemDark))
            assertEquals(systemDark, ThemeMode.saved("invalid").isDark(systemDark))
            assertEquals(systemDark, ThemeMode.saved("SYSTEM").isDark(systemDark))
            assertTrue(ThemeMode.saved("DARK").isDark(systemDark))
            assertFalse(ThemeMode.saved("LIGHT").isDark(systemDark))
        }
    }

    @Test fun radarSweepsBeforeDuringAndAfterScan() {
        val scan = LiveScanState(running = true, progress = 37)
        assertEquals(R.drawable.wholan_idle, LiveScanState().sweepResource(true, 1f))
        assertEquals(R.drawable.wholan_scanning, scan.sweepResource(true, 1f))
        assertEquals(R.drawable.wholan_idle, scan.copy(stopping = true).sweepResource(true, 1f))
        assertEquals(R.drawable.wholan_idle, scan.copy(running = false, progress = 100).sweepResource(true, 1f))
    }

    @Test fun reducedMotionOnlySuppressesTheSweep() {
        for (scan in listOf(LiveScanState(), LiveScanState(running = true, progress = 42))) {
            assertNull(scan.sweepResource(true, 0f))
            assertNull(scan.sweepResource(false, 1f))
            assertNotNull(scan.sweepResource(true, 0.5f))
        }
    }

    @Test fun savedDevicesUseDistinctIconsAndSearchableTypes() {
        val entries = records("10.0.0.2 Eva-iPhone\n10.0.0.3 Office_MacBookPro\n10.0.0.4 Galaxy Tab S9")
            .map { Entry(it, Change.KNOWN) }
        assertEquals(listOf(DeviceAppearance.PHONE, DeviceAppearance.LAPTOP, DeviceAppearance.TABLET),
            entries.map { it.appearance })
        assertEquals(3, entries.map { it.appearance.icon }.distinct().size)
        assertEquals(listOf(entries.last()), entries.matching("tablet", null))
    }

    @Test fun specificNamesRefineBroadTypesWithoutOverridingCameraFlags() {
        val device = Device("10.0.0.2", "Office", false)
        assertEquals(DeviceAppearance.TABLET, device.appearance(DeviceCategory.PHONE, "iPad Air"))
        assertEquals(DeviceAppearance.LAPTOP, device.appearance(DeviceCategory.COMPUTER, "LAPTOP-ABC"))
        assertEquals(DeviceAppearance.COMPUTER, device.appearance(DeviceCategory.COMPUTER))
        assertEquals(DeviceAppearance.PHONE, device.appearance(DeviceCategory.PHONE))
        assertEquals(DeviceAppearance.OTHER, device.copy(label = "Headphones").appearance())
        assertEquals(DeviceAppearance.CAMERA, device.copy(label = "Tablet", camera = true).appearance())
    }

    @Test fun localAddressesAreStrict() {
        assertEquals("192.168.1.1", localAddress(" 192.168.1.1 "))
        assertEquals("169.254.1.1", localAddress("169.254.1.1"))
        for (ip in listOf("1.1.1.1", "192.168.1.+1", "192.168.1.300", "localhost", "10.0.1")) assertNull(localAddress(ip))
    }

    @Test fun recordsPreserveNamesAndFlags() {
        val devices = records(saved.latest)
        assertEquals(Device("192.168.1.2", "Front door", true, "AA:BB:CC:DD:EE:FF"), devices.first())
        assertEquals(devices, records(devices.joinToString("\n") { it.line() }))
    }

    @Test fun failedScanKeepsInventory() {
        val entries = entriesFor(saved, LiveScanState(failed = true))
        assertEquals(listOf(Change.NEW, Change.KNOWN, Change.GONE), entries.map { it.change })
        assertTrue(entriesFor(saved, LiveScanState(running = true)).isEmpty())
    }

    @Test fun emptyScanOnlyComparesMatchingGateway() {
        val scan = LiveScanState(progress = 100, gateway = saved.gateway)
        assertEquals(listOf(Change.GONE, Change.GONE), entriesFor(saved, scan).map { it.change })
        assertTrue(entriesFor(saved, scan.copy(gateway = "10.0.0.1")).isEmpty())
        assertTrue(entriesFor(saved, scan.copy(gateway = null)).isEmpty())
        assertTrue(entriesFor(saved.copy(subnet = "192.168.1.0/24"), scan.copy(subnet = "192.168.0.0/16")).isEmpty())
    }

    @Test fun queryAndFilterIntersect() {
        val entries = entriesFor(saved, LiveScanState())
        assertEquals(entries.take(1), entries.matching("  FRONT ", Change.NEW))
        assertEquals(entries.take(1), entries.matching("aa:BB", null))
        assertTrue(entries.matching("Laptop", Change.GONE).isEmpty())
        assertEquals(entries.takeLast(1), entries.matching("1.4", Change.GONE))
    }

    @Test fun draftKeepsMissingDevicesAndSanitizesNewlines() {
        val entry = Entry(Device("10.0.0.2", "Front\r\nroom", true), Change.NEW)
        val missing = Entry(Device("10.0.0.3", "Printer", false), Change.GONE)
        val state = RadarUiState(active = saved, entries = listOf(entry, missing))
        assertEquals(saved.latest, state.draft())
        assertEquals("10.0.0.2 *Front room\n10.0.0.3 Printer", state.copy(scan = LiveScanState(progress = 100)).draft())
    }

    @Test fun subnetBroadcastComputesDirectedAndFallbackBroadcast() {
        assertEquals("192.168.1.255", subnetBroadcast("192.168.1.42", "192.168.1.0/24"))
        assertEquals("10.0.3.255", subnetBroadcast("10.0.1.5", "10.0.0.0/22"))
        assertEquals("255.255.255.255", subnetBroadcast("192.168.1.42", ""))
    }

    @Test fun routerAdminUrlPrefersTlsAndGatewayFallback() {
        assertEquals("https://192.168.1.1", routerAdminUrl("192.168.1.1", "192.168.1.1", listOf(80u, 443u)))
        assertEquals("http://192.168.31.1", routerAdminUrl("192.168.31.1", "192.168.31.1", listOf(53u, 80u, 8443u)))
        assertEquals("https://192.168.1.10:8443", routerAdminUrl("192.168.1.10", "192.168.1.1", listOf(8443u)))
        assertEquals("http://192.168.1.1", routerAdminUrl("192.168.1.1", "192.168.1.1", emptyList()))
        assertEquals(null, routerAdminUrl("192.168.1.20", "192.168.1.1", listOf(22u)))
    }

    @Test fun annotationKeyAndMonitorIntervalAreDeterministic() {
        val key = NetworkKey.of("192.168.1.1", "192.168.1.0/24")
        assertEquals("192.168.1.1|192.168.1.0/24|192.168.1.50", DeviceAnnotationStore.storageKey(key, "192.168.1.50"))
        for (interval in MonitorInterval.entries) {
            assertEquals(interval, MonitorInterval.fromMillis(interval.millis))
        }
        assertEquals(MonitorInterval.OFF, MonitorInterval.fromMillis(null))
        assertEquals(MonitorInterval.OFF, MonitorInterval.fromMillis(123L))
    }
}
