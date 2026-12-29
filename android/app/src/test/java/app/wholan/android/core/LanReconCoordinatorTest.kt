package app.wholan.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.wholan_core.KnownMacEntry
import uniffi.wholan_core.ScanCallback
import uniffi.wholan_core.ScanConfig
import uniffi.wholan_core.ScanDelta

class LanReconCoordinatorTest {

    @Test
    fun enrichesNeighborMapUsingOfflineOuiLookupAndFlagsRandomizedMacs() {
        val fakeDb = object : OuiPrefixDatabase {
            override fun findMatchingPrefixes(prefixes: List<String>): Map<String, String> = mapOf(
                "286FB9" to "Nokia Shanghai Bell Co., Ltd.",
                "021122" to "Should Never Leak On Randomized",
            )

            override fun close() = Unit
        }

        OfflineOuiLookup(fakeDb).use { lookup ->
            val entries = LanReconCoordinator.buildKnownMacEntries(
                ipToMac = mapOf(
                    "192.168.1.1" to "28:6f:b9:11:22:33",
                    "192.168.1.20" to "02:11:22:33:44:55",
                    "192.168.1.99" to "00:01:02:03:04:05",
                    "192.168.1.200" to "not-a-mac",
                ),
                ouiLookup = lookup,
            )

            assertEquals(3, entries.size)
            assertEquals(
                KnownMacEntry("192.168.1.1", "28:6F:B9:11:22:33", "Nokia Shanghai Bell Co., Ltd.", false),
                entries[0],
            )
            assertEquals(
                KnownMacEntry("192.168.1.20", "02:11:22:33:44:55", null, true),
                entries[1],
            )
            assertNull(entries[1].ouiVendor)
            assertEquals(
                KnownMacEntry("192.168.1.99", "00:01:02:03:04:05", null, false),
                entries[2],
            )
        }
    }

    @Test
    fun executeNativeScanScopesMulticastLockAndPassesInterfaceConfig() {
        var lockAcquired = 0
        var lockReleased = 0
        var capturedConfig: ScanConfig? = null

        val lockScope = object : MulticastLockScope {
            override fun <T> withLock(block: () -> T): T {
                lockAcquired++
                return try {
                    block()
                } finally {
                    lockReleased++
                }
            }
        }

        val runner = object : NativeScanRunner {
            override fun startLanScan(
                config: ScanConfig,
                knownMacs: List<KnownMacEntry>,
                callback: ScanCallback,
            ) {
                capturedConfig = config
                assertEquals(1, lockAcquired)
                assertEquals(0, lockReleased)
                assertEquals(1, knownMacs.size)
            }

            override fun cancelScan() = Unit
        }

        val coordinator = LanReconCoordinator(ShizukuBridge(), runner)
        val iface = ActiveLanInterface(
            hostIp = "192.168.1.42",
            networkCidr = "192.168.1.0/24",
            prefixLength = 24,
            gatewayIp = "192.168.1.1",
            interfaceName = "wlan0",
        )
        val cb = object : ScanCallback {
            override fun onScanDelta(delta: ScanDelta) = Unit
        }

        val outcome = coordinator.executeNativeScan(
            activeInterface = iface,
            knownMacs = listOf(KnownMacEntry("192.168.1.1", "28:6F:B9:00:00:01", "Nokia", false)),
            lockScope = lockScope,
            callback = cb,
        )

        assertTrue(outcome is LanScanLaunchResult.Completed)
        assertEquals(1, lockAcquired)
        assertEquals(1, lockReleased)
        assertEquals("192.168.1.0/24", capturedConfig?.cidr)
        assertEquals("192.168.1.42", capturedConfig?.interfaceIp)
        assertTrue(capturedConfig?.enableWsd == true)
        assertTrue(capturedConfig?.enableMdns == true)
        assertTrue(capturedConfig?.enableSsdp == true)

        // Lock still releases if nativeRunner throws
        val failingRunner = object : NativeScanRunner {
            override fun startLanScan(
                config: ScanConfig,
                knownMacs: List<KnownMacEntry>,
                callback: ScanCallback,
            ) {
                throw IllegalStateException("simulated failure")
            }

            override fun cancelScan() = Unit
        }
        val failedCoordinator = LanReconCoordinator(ShizukuBridge(), failingRunner)
        val failedOutcome = failedCoordinator.executeNativeScan(iface, emptyList(), lockScope, cb)
        assertTrue(failedOutcome is LanScanLaunchResult.Failed)
        assertEquals(2, lockAcquired)
        assertEquals(2, lockReleased)
    }
}
