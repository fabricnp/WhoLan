package app.wholan.android

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.view.accessibility.AccessibilityNodeInfo
import androidx.lifecycle.ViewModelProvider
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Assert.*
import org.junit.Test
import uniffi.wholan_core.coreVersion
import uniffi.wholan_core.localAddress

class AppIntegrationTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext as Application
    private fun AccessibilityNodeInfo.containsMessage(message: String): Boolean {
        if (text?.contains(message) == true) return true
        return (0 until childCount).any { getChild(it)?.containsMessage(message) == true }
    }

    @Test fun installedOfflineBuildUsesOnlyNetworkState() = runBlocking {
        val facts = PrivacyDiagnostics.read(app)
        assertFalse(facts.internetGranted)
        assertFalse(facts.locationGranted)
        assertFalse(facts.nearbyWifiGranted == true)
        assertFalse(facts.backupAllowed)
        assertFalse(facts.cleartextAllowed)
        // first() cancels collection. Repeated subscriptions must release both system listeners.
        repeat(4) {
            withTimeout(5000) { localStatus(app).first { it.externallyPowered != null } }
        }
    }

    @Test fun packagedNativeCoreAndRegistryAreUsable() = runBlocking {
        assertEquals("0.1.0", coreVersion())
        assertEquals("fd00::1", localAddress(" FD00:0::0001 "))
        assertNull(localAddress("8.8.8.8"))
        val mac = MacAddress.parse("00:11:22:33:44:55")
        val local = MacAddress.parse("02:11:22:33:44:55")
        OfflineOuiLookup(app).use { lookup ->
            val result = lookup.lookup(listOf(mac, local))
            assertTrue(result.available)
            assertEquals(Vendor.Match("CIMSYS Inc", 24), result.vendors[mac])
            assertEquals(Vendor.NotApplicable, result.vendors[local])
        }
    }

    @Test fun activitySavesAndEditsThroughRoomAndHandlesFailedExport() = runBlocking {
        val intent = Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val activity = instrumentation.startActivitySync(intent) as MainActivity
        val model = withContext(Dispatchers.Main) { ViewModelProvider(activity)[RadarModel::class.java] }
        val key = NetworkKey.of("10.248.11.1", "10.248.11.0/24")
        val text = "10.248.11.2 00:11:22:33:44:55 Office laptop"
        suspend fun save(value: String, expected: Long): WriteResult {
            withContext(Dispatchers.Main) { model.persist(key.gateway, key.subnet, value, expected) }
            return withTimeout(8000) { model.write.first { it.status != WriteStatus.BUSY } }
        }
        check(model.inventory.history(key).isEmpty())
        try {
            assertEquals(WriteStatus.DONE, save(text, 0).status)
            val snapshot = withTimeout(8000) { model.state.first { it.active?.key() == key && it.version == "0.1.0" } }
            assertEquals("CIMSYS Inc", snapshot.entries.single().device.vendor)
            assertEquals(Change.NEW, snapshot.entries.single().change)
            assertNotNull(save(text, 0).validation)
            val measured = model.inventory.record(key, listOf(snapshot.entries.single().device.copy(rttMs = 3, ports = listOf(80))), 100L)
            assertNotNull(save(text, snapshot.active!!.revisionId).validation)
            assertEquals(WriteStatus.DONE, save(text + " 2", measured.revisionId).status)
            val next = withTimeout(8000) { model.state.first { it.entries.singleOrNull()?.device?.label == "Office laptop 2" } }
            val item = next.entries.single()
            assertEquals(Change.KNOWN, item.change)
            assertEquals(3, item.device.rttMs)
            assertEquals(listOf(80), item.device.ports)
            // The activity consumes the single delivery. Assert the rendered snackbar.
            val ui = instrumentation.uiAutomation
            withContext(Dispatchers.Main) { model.export(next.active!!.revisionId, ReportFormat.JSON, Uri.parse("file:///invalid")) }
            withTimeout(8000) {
                while (ui.rootInActiveWindow?.containsMessage("Could not save") != true) delay(100)
            }
        } finally {
            model.inventory.forget(key)
            instrumentation.runOnMainSync { activity.finish() }
        }
    }
}
