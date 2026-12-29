package app.wholan.android

import org.junit.Assert.*
import org.junit.Test

class InventoryUiTest {
    private val key = NetworkKey.of("10.2.0.1", "10.2.0.0/24")
    private val saved = Snapshot(key.gateway, "10.2.0.2 Desk", "", 10L, key.subnet, 19L)
    private val state = RadarUiState(active = saved)
    private val lan = LanInterface(null, null, null, null)

    @Test fun editsKeepTheirOriginalNetworkAndRevision() {
        val draft = InventoryDraft(state, lan, false)
        assertEquals(19L, draft.revision)
        assertEquals(key.subnet, draft.subnet)
        assertEquals(saved.latest, draft.text)
        assertFalse(draft.changed)
        draft.text += " edited"
        assertTrue(draft.changed)
        assertEquals(saved.latest, state.active!!.latest)
    }

    @Test fun addingAnotherNetworkStartsEmptyAndCanAdoptReportScope() {
        val draft = InventoryDraft(state, lan, true)
        assertEquals(0L, draft.revision)
        assertEquals("", draft.text)
        draft.accept(InventoryImport(key, saved.latest, 1))
        assertEquals(key.gateway, draft.gateway)
        assertEquals(key.subnet, draft.subnet)
        assertTrue(draft.changed)
    }

    @Test fun savedSearchUsesSameVisibleTypeAsFreeText() {
        val entries = listOf(Entry(Device("10.2.0.2", "Desk", false), Change.NEW))
        val annotations = mapOf(DeviceAnnotationStore.storageKey(key, "10.2.0.2") to
            DeviceAnnotation(customAppearance = DeviceAppearance.TABLET))
        assertEquals(entries, entries.matching("tablet", null, null, key, annotations))
        val preset = SavedFilter("Tablets", "tablet", status = Presence.NEW)
        assertEquals(entries, entries.matching("", null, preset, key, annotations))
        assertTrue(entries.matching("", Change.KNOWN, preset, key, annotations).isEmpty())
        assertTrue(entries.matching("", null, preset, key).isEmpty())
    }
}
