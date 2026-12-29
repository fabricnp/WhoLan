package app.wholan.android

import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.util.UUID
import java.io.File
import java.io.StringWriter

class InventoryDatabaseTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val name = "inventory-test-" + UUID.randomUUID() + ".db"
    private val key = NetworkKey.of("192.168.1.1", "192.168.1.40/24")
    private val other = NetworkKey.of(key.gateway, "192.168.1.40/25")
    private lateinit var database: WholanDatabase
    private val dao get() = database.inventory()

    @Before fun create() { database = WholanDatabase.open(context, name) }
    @Test fun historyNavigationIsScopedByNetworkAndCommitOrder() = runBlocking {
        val first = dao.saveText(key, "192.168.1.2 Desk", 40).revisionId
        dao.saveText(other, "192.168.1.2 Other", 40)
        val second = dao.saveText(key, "192.168.1.3 Phone", 40).revisionId
        val third = dao.saveText(key, "", 39).revisionId
        assertEquals(AdjacentRevisions(null, second), dao.adjacent(key, first))
        assertEquals(AdjacentRevisions(first, third), dao.adjacent(key, second))
        assertEquals(AdjacentRevisions(second, null), dao.adjacent(key, third))
    }

    @Test fun storageSummaryTracksSavesDeletionAndClearing() = runBlocking {
        val empty = StorageSummary(0, 0, 0, 0, null)
        assertEquals(empty, dao.storageSummary().first())
        dao.saveText(key, "192.168.1.2 Desk", 10)
        dao.saveText(other, "192.168.1.2 Phone", 11)
        dao.saveText(key, "", 12)
        dao.saveFilter(SavedFilter("Desks"))
        assertEquals(StorageSummary(2, 3, 3, 1, 12), dao.storageSummary().first())
        dao.forget(key)
        assertEquals(StorageSummary(1, 1, 1, 1, 11), dao.storageSummary().first())
        dao.clear()
        assertEquals(empty, dao.storageSummary().first())
    }

    @After fun cleanup() {
        database.close()
        context.deleteDatabase(name)
    }

    @Test fun upgradesV1PreservingBothListsWithoutAssumingASubnet() = runBlocking {
        database.close()
        context.deleteDatabase(name)
        context.openOrCreateDatabase(name, 0, null).use { old ->
            old.execSQL("CREATE TABLE Snapshot(gateway TEXT NOT NULL PRIMARY KEY, latest TEXT NOT NULL, previous TEXT NOT NULL, savedAt INTEGER NOT NULL)")
            old.execSQL("INSERT INTO Snapshot VALUES (?,?,?,?)", arrayOf<Any>(key.gateway, "192.168.1.3 *Porch", "192.168.1.4 Old", 550L))
            old.execSQL("INSERT INTO Snapshot VALUES (?,?,?,?)", arrayOf<Any>("10.0.0.1", "10.0.0.2 Desk", "", 549L))
            old.version = 1
        }
        database = WholanDatabase.open(context, name)
        val saved = dao.observe().first()
        assertEquals(2, saved.size)
        val before = saved.first()
        val legacyKey = NetworkKey.of("10.0.0.1")
        assertEquals(legacyKey, saved.last().key())
        assertEquals("Desk", dao.report(saved.last().revisionId)!!.rows.single().device.label)
        assertEquals("", before.subnet)
        assertEquals("192.168.1.3 *Porch", before.latest)
        assertEquals("192.168.1.4 Old", before.previous)
        assertEquals(550L, before.savedAt)
        val migrated = dao.report(before.revisionId)!!
        assertEquals(1, migrated.goneCount)
        assertEquals(1, migrated.cameraCount)
        assertTrue(dao.history(key).isEmpty())
        val after = dao.saveText(before.key(), before.latest, 551L)
        assertEquals(Presence.KNOWN, after.rows.single().status)
        assertEquals(before.latest, dao.observe().first().first().previous)
        assertEquals(1, dao.history(legacyKey).size)
    }

    @Test fun storesEventsAndMeasurementsThroughCloseAndReopen() = runBlocking {
        val d = InventoryDevice("192.168.1.10", "Office", mac = "28:6F:B9:00:00:01", vendor = "Test", ports = listOf(9, 3, 9), rttMs = 22)
        val first = dao.record(key, listOf(d), 100)
        val moved = dao.record(key, listOf(d.copy(address = "192.168.1.42")), 101)
        val last = dao.record(key, emptyList(), 102)
        val latest = dao.observe().first().single()
        assertEquals(101L, latest.baselineChanges().single().lastSeenAt)
        database.close()
        database = WholanDatabase.open(context, name)
        assertEquals(first, dao.report(first.revisionId))
        assertEquals(moved, dao.report(moved.revisionId))
        assertEquals(last, dao.report(last.revisionId))
        val timeline = dao.timeline(key).first()
        assertEquals(listOf(EventKind.LEFT, EventKind.IP_CHANGED, EventKind.JOINED), timeline.map { it.event })
        assertEquals(101L, timeline.first().lastSeenAt)
        assertEquals(d.address, timeline[1].previousIp)
        assertEquals(timeline.drop(1), dao.timeline(key, before = timeline.first().id).first())
        assertEquals(first.revisionId, dao.history(key, before = moved.revisionId).single().revisionId)
        assertEquals("", dao.observe().first().single().latest)
    }

    @Test fun noCrossSubnetStateOrOrphanedEvents() = runBlocking {
        val list = "192.168.1.20 Desk"
        val first = dao.saveText(key, list, 100)
        val second = dao.saveText(other, list, 100)
        assertEquals(1, second.newCount)
        assertEquals(2, dao.observe().first().size)
        dao.forget(key)
        assertTrue(dao.timeline(key).first().isEmpty())
        assertNull(dao.report(first.revisionId))
        assertEquals(second, dao.report(second.revisionId))
        assertEquals(1, dao.observe().first().size)
        dao.clear()
        assertTrue(dao.observe().first().isEmpty())
        database.close()
        SQLiteDatabase.openDatabase(context.getDatabasePath(name).path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
            db.rawQuery("SELECT COUNT(*) FROM Observation", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(0L, cursor.getLong(0))
            }
        }
    }

    @Test fun concurrentWritersUseCommittedPredecessorEvenWhenTimestampsTie() = runBlocking {
        (1..16).map { i -> async(Dispatchers.IO) { dao.saveText(key, "192.168.1.2 Desk $i", 100L) } }.awaitAll()
        val history = dao.history(key)
        assertEquals(16, history.size)
        assertEquals(16, history.map { it.latest }.toSet().size)
        assertEquals(1, dao.timeline(key).first().count { it.event == EventKind.JOINED })
        history.zipWithNext().forEach { (newer, older) -> assertEquals(older.latest, newer.previous) }
    }

    @Test fun invalidUpdateLeavesPriorSnapshotAndEventsUntouched() = runBlocking {
        val first = dao.saveText(key, "192.168.1.4 Office", 10)
        val failure = runCatching { dao.saveText(key, "192.168.1.5 Test\n192.168.1.5 Duplicate", 20) }
        assertTrue(failure.exceptionOrNull() is IllegalArgumentException)
        assertEquals(first.revisionId, dao.observe().first().single().revisionId)
        assertEquals(1, dao.history(key).size)
        assertEquals(1, dao.timeline(key).first().size)
    }

    @Test fun presetsAreDurableAndClearable() = runBlocking {
        val filter = SavedFilter("Office", "desk", "vendor", 5, false, Presence.NEW, key.subnet, "192.168.1.5")
        dao.saveFilter(filter)
        database.close()
        database = WholanDatabase.open(context, name)
        assertEquals(filter, dao.filters().first().single())
        dao.saveFilter(filter.copy(camera = true))
        assertEquals(true, dao.filters().first().single().camera)
        dao.deleteFilter(filter.name)
        assertTrue(dao.filters().first().isEmpty())
        dao.saveFilter(filter)
        dao.clear()
        assertTrue(dao.filters().first().isEmpty())
    }

    @Test fun documentWritesAreUtf8TruncatedAndPrivateByDefault() = runBlocking {
        val report = dao.saveText(key, "192.168.1.4 00:11:22:33:44:55 Café 🪴", 10)
        val destination = File(context.cacheDir, "test-export")
        try {
            for (format in ReportFormat.entries) {
                destination.writeText("x".repeat(5000))
                val uri = Uri.parse("content://app.wholan.inventory.test.reports/export")
                report.writeDocument(context.contentResolver, uri, format)
                val expected = StringWriter().also { report.writeTo(it, format) }.toString()
                assertEquals(expected, destination.readText())
                assertFalse(expected.contains("00:11:22:33:44:55"))
            }
        } finally { destination.delete() }
    }

    @Test fun failedChildInsertRollsBackParentAndAllItsChildren() = runBlocking {
        val saved = dao.saveText(key, "192.168.1.2 Desk", 10)
        database.close()
        context.openOrCreateDatabase(name, 0, null).use { db ->
            db.execSQL("""CREATE TRIGGER fail_child BEFORE INSERT ON Observation WHEN NEW.label='Fail'
                BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
        }
        database = WholanDatabase.open(context, name)
        val result = runCatching { dao.saveText(key, "192.168.1.3 Partial\n192.168.1.4 Fail", 11) }
        assertTrue(result.isFailure)
        assertEquals(saved.revisionId, dao.history(key).single().revisionId)
        assertEquals(saved.revisionId, dao.timeline(key).first().single().revisionId)
        assertEquals(saved, dao.report(saved.revisionId))
    }

    @Test fun staleEditorCannotReplaceNewRecordsOrUndoDeletion() = runBlocking {
        val text = "192.168.1.2 Desk"
        val first = dao.saveText(key, text, 10, 0)
        val second = dao.saveText(key, text + " 2", 11, first.revisionId)
        assertTrue(runCatching { dao.saveText(key, "", 12, first.revisionId) }.isFailure)
        assertTrue(runCatching { dao.saveText(key, text, 13, 0) }.isFailure)
        assertEquals(second.revisionId, dao.history(key).first().revisionId)
        dao.forget(key)
        assertTrue(runCatching { dao.saveText(key, text, 14, second.revisionId) }.isFailure)
        assertTrue(dao.history(key).isEmpty())
    }

    @Test fun cursorPagingWorksAcrossNetworksEvenWhenTimesTie() = runBlocking {
        repeat(7) { dao.saveText(if (it % 2 == 0) key else other, "192.168.1.2 Desk $it", 42) }
        val head = dao.timeline(pageSize = 3).first()
        val tail = dao.timeline(before = head.last().id).first()
        assertEquals(7, (head + tail).distinctBy { it.id }.size)
        assertEquals(listOf(key.subnet, other.subnet, key.subnet), head.map { it.subnet })
        assertTrue((head + tail).all { it.gateway == key.gateway })
        val first = dao.history(key, pageSize = 2)
        assertEquals(dao.history(key), first + dao.history(key, first.last().revisionId))
        dao.forget(other)
        assertEquals(dao.timeline(key).first(), dao.timeline().first())
    }

    @Test fun pagedTrendsIncludeEmptyListsAndExcludePreviousMeasurements() = runBlocking {
        val gateway = InventoryDevice(key.gateway, "Router", rttMs = 5)
        val desk = InventoryDevice("192.168.1.4", "Desk", true, "00:11:22:33:44:55", rttMs = 13)
        val initial = dao.record(key, listOf(gateway, desk), 10)
        val moved = dao.record(key, listOf(desk.copy(address = "192.168.1.5")), 10)
        val gone = dao.record(key, emptyList(), 11)
        val empty = dao.record(key, emptyList(), 12)
        dao.record(other, listOf(gateway), 12)
        val points = dao.trends(key, pageSize = 2) + dao.trends(key, before = gone.revisionId)
        assertEquals(listOf(empty.revisionId, gone.revisionId, moved.revisionId, initial.revisionId), points.map { it.revisionId })
        assertEquals(listOf(0, 0, 1, 2), points.map { it.present })
        assertEquals(listOf(0, 1, 1, 0), points.map { it.left })
        assertEquals(listOf(0, 0, 1, 0), points.map { it.moved })
        assertEquals(listOf(0, 0, 0, 2), points.map { it.joined })
        assertEquals(listOf(0, 0, 1, 1), points.map { it.cameraMarkers })
        assertEquals(listOf(null, null, 13.0, 9.0), points.map { it.meanRttMs })
        assertEquals(listOf(null, null, null, 5), points.map { it.gatewayRttMs })
    }

    @Test fun documentRequestsAreExplicitAndRejectNonProviderUris() = runBlocking {
        val report = dao.saveText(key, "192.168.1.4 Office", 10)
        ReportFormat.entries.forEach { format ->
            val intent = format.createDocument()
            assertEquals(Intent.ACTION_CREATE_DOCUMENT, intent.action)
            assertEquals(format.mime, intent.type)
            assertTrue(intent.hasCategory(Intent.CATEGORY_OPENABLE))
            val result = runCatching { report.writeDocument(context.contentResolver, Uri.parse("file:///invalid"), format) }
            assertTrue(result.exceptionOrNull() is IllegalArgumentException)
        }
    }
}
