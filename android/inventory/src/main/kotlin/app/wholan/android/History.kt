package app.wholan.android

import android.content.Context
import androidx.room3.AutoMigration
import androidx.room3.Dao
import androidx.room3.Database
import androidx.room3.Entity
import androidx.room3.ForeignKey
import androidx.room3.Index
import androidx.room3.Insert
import androidx.room3.PrimaryKey
import androidx.room3.Query
import androidx.room3.Room
import androidx.room3.RoomDatabase
import androidx.room3.Transaction
import androidx.room3.Upsert
import androidx.room3.migration.AutoMigrationSpec
import androidx.sqlite.SQLiteConnection
import androidx.sqlite.driver.AndroidSQLiteDriver
import androidx.sqlite.execSQL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

// v1 kept two text lists and no subnet. Preserve both without assigning a fictitious prior time.
@Entity(tableName = "Snapshot")
data class LegacySnapshot(@PrimaryKey val gateway: String, val latest: String, val previous: String, val savedAt: Long)

class PreserveLists : AutoMigrationSpec {
    override suspend fun onPostMigrate(connection: SQLiteConnection) {
        connection.execSQL("""INSERT INTO Revision(gateway, subnet, latest, legacyPrevious, savedAt)
            SELECT gateway, '', latest, previous, savedAt FROM Snapshot ORDER BY savedAt, gateway""")
        connection.execSQL("DELETE FROM Snapshot")
    }
}

@Entity(indices = [Index("gateway", "subnet", "id")])
data class Revision(
    val gateway: String,
    val subnet: String,
    val savedAt: Long,
    val latest: String,
    val priorId: Long? = null,
    val legacyPrevious: String? = null,
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
)

data class Snapshot(
    val gateway: String,
    val latest: String,
    val previous: String,
    val savedAt: Long,
    val subnet: String = "",
    val revisionId: Long = 0,
    val previousSavedAt: Long = 0,
) {
    fun key() = NetworkKey.of(gateway, subnet)
    fun baselineChanges() = compareLists(parseList(previous), parseList(latest), previousSavedAt, savedAt)
}

@Entity(
    foreignKeys = [ForeignKey(entity = Revision::class, parentColumns = ["id"],
        childColumns = ["revisionId"], onDelete = ForeignKey.CASCADE)],
    indices = [Index("revisionId", "id")],
)
data class Observation(
    val revisionId: Long,
    val address: String,
    val label: String,
    val mac: String?,
    val camera: Boolean,
    val vendor: String?,
    val ports: String,
    val rttMs: Int?,
    val status: Presence,
    val event: EventKind?,
    val previousIp: String?,
    val lastSeenAt: Long,
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
) {
    fun change() = DeviceChange(InventoryDevice(address, label, camera, mac, vendor,
        if (ports.isBlank()) emptyList() else ports.split(',').map(String::toInt), rttMs),
        status, event, previousIp, lastSeenAt)

    companion object {
        fun of(revisionId: Long, change: DeviceChange) = with(change.device) {
            Observation(revisionId, address, label, mac, camera, vendor, ports.joinToString(","), rttMs,
                change.status, change.event, change.previousIp, change.lastSeenAt)
        }
    }
}

data class TimelineEvent(
    val id: Long, val revisionId: Long, val savedAt: Long, val address: String, val label: String,
    val event: EventKind, val previousIp: String?, val lastSeenAt: Long,
    val gateway: String, val subnet: String,
)

data class AdjacentRevisions(val older: Long?, val newer: Long?)

/** One committed list, in revision order. Legacy lists have no structured measurements. */
data class HistoryPoint(
    val revisionId: Long, val savedAt: Long, val present: Int, val joined: Int, val left: Int,
    val moved: Int, val updated: Int, val cameraMarkers: Int, val measured: Int,
    val meanRttMs: Double?, val gatewayRttMs: Int?,
)

@Entity
data class SavedFilter(
    @PrimaryKey val name: String,
    val search: String = "",
    val vendor: String? = null,
    val port: Int? = null,
    val camera: Boolean? = null,
    val status: Presence? = null,
    val subnet: String? = null,
    val address: String? = null,
) {
    init {
        require(name.isNotBlank() && name.length <= 100 && search.length <= 256)
        require(port == null || port in 1..65535)
        require(address == null || localLiteral(address) == address)
        require(vendor == null || vendor.length <= 256)
        require(subnet.isNullOrEmpty() || (subnet.length <= 18 &&
            NetworkKey.of(subnet.substringBefore('/'), subnet).subnet == subnet))
        if (!subnet.isNullOrEmpty() && address != null) NetworkKey.of(address, subnet)
    }

    fun matches(key: NetworkKey, row: DeviceChange): Boolean = with(row.device) {
        (this@SavedFilter.subnet == null || this@SavedFilter.subnet == key.subnet) &&
            (this@SavedFilter.address == null || this@SavedFilter.address == address) &&
            (this@SavedFilter.vendor == null || vendor.orEmpty().contains(this@SavedFilter.vendor, true)) &&
            (port == null || port in ports) && (this@SavedFilter.camera == null || this@SavedFilter.camera == camera) &&
            (status == null || row.status == status) && (search.isBlank() ||
                listOfNotNull(label, address, mac, vendor).any { it.contains(search.trim(), ignoreCase = true) })
    }
}

private const val SNAPSHOTS = """SELECT r.gateway, r.subnet, r.latest, r.savedAt, r.id AS revisionId,
    COALESCE(p.latest, r.legacyPrevious, '') AS previous, COALESCE(p.savedAt, 0) AS previousSavedAt FROM Revision r
    LEFT JOIN Revision p ON p.id = r.priorId """

private const val EVENTS = """SELECT o.id, o.revisionId, r.savedAt, o.address, o.label, o.event, o.previousIp,
    o.lastSeenAt, r.gateway, r.subnet FROM Observation o JOIN Revision r ON o.revisionId = r.id
    WHERE o.event IS NOT NULL AND o.id < :before """

@Dao
abstract class Inventory {
    @Query("""SELECT (SELECT COUNT(*) FROM (SELECT 1 FROM Revision GROUP BY gateway, subnet)) AS networks,
        (SELECT COUNT(*) FROM Revision) AS revisions,
        (SELECT COUNT(*) FROM Observation WHERE event IS NOT NULL) AS events,
        (SELECT COUNT(*) FROM SavedFilter) AS filters,
        (SELECT savedAt FROM Revision ORDER BY id DESC LIMIT 1) AS latestCommitAt""")
    abstract fun storageSummary(): Flow<StorageSummary>

    @Query(SNAPSHOTS + "WHERE r.id IN (SELECT MAX(id) FROM Revision GROUP BY gateway, subnet) ORDER BY r.id DESC")
    abstract fun observe(): Flow<List<Snapshot>>

    @Query(SNAPSHOTS + "WHERE r.gateway=:gateway AND r.subnet=:subnet AND r.id < :before ORDER BY r.id DESC LIMIT :pageSize")
    protected abstract suspend fun revisions(gateway: String, subnet: String, before: Long, pageSize: Int): List<Snapshot>

    suspend fun history(key: NetworkKey, before: Long = Long.MAX_VALUE, pageSize: Int = 25) =
        revisions(key.gateway, key.subnet, before, pageSize.coerceIn(1, 100))

    // Seek by commit ID, even if the wall clock changes or two saves share a timestamp.
    @Query("""SELECT
        (SELECT MAX(id) FROM Revision WHERE gateway=:gateway AND subnet=:subnet AND id < :id) AS older,
        (SELECT MIN(id) FROM Revision WHERE gateway=:gateway AND subnet=:subnet AND id > :id) AS newer""")
    protected abstract suspend fun adjacent(gateway: String, subnet: String, id: Long): AdjacentRevisions

    suspend fun adjacent(key: NetworkKey, id: Long) = adjacent(key.gateway, key.subnet, id)

    @Query(EVENTS + "AND r.gateway=:gateway AND r.subnet=:subnet ORDER BY o.id DESC LIMIT :pageSize")
    protected abstract fun events(gateway: String, subnet: String, before: Long, pageSize: Int): Flow<List<TimelineEvent>>

    fun timeline(key: NetworkKey, before: Long = Long.MAX_VALUE, pageSize: Int = 100) =
        events(key.gateway, key.subnet, before, pageSize.coerceIn(1, 500))

    @Query(EVENTS + "ORDER BY o.id DESC LIMIT :pageSize")
    protected abstract fun allEvents(before: Long, pageSize: Int): Flow<List<TimelineEvent>>

    fun timeline(before: Long = Long.MAX_VALUE, pageSize: Int = 100) =
        allEvents(before, pageSize.coerceIn(1, 500))

    // Page revisions before joining observations so history length does not dictate the cost per page.
    @Query("""SELECT r.id AS revisionId, r.savedAt,
        COUNT(CASE WHEN o.status != 'GONE' THEN 1 END) AS present,
        COUNT(CASE WHEN o.event = 'JOINED' THEN 1 END) AS joined,
        COUNT(CASE WHEN o.event = 'LEFT' THEN 1 END) AS [left],
        COUNT(CASE WHEN o.event = 'IP_CHANGED' THEN 1 END) AS moved,
        COUNT(CASE WHEN o.event = 'UPDATED' THEN 1 END) AS updated,
        COUNT(CASE WHEN o.status != 'GONE' AND o.camera THEN 1 END) AS cameraMarkers,
        COUNT(CASE WHEN o.status != 'GONE' THEN o.rttMs END) AS measured,
        AVG(CASE WHEN o.status != 'GONE' THEN o.rttMs END) AS meanRttMs,
        MAX(CASE WHEN o.status != 'GONE' AND o.address = r.gateway THEN o.rttMs END) AS gatewayRttMs
        FROM (SELECT id, savedAt, gateway FROM Revision WHERE gateway=:gateway AND subnet=:subnet
            AND id < :before AND legacyPrevious IS NULL ORDER BY id DESC LIMIT :pageSize) r
        LEFT JOIN Observation o ON r.id=o.revisionId GROUP BY r.id, r.savedAt ORDER BY r.id DESC""")
    protected abstract suspend fun points(gateway: String, subnet: String, before: Long, pageSize: Int): List<HistoryPoint>

    suspend fun trends(key: NetworkKey, before: Long = Long.MAX_VALUE, pageSize: Int = 50) =
        points(key.gateway, key.subnet, before, pageSize.coerceIn(1, 100))

    @Query("SELECT * FROM Observation WHERE revisionId=:id ORDER BY id")
    protected abstract suspend fun observations(id: Long): List<Observation>

    @Query("SELECT * FROM Revision WHERE id=:id")
    protected abstract suspend fun revision(id: Long): Revision?

    @Insert protected abstract suspend fun insertRevision(revision: Revision): Long
    @Insert protected abstract suspend fun insertRows(rows: List<Observation>)

    @Transaction
    open suspend fun report(id: Long): InventoryReport? {
        val revision = revision(id) ?: return null
        val rows = if (revision.legacyPrevious == null) observations(id).map { it.change() } else {
            // The old schema did not timestamp departed devices. Expose only the historical comparison.
            compareLists(parseList(revision.legacyPrevious), parseList(revision.latest), 0, revision.savedAt)
        }
        return InventoryReport(NetworkKey.of(revision.gateway, revision.subnet), id, revision.savedAt, rows)
    }

    suspend fun saveText(key: NetworkKey, text: String, savedAt: Long = System.currentTimeMillis(),
        expectedRevisionId: Long? = null): InventoryReport =
        withContext(Dispatchers.Default) { record(key, parseList(text), savedAt, expectedRevisionId) }

    /** Pass the editor's revision to reject stale changes, or 0 for create-only. Empty lists mean explicit absence. */
    @Transaction
    open suspend fun record(key: NetworkKey, devices: List<InventoryDevice>, savedAt: Long,
        expectedRevisionId: Long? = null): InventoryReport {
        require(savedAt > 0) { "Supply a positive UTC timestamp." }
        currentCoroutineContext().ensureActive()
        val current = validateList(key, devices)
        val prior = revisions(key.gateway, key.subnet, Long.MAX_VALUE, 1).firstOrNull()
        require(expectedRevisionId != 0L || prior == null) { "This network already exists. Select it and choose Edit inventory." }
        require(expectedRevisionId == null || expectedRevisionId == (prior?.revisionId ?: 0L)) {
            "The saved list changed. Reopen it before saving."
        }
        require(current.isNotEmpty() || prior != null) { "Add at least one device to start a list." }
        val last = prior?.let { report(it.revisionId) }?.rows.orEmpty()
            .filter { it.status != Presence.GONE }.map { it.device }
        val changes = compareLists(last, current, prior?.savedAt ?: 0, savedAt)
        val id = insertRevision(Revision(key.gateway, key.subnet, savedAt,
            current.joinToString("\n") { it.line() }, prior?.revisionId))
        insertRows(changes.map { Observation.of(id, it) })
        currentCoroutineContext().ensureActive()
        return InventoryReport(key, id, savedAt, changes)
    }

    @Upsert abstract suspend fun saveFilter(filter: SavedFilter)
    @Query("SELECT * FROM SavedFilter ORDER BY name COLLATE NOCASE, name") abstract fun filters(): Flow<List<SavedFilter>>
    @Query("DELETE FROM SavedFilter WHERE name=:name") abstract suspend fun deleteFilter(name: String)
    @Query("DELETE FROM Revision WHERE gateway=:gateway AND subnet=:subnet")
    protected abstract suspend fun deleteNetwork(gateway: String, subnet: String)
    suspend fun forget(key: NetworkKey) = deleteNetwork(key.gateway, key.subnet)
    @Query("DELETE FROM Revision") protected abstract suspend fun deleteHistory()
    @Query("DELETE FROM SavedFilter") protected abstract suspend fun deleteFilters()

    @Transaction
    open suspend fun clear() {
        deleteHistory()
        deleteFilters()
    }
}

@Database(entities = [LegacySnapshot::class, Revision::class, Observation::class, SavedFilter::class],
    version = 2, autoMigrations = [AutoMigration(from = 1, to = 2, spec = PreserveLists::class)])
abstract class WholanDatabase : RoomDatabase() {
    abstract fun inventory(): Inventory

    companion object {
        fun open(context: Context, name: String = "wholan.db") =
            Room.databaseBuilder<WholanDatabase>(context.applicationContext, name)
                .setDriver(AndroidSQLiteDriver()).build()
    }
}
