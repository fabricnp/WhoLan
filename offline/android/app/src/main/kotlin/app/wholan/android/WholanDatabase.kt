package app.wholan.android

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.room3.Dao
import androidx.room3.Database
import androidx.room3.Entity
import androidx.room3.PrimaryKey
import androidx.room3.Query
import androidx.room3.Room
import androidx.room3.RoomDatabase
import androidx.room3.Upsert
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.wholan_core.coreVersion
import uniffi.wholan_core.localAddress

@Entity
data class Snapshot(
    @PrimaryKey val gateway: String,
    val latest: String,
    val previous: String,
    val savedAt: Long,
)

@Dao
interface Inventory {
    @Query("SELECT * FROM Snapshot ORDER BY savedAt DESC")
    fun observe(): kotlinx.coroutines.flow.Flow<List<Snapshot>>

    @Upsert
    suspend fun save(snapshot: Snapshot)

    @Query("DELETE FROM Snapshot")
    suspend fun clear()
}

@Database(entities = [Snapshot::class], version = 1)
abstract class WholanDatabase : RoomDatabase() {
    abstract fun inventory(): Inventory
}

data class Device(val address: String, val label: String, val camera: Boolean) {
    fun line() = address + " " + (if (camera) "*" else "") + label
}

enum class Change { NEW, KNOWN, GONE }
data class Entry(val device: Device, val change: Change)

private fun records(text: String): List<Device> = text.lineSequence().filter { it.isNotBlank() }.map { line ->
    val label = line.substringAfter(' ', "").trim()
    Device(line.substringBefore(' '), label.removePrefix("*").trim(), label.startsWith('*'))
}.toList()

private fun compare(snapshot: Snapshot): List<Entry> {
    val current = records(snapshot.latest).associateBy { it.address }
    val previous = records(snapshot.previous).associateBy { it.address }
    return current.values.map { Entry(it, if (it.address in previous) Change.KNOWN else Change.NEW) } +
        previous.values.filter { it.address !in current }.map { Entry(it, Change.GONE) }
}

data class RadarUiState(
    val lists: List<Snapshot> = emptyList(),
    val active: Snapshot? = null,
    val entries: List<Entry> = emptyList(),
    val version: String = "…",
)

class RadarModel(app: Application) : AndroidViewModel(app) {
    private val database = Room.databaseBuilder<WholanDatabase>(app, "wholan.db").build()
    private val inventory = database.inventory()
    private val selected = MutableStateFlow<String?>(null)
    private val version = MutableStateFlow("…")
    val state = combine(inventory.observe(), selected, version) { lists, gateway, core ->
        val active = lists.find { it.gateway == gateway } ?: lists.firstOrNull()
        RadarUiState(lists, active, active?.let(::compare).orEmpty(), core)
    }.stateIn(viewModelScope, SharingStarted.Eagerly, RadarUiState())

    init {
        viewModelScope.launch(Dispatchers.Default) { version.value = coreVersion() }
    }

    fun select(gateway: String) { selected.value = gateway }

    suspend fun save(rawGateway: String, text: String): String? {
        val gateway = localAddress(rawGateway) ?: return "Enter a private or link-local gateway address."
        val lines = text.lines().filter { it.isNotBlank() }
        if (lines.size > 256) return "Keep each list to 256 records or fewer."
        val last = state.value.lists.find { it.gateway == gateway }?.latest.orEmpty()
        if (lines.isEmpty() && last.isEmpty()) return "Add at least one device to start a list."
        val seen = mutableSetOf<String>()
        val devices = withContext(Dispatchers.Default) {
            lines.mapIndexed { index, line ->
                val parts = line.trim().split(Regex("""\s+"""), limit = 2)
                val address = localAddress(parts.first())
                val label = parts.getOrNull(1).orEmpty().trim()
                if (address == null || !seen.add(address) || label.removePrefix("*").isBlank()) {
                    return@withContext index to emptyList<Device>()
                }
                Device(address, label.removePrefix("*").trim(), label.startsWith('*'))
            }.let { -1 to it }
        }
        if (devices.first >= 0) return "Line "+ (devices.first + 1) + " needs a unique local IP and name."
        val latest = devices.second.joinToString("\n") { it.line() }
        inventory.save(Snapshot(gateway, latest, last, System.currentTimeMillis()))
        select(gateway)
        return null
    }

    fun clear() = viewModelScope.launch { inventory.clear(); selected.value = null }

    override fun onCleared() { database.close() }
}
