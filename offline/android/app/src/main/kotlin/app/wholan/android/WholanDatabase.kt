package app.wholan.android

import android.app.Application
import android.net.Uri
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.*
import uniffi.wholan_core.coreVersion
import uniffi.wholan_core.localAddress

typealias Device = InventoryDevice
typealias Change = Presence

data class Entry(val device: Device, val change: Change, val lastSeenAt: Long, val previousIp: String?)

data class RadarUiState(
    val lists: List<Snapshot> = emptyList(),
    val active: Snapshot? = null,
    val entries: List<Entry> = emptyList(),
    val version: String = "…",
    val storageError: Boolean = false,
    val loading: Boolean = true,
)

internal enum class WriteStatus { IDLE, BUSY, DONE, ERROR }
internal data class WriteResult(val status: WriteStatus = WriteStatus.IDLE, val validation: String? = null,
    val registryUnavailable: Boolean = false)

internal class Draft(val original: Snapshot?) {
    val text = mutableStateOf(original?.latest.orEmpty())
}

class RadarModel(app: Application, private val saved: SavedStateHandle) : AndroidViewModel(app) {
    private val database = WholanDatabase.open(app)
    internal val inventory = database.inventory()
    private val selected = MutableStateFlow(saved.get<String>("gateway")?.let {
        NetworkKey.of(it, saved.get<String>("subnet").orEmpty())
    })
    private val version = MutableStateFlow("…")
    private val stored = MutableStateFlow(RadarUiState())
    private var observation: Job? = null
    internal val write = MutableStateFlow(WriteResult())
    // Keep long edits across rotation without putting device lists in the Activity state bundle.
    internal val draft = mutableStateOf<Draft?>(null)
    private val messages = Channel<String>(Channel.BUFFERED)
    internal val notices = messages.receiveAsFlow()
    internal val exporting = MutableStateFlow(false)
    internal val forgetting = MutableStateFlow(false)
    internal val storage = inventory.storageSummary().catch { stored.update { it.copy(storageError = true) } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)
    internal val privacy = MutableStateFlow<PrivacyDiagnostics?>(null)
    internal val status = localStatus(app).catch { emit(LocalStatus(DefaultConnection.UNKNOWN, null)) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), LocalStatus(DefaultConnection.UNKNOWN, null))
    val state = combine(stored, version) { data, v -> data.copy(version = v) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, RadarUiState())

    init { reload() }

    fun refreshPrivacy() {
        viewModelScope.launch { privacy.value = PrivacyDiagnostics.read(getApplication()) }
    }

    fun reload() {
        observation?.cancel()
        observation = viewModelScope.launch {
            try {
                combine(inventory.observe(), selected) { lists, key ->
                    val active = lists.find { it.gateway == key?.gateway && it.subnet == key.subnet } ?: lists.firstOrNull()
                    val report = active?.let { inventory.report(it.revisionId) }
                    // A replacement at the same IP is two history events but one current row.
                    val entries = report?.rows.orEmpty().distinctBy { it.device.address }
                        .map { Entry(it.device, it.status, it.lastSeenAt, it.previousIp) }
                    RadarUiState(lists, active, entries, loading = false)
                }.flowOn(Dispatchers.Default).collect { stored.value = it }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { stored.update { it.copy(storageError = true, loading = false) } }
        }
        viewModelScope.launch(Dispatchers.Default) {
            version.value = try { coreVersion() }
            catch (_: LinkageError) { "Unavailable" }
            catch (e: CancellationException) { throw e }
            catch (_: RuntimeException) { "Unavailable" }
        }
        refreshPrivacy()
    }

    fun select(key: NetworkKey?) {
        saved["gateway"] = key?.gateway
        saved["subnet"] = key?.subnet
        selected.value = key
    }

    internal fun export(id: Long, format: ReportFormat, uri: Uri) {
        if (exporting.value) return
        exporting.value = true
        viewModelScope.launch {
            try {
                val report = checkNotNull(inventory.report(id))
                report.writeDocument(getApplication<Application>().contentResolver, uri, format)
                messages.send("Exported version #$id as ." + format.extension)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { messages.send("Could not save the document. Choose a writable folder and try again.") }
            finally { exporting.value = false }
        }
    }

    internal fun forget(key: NetworkKey) {
        if (forgetting.value) return
        forgetting.value = true
        viewModelScope.launch {
            try {
                inventory.forget(key)
                if (selected.value == key) select(null)
                messages.send("Network history deleted")
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { messages.send("Could not delete this network.") }
            finally { forgetting.value = false }
        }
    }
    internal fun resetWrite() { if (write.value.status != WriteStatus.BUSY) write.value = WriteResult() }

    private fun commit(operation: suspend () -> WriteResult) {
        if (write.value.status == WriteStatus.BUSY) return
        write.value = WriteResult(WriteStatus.BUSY)
        viewModelScope.launch {
            write.value = try {
                operation()
            } catch (e: CancellationException) { throw e }
            catch (e: IllegalArgumentException) { WriteResult(validation = e.message ?: "Check the list.") }
            catch (_: Exception) { WriteResult(WriteStatus.ERROR) }
        }
    }

    internal fun persist(gateway: String, subnet: String, text: String, expected: Long) = commit {
        val key = withContext(Dispatchers.Default) {
            val local = try { localAddress(gateway) } catch (_: LinkageError) { gateway }
            NetworkKey.of(local.orEmpty(), subnet)
        }
        val devices = withContext(Dispatchers.Default) { parseInventory(key, text) }
        val addresses = devices.mapNotNull { it.mac?.let(MacAddress::parse) }.distinct()
        val lookup = if (addresses.none { it.kind == MacKind.GLOBAL }) null else withContext(Dispatchers.IO) {
            OfflineOuiLookup(getApplication()).use { it.lookup(addresses) }
        }
        val prior = if (expected == 0L) emptyMap() else inventory.report(expected)?.takeIf { it.key == key }
            ?.present.orEmpty().associateBy { it.device.address }
        val enriched = devices.map { row ->
            val match = row.mac?.let { lookup?.vendors?.get(MacAddress.parse(it)) as? Vendor.Match }
            val previous = prior[row.address]?.device?.takeIf { it.mac == row.mac }
            row.copy(vendor = match?.name?.take(256) ?: previous?.vendor,
                ports = previous?.ports.orEmpty(), rttMs = previous?.rttMs)
        }
        inventory.record(key, enriched, System.currentTimeMillis(), expected)
        select(key)
        WriteResult(WriteStatus.DONE, registryUnavailable = lookup?.available == false)
    }

    internal fun erase() = commit { inventory.clear(); select(null); WriteResult(WriteStatus.DONE) }
    override fun onCleared() { database.close() }
}
