package app.wholan.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.wholan_core.DnsDiagnostic
import uniffi.wholan_core.GatewayHealth
import uniffi.wholan_core.GuardAuditEntry
import uniffi.wholan_core.coreVersion
import uniffi.wholan_core.checkGatewayHealth
import uniffi.wholan_core.checkLocalDns
import uniffi.wholan_core.recentGuardEvents
import app.wholan.android.core.InterfaceResolver as LanResolver
import uniffi.wholan_core.ScanCallback
import uniffi.wholan_core.ScanDelta
import app.wholan.android.core.LanReconCoordinator
import app.wholan.android.core.LanScanLaunchResult
import app.wholan.android.core.OfflineOuiLookup
import app.wholan.android.core.ShizukuAvailability
import app.wholan.android.core.ShizukuBridge

data class Device(val address: String, val label: String, val camera: Boolean, val mac: String? = null) {
    fun line() = address + " " + (mac?.let { "$it " } ?: "") + (if (camera) "*" else "") + label
}

enum class Change { NEW, KNOWN, GONE }
internal fun localAddress(value: String) = value.trim().takeIf { ip ->
    ip.all { it == '.' || it in '0'..'9' } && LanResolver.isUsableLocalIpv4(ip)
}
data class Entry(val device: Device, val change: Change, val live: uniffi.wholan_core.FusedDevice? = null) {
    internal val appearance = device.appearance(live?.category, live?.displayName)
}

internal fun records(text: String): List<Device> = text.lineSequence().filter { it.isNotBlank() }.map { line ->
    val parts = line.trim().split(Regex("\\s+"), limit = 3)
    val address = parts.first()
    val mac = parts.getOrNull(1)?.let(OfflineOuiLookup::normalizeMac)
    val label = (if (mac != null) parts.getOrNull(2).orEmpty() else parts.drop(1).joinToString(" ")).trim()
    Device(address, label.removePrefix("*").trim(), label.startsWith('*'), mac)
}.toList()

private fun compare(snapshot: Snapshot): List<Entry> = snapshot.baselineChanges()
    .distinctBy { it.device.address }
    .map { row ->
        val device = row.device
        Entry(Device(device.address, device.label, device.camera, device.mac?.let(OfflineOuiLookup::normalizeMac)), Change.valueOf(row.status.name))
    }

data class LiveScanState(
    val running: Boolean = false,
    val progress: Int = 0,
    val blockedExternalCount: Long = 0,
    val devices: List<uniffi.wholan_core.FusedDevice> = emptyList(),
    val message: String? = null,
    val failed: Boolean = false,
    val stopping: Boolean = false,
    val gateway: String? = null,
    val subnet: String = "",
)

data class RadarUiState(
    val lists: List<Snapshot> = emptyList(),
    val active: Snapshot? = null,
    val entries: List<Entry> = emptyList(),
    val version: String = "…",
    val scan: LiveScanState = LiveScanState(),
    val storageError: Boolean = false,
    val loading: Boolean = true,
    val timeline: List<TimelineEvent> = emptyList(),
    val savedFilters: List<SavedFilter> = emptyList(),
    val activeSavedFilter: SavedFilter? = null,
    val storageSummary: StorageSummary? = null,
    val annotations: Map<String, DeviceAnnotation> = emptyMap(),
    val shizukuOptIn: Boolean = false,
    val shizukuStatus: ShizukuAvailability = ShizukuAvailability.SHIZUKU_UNAVAILABLE,
    val monitorInterval: MonitorInterval = MonitorInterval.OFF,
    val batteryUnrestricted: Boolean = false,
    val guardEvents: List<GuardAuditEntry> = emptyList(),
    val gatewayHealth: GatewayHealth? = null,
    val dnsDiagnostic: DnsDiagnostic? = null,
)

private data class Stored(
    val lists: List<Snapshot> = emptyList(),
    val timeline: List<TimelineEvent> = emptyList(),
    val filters: List<SavedFilter> = emptyList(),
    val summary: StorageSummary? = null,
    val failed: Boolean = false,
    val loading: Boolean = true,
)

private data class ExtrasState(
    val activeSavedFilter: SavedFilter? = null,
    val annotations: Map<String, DeviceAnnotation> = emptyMap(),
    val shizukuOptIn: Boolean = false,
    val shizukuStatus: ShizukuAvailability = ShizukuAvailability.SHIZUKU_UNAVAILABLE,
    val monitorInterval: MonitorInterval = MonitorInterval.OFF,
    val batteryUnrestricted: Boolean = false,
    val guardEvents: List<GuardAuditEntry> = emptyList(),
    val gatewayHealth: GatewayHealth? = null,
    val dnsDiagnostic: DnsDiagnostic? = null,
)

internal fun RadarUiState.draft(): String {
    if (scan.progress != 100) return active?.latest.orEmpty()
    // Keep missing saved devices and never interpret a network-supplied newline as another record.
    val lineBreaks = Regex("[\\r\\n]+")
    return entries.joinToString("\n") { entry ->
        val device = entry.device
        device.copy(label = device.label.replace(lineBreaks, " ").trim()).line()
    }
}

internal fun entriesFor(active: Snapshot?, live: LiveScanState): List<Entry> {
    if (!live.running && live.progress < 100) return active?.let(::compare).orEmpty()
    val baseline = active?.takeIf { it.gateway == live.gateway && it.subnet == live.subnet }
        ?.let { records(it.latest).associateBy(Device::address) }.orEmpty()
    val devices = live.devices.distinctBy { it.ip }
    val found = devices.map { item ->
        val saved = baseline[item.ip]
        val camera = saved?.camera == true || item.category.name.contains("CAMERA", true) || item.cameraEvidence.isNotEmpty()
        val device = Device(item.ip, saved?.label ?: item.displayName.ifBlank { item.ip }, camera, item.mac ?: saved?.mac)
        Entry(device, if (saved == null) Change.NEW else Change.KNOWN, item)
    }
    if (live.running) return found
    val seen = devices.mapTo(HashSet()) { it.ip }
    return found + baseline.values.filter { it.address !in seen }.map { Entry(it, Change.GONE) }
}

internal enum class WriteStatus { IDLE, BUSY, DONE, ERROR }
internal data class WriteResult(val status: WriteStatus = WriteStatus.IDLE, val validation: String? = null)

class RadarModel(app: Application) : AndroidViewModel(app) {
    private val database = WholanDatabase.open(app)
    internal val inventory = database.inventory()
    private val annotationStore = DeviceAnnotationStore(app)
    private val shizukuBridge = ShizukuBridge()
    private val selected = MutableStateFlow<NetworkKey?>(null)
    private val version = MutableStateFlow("…")
    private val scan = MutableStateFlow(LiveScanState())
    private val coordinator = LanReconCoordinator(shizukuBridge)
    private val stored = MutableStateFlow(Stored())
    private val extras = MutableStateFlow(
        ExtrasState(
            annotations = annotationStore.loadAll(),
            shizukuOptIn = BackgroundMonitor.savedShizukuOptIn(app),
            monitorInterval = BackgroundMonitor.savedInterval(app),
            batteryUnrestricted = BackgroundMonitor.isIgnoringBatteryOptimizations(app),
        )
    )
    private var observation: Job? = null
    private var timelineJob: Job? = null
    private var filtersJob: Job? = null
    private var summaryJob: Job? = null

    val state = combine(stored, selected, version, scan, extras) { data, gateway, core, live, extra ->
        val active = if (live.running || live.progress == 100) data.lists.find { it.gateway == live.gateway && it.subnet == live.subnet }
            else data.lists.find { it.gateway == gateway?.gateway && it.subnet == gateway.subnet } ?: data.lists.firstOrNull()
        RadarUiState(
            lists = data.lists,
            active = active,
            entries = entriesFor(active, live),
            version = core,
            scan = live,
            storageError = data.failed,
            loading = data.loading,
            timeline = data.timeline,
            savedFilters = data.filters,
            activeSavedFilter = extra.activeSavedFilter,
            storageSummary = data.summary,
            annotations = extra.annotations,
            shizukuOptIn = extra.shizukuOptIn,
            shizukuStatus = extra.shizukuStatus,
            monitorInterval = extra.monitorInterval,
            batteryUnrestricted = extra.batteryUnrestricted,
            guardEvents = extra.guardEvents,
            gatewayHealth = extra.gatewayHealth,
            dnsDiagnostic = extra.dnsDiagnostic,
        )
    }.flowOn(Dispatchers.Default).conflate().stateIn(viewModelScope, SharingStarted.Eagerly, RadarUiState())

    init {
        reload()
        refreshRuntimeStatus()
    }

    fun reload() {
        observation?.cancel()
        timelineJob?.cancel()
        filtersJob?.cancel()
        summaryJob?.cancel()
        stored.update { it.copy(failed = false, loading = true) }
        observation = viewModelScope.launch {
            try {
                inventory.observe().collect { lists ->
                    stored.update { it.copy(lists = lists, failed = false, loading = false) }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { stored.update { it.copy(failed = true, loading = false) } }
        }
        timelineJob = viewModelScope.launch {
            runCatching {
                inventory.timeline(pageSize = 60).collect { events ->
                    stored.update { it.copy(timeline = events) }
                }
            }
        }
        filtersJob = viewModelScope.launch {
            runCatching {
                inventory.filters().collect { filters ->
                    stored.update { it.copy(filters = filters) }
                }
            }
        }
        summaryJob = viewModelScope.launch {
            runCatching {
                inventory.storageSummary().collect { sum ->
                    stored.update { it.copy(summary = sum) }
                }
            }
        }
        viewModelScope.launch(Dispatchers.Default) {
            version.value = runCatching { coreVersion() }.getOrDefault("Unavailable")
            refreshGuardEvents()
        }
    }

    fun refreshRuntimeStatus() {
        val app = getApplication<Application>()
        val optedIn = BackgroundMonitor.savedShizukuOptIn(app)
        val battery = BackgroundMonitor.isIgnoringBatteryOptimizations(app)
        viewModelScope.launch(Dispatchers.IO) {
            val shizuku = shizukuBridge.checkAvailability(optedIn)
            extras.update {
                it.copy(
                    shizukuOptIn = optedIn,
                    shizukuStatus = shizuku,
                    batteryUnrestricted = battery,
                )
            }
            refreshGuardEvents()
        }
    }

    fun setShizukuOptIn(enabled: Boolean) {
        val app = getApplication<Application>()
        BackgroundMonitor.setShizukuOptIn(app, enabled)
        if (enabled) {
            shizukuBridge.requestPermission()
        }
        refreshRuntimeStatus()
    }

    fun requestShizukuPermission() {
        shizukuBridge.requestPermission()
        refreshRuntimeStatus()
    }

    fun setMonitorInterval(interval: MonitorInterval): Boolean {
        val app = getApplication<Application>()
        val scheduled = BackgroundMonitor.setInterval(app, interval)
        extras.update {
            it.copy(
                monitorInterval = BackgroundMonitor.savedInterval(app),
                batteryUnrestricted = BackgroundMonitor.isIgnoringBatteryOptimizations(app),
            )
        }
        return scheduled
    }

    fun refreshGuardEvents() {
        val events = runCatching { recentGuardEvents() }.getOrDefault(emptyList())
        extras.update { it.copy(guardEvents = events) }
    }

    fun runGatewayDiagnostics(gatewayIp: String, queryName: String = "router.local") {
        viewModelScope.launch(Dispatchers.IO) {
            val gw = runCatching { checkGatewayHealth(gatewayIp) }.getOrNull()
            val dns = runCatching { checkLocalDns(gatewayIp, queryName) }.getOrNull()
            val events = runCatching { recentGuardEvents() }.getOrDefault(emptyList())
            extras.update { it.copy(gatewayHealth = gw, dnsDiagnostic = dns, guardEvents = events) }
        }
    }

    internal fun saveAnnotation(address: String, note: String, customAppearance: DeviceAppearance?) {
        val key = state.value.active?.key()
            ?: state.value.scan.gateway?.let { NetworkKey.of(it, state.value.scan.subnet) }
            ?: return
        annotationStore.save(key, address, note, customAppearance)
        extras.update { it.copy(annotations = annotationStore.loadAll()) }
    }

    internal fun selectSavedFilter(filter: SavedFilter?) {
        extras.update { it.copy(activeSavedFilter = filter) }
    }

    internal fun saveFilterTemplate(name: String, search: String, cameraOnly: Boolean?, status: Presence?) {
        val trimmed = name.trim().take(100)
        if (trimmed.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val filter = SavedFilter(
                    name = trimmed,
                    search = search.trim().take(256),
                    camera = cameraOnly,
                    status = status,
                )
                inventory.saveFilter(filter)
                extras.update { it.copy(activeSavedFilter = filter) }
            }
        }
    }

    internal fun deleteFilterTemplate(name: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                inventory.deleteFilter(name)
                extras.update { cur ->
                    if (cur.activeSavedFilter?.name == name) cur.copy(activeSavedFilter = null) else cur
                }
            }
        }
    }

    internal val exporting = MutableStateFlow(false)
    internal val exportResult = MutableStateFlow<String?>(null)

    internal fun export(revision: Long, format: ReportFormat, uri: Uri) {
        if (!exporting.compareAndSet(false, true)) return
        viewModelScope.launch {
            try {
                val resolver = getApplication<Application>().contentResolver
                val success = if (revision > 0L) {
                    val report = withContext(Dispatchers.IO) { inventory.report(revision) }
                    report?.writeDocument(resolver, uri, format, includeMac = false) != null
                } else exportCurrentReport(resolver, uri, format, includeMac = false)
                exportResult.value = if (success) "Report exported (" + format.extension + ")" else "Report unavailable."
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { exportResult.value = "Could not export report. Try another folder." }
            finally { exporting.value = false }
        }
    }

    private suspend fun exportCurrentReport(resolver: ContentResolver, uri: Uri, format: ReportFormat, includeMac: Boolean): Boolean {
        val active = state.value.active
        val report = withContext(Dispatchers.IO) {
            val fromDb = active?.revisionId?.takeIf { it > 0 }?.let { inventory.report(it) }
            fromDb ?: run {
                val gw = state.value.scan.gateway ?: active?.gateway ?: return@run null
                val sub = state.value.scan.subnet.ifBlank { active?.subnet.orEmpty() }
                val key = runCatching { NetworkKey.of(gw, sub) }.getOrNull() ?: return@run null
                val rows = state.value.entries.map { entry ->
                    DeviceChange(
                        device = InventoryDevice(
                            address = entry.device.address,
                            label = entry.device.label,
                            camera = entry.device.camera,
                            mac = entry.device.mac,
                            vendor = entry.live?.brand,
                            ports = entry.live?.openPorts?.map { it.toInt() }.orEmpty(),
                            rttMs = entry.live?.rttMs?.toInt(),
                        ),
                        status = Presence.valueOf(entry.change.name),
                        event = null,
                        previousIp = null,
                        lastSeenAt = System.currentTimeMillis(),
                    )
                }
                InventoryReport(key, 0L, System.currentTimeMillis(), rows)
            }
        } ?: return false
        return runCatching {
            report.writeDocument(resolver, uri, format, includeMac)
            true
        }.getOrDefault(false)
    }

    fun select(gateway: String) {
        select(state.value.lists.firstOrNull { it.gateway == gateway }?.key() ?: NetworkKey.of(gateway))
    }

    fun select(key: NetworkKey) {
        selected.value = key
        if (!scan.value.running) scan.value = LiveScanState()
    }

    fun startScan() {
        if (scan.value.running) return
        val previous = scan.value
        scan.value = LiveScanState(running = true)
        viewModelScope.launch {
            val context = getApplication<Application>()
            val result = try {
                withContext(Dispatchers.IO) {
                    if (scan.value.stopping) return@withContext LanScanLaunchResult.Failed("Cancelled")
                    val optInShizuku = BackgroundMonitor.savedShizukuOptIn(context)
                    OfflineOuiLookup(context).use { oui ->
                        coordinator.scanActiveLan(context, oui, userOptedInShizuku = optInShizuku, object : ScanCallback {
                            override fun onScanDelta(delta: ScanDelta) {
                                scan.update { current ->
                                    if (!current.running || current.stopping) current else current.copy(
                                        progress = delta.progressPercent.toInt().coerceIn(0, 100),
                                        blockedExternalCount = delta.blockedExternalCount.toLong(),
                                        devices = (delta.devices + current.devices).distinctBy { it.ip },
                                    )
                                }
                            }
                        })
                    }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { LanScanLaunchResult.Failed("Scan unavailable") }
            catch (_: LinkageError) { LanScanLaunchResult.Failed("Core unavailable") }
            // Keep the last usable result until the native call acknowledges cancellation.
            fun failure(reason: String) = previous.copy(failed = true, message = reason)
            scan.value = if (scan.value.stopping) previous.copy(failed = false, message = "Scan cancelled")
            else when (result) {
                is LanScanLaunchResult.Completed -> {
                    val gw = result.activeInterface.gatewayIp
                    val sub = result.activeInterface.networkCidr
                    val finalDevices = scan.value.devices
                    if (gw != null && finalDevices.isNotEmpty()) {
                        withContext(Dispatchers.IO) {
                            runCatching {
                                val key = NetworkKey.of(gw, sub)
                                val prior = state.value.lists.firstOrNull { it.gateway == key.gateway && it.subnet == key.subnet }
                                val saved = prior?.let { parseInventory(key, it.latest).associateBy(InventoryDevice::address) }.orEmpty()
                                val selfIp = result.activeInterface.hostIp
                                val selfLabel = listOf(android.os.Build.MANUFACTURER, android.os.Build.MODEL)
                                    .map { it.trim() }.filter { it.isNotEmpty() }.distinct().joinToString(" ")
                                    .ifEmpty { "This device" }
                                val rows = finalDevices.distinctBy { it.ip }.map { item ->
                                    val existing = saved[item.ip]
                                    val camera = existing?.camera == true ||
                                        item.category.name.contains("CAMERA", true) ||
                                        item.cameraEvidence.isNotEmpty()
                                    val savedLabel = existing?.label?.takeUnless { it == item.ip }
                                    val resolvedLabel = savedLabel ?: when {
                                        item.ip == selfIp && (item.displayName.isBlank() || item.displayName == item.ip) ->
                                            "$selfLabel (This phone)"
                                        else -> item.displayName.ifBlank { item.ip }
                                    }
                                    val resolvedVendor = item.brand ?: existing?.vendor ?: if (item.ip == selfIp) android.os.Build.MANUFACTURER else null
                                    InventoryDevice(
                                        address = item.ip,
                                        label = resolvedLabel,
                                        camera = camera,
                                        mac = item.mac ?: existing?.mac,
                                        vendor = resolvedVendor,
                                        ports = item.openPorts.map { it.toInt() },
                                        rttMs = item.rttMs?.toInt(),
                                    )
                                }
                                if (rows.isNotEmpty()) {
                                    inventory.record(key, rows, System.currentTimeMillis())
                                    selected.value = key
                                }
                            }
                        }
                    }
                    refreshGuardEvents()
                    scan.value.copy(running = false, progress = 100,
                        gateway = gw, subnet = sub, message = "Scan complete")
                }
                is LanScanLaunchResult.MissingPermission -> failure("Nearby devices access is required.")
                LanScanLaunchResult.NoActiveLanInterface -> failure("Connect to Wi-Fi or Ethernet and try again.")
                is LanScanLaunchResult.Failed -> failure("Scan failed. Check the connection and try again.")
            }
        }
    }

    fun cancelScan() {
        if (!scan.value.running || scan.value.stopping) return
        scan.update { it.copy(stopping = true) }
        coordinator.cancelActiveScan()
    }

    internal val write = MutableStateFlow(WriteResult())
    internal val editing = mutableStateOf<InventoryDraft?>(null)
    private var importJob: Job? = null

    internal fun importFile(draft: InventoryDraft, uri: Uri) {
        if (editing.value !== draft || draft.importing) return
        importJob = viewModelScope.launch { draft.load(getApplication<Application>().contentResolver, uri) }
    }

    internal fun closeEditor() {
        importJob?.cancel()
        editing.value = null
    }

    internal fun resetWrite() {
        if (write.value.status != WriteStatus.BUSY) write.value = WriteResult()
    }

    // The model owns pending writes so rotation cannot interrupt a commit or run it twice.
    internal fun persist(draft: InventoryDraft) = commit {
        try {
            val key = NetworkKey.of(draft.gateway, draft.subnet)
            inventory.saveText(key, draft.text, expectedRevisionId = draft.revision)
            select(key)
            null
        } catch (e: IllegalArgumentException) {
            e.message ?: "Check the device list."
        }
    }
    internal fun erase() = commit { clearInventory(); null }

    private fun commit(operation: suspend () -> String?) {
        if (write.value.status == WriteStatus.BUSY) return
        write.value = WriteResult(WriteStatus.BUSY)
        viewModelScope.launch {
            write.value = try {
                val error = operation()
                if (error == null) WriteResult(WriteStatus.DONE) else WriteResult(validation = error)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { WriteResult(WriteStatus.ERROR) }
            catch (_: LinkageError) { WriteResult(WriteStatus.ERROR) }
        }
    }

    private suspend fun clearInventory() {
        inventory.clear()
        annotationStore.clearAll()
        selected.value = null
        extras.update { it.copy(activeSavedFilter = null, annotations = emptyMap()) }
        if (!scan.value.running) scan.value = LiveScanState()
    }

    override fun onCleared() { cancelScan(); database.close() }
}
