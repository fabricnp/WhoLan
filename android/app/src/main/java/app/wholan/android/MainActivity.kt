package app.wholan.android

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import app.wholan.android.core.LanPermissionGate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        setTheme(R.style.Theme_WhoLan)
        super.onCreate(savedInstanceState)
        val preferences = getSharedPreferences("appearance", MODE_PRIVATE)
        var mode by mutableStateOf(ThemeMode.saved(preferences.getString("theme", null)))
        setContent {
            val dark = mode.isDark(isSystemInDarkTheme())
            DisposableEffect(dark) {
                val clear = android.graphics.Color.TRANSPARENT
                val bars = if (dark) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
                enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
                onDispose { }
            }
            WhoLanTheme(dark) {
                WhoLanApp(::shouldShowRequestPermissionRationale, mode, { next ->
                    mode = next
                    preferences.edit().putString("theme", next.name).apply()
                })
            }
        }
    }
}

internal enum class Page(val title: String, val icon: Int) {
    RADAR("Radar", R.drawable.ic_radar), CAMERAS("Cameras", R.drawable.ic_camera),
    PRIVACY("Privacy", R.drawable.ic_shield_lock)
}

@Composable
private fun WhoLanApp(canRequestAgain: (String) -> Boolean, mode: ThemeMode,
    setMode: (ThemeMode) -> Unit, model: RadarModel = viewModel()) {
    val context = LocalContext.current
    val state by model.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val notices = remember { SnackbarHostState() }
    fun notify(message: String) {
        notices.currentSnackbarData?.dismiss()
        scope.launch { notices.showSnackbar(message) }
    }
    var page by rememberSaveable { mutableStateOf(Page.RADAR) }
    var address by rememberSaveable { mutableStateOf<String?>(null) }
    val draft = model.editing.value
    val editing = draft != null
    var historyId by rememberSaveable { mutableLongStateOf(0L) }
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf<Change?>(null) }
    val radar = rememberLazyListState()
    val cameras = rememberLazyListState()
    val privacy = rememberLazyListState()
    val detail = state.entries.find { it.device.address == address }
    var lan by remember { mutableStateOf(LanInterface(null,null,null,null)) }
    var permitted by remember { mutableStateOf(true) }
    var denied by rememberSaveable { mutableStateOf(false) }
    var refreshJob by remember { mutableStateOf<Job?>(null) }
    val export = rememberExporter(model, ::notify)
    val exportMessage by model.exportResult.collectAsStateWithLifecycle()
    LaunchedEffect(exportMessage) {
        exportMessage?.let { notify(it); model.exportResult.value = null }
    }
    fun launchExport(format: ReportFormat) = export(state.active?.revisionId ?: 0L, format)
    fun edit(newList: Boolean) {
        model.resetWrite()
        model.editing.value = InventoryDraft(state, lan, newList)
    }
    val history = state.lists.find { it.revisionId == historyId }
    LaunchedEffect(historyId, state.loading, state.lists) {
        if (!state.loading && historyId != 0L && history == null) {
            historyId = 0L
            notify("The saved list changed. Reopen history to view it.")
        }
    }
    fun refresh(announce: Boolean = false): List<String> {
        val access = LanPermissionGate.evaluate(context)
        permitted = access.canScanLan
        if (permitted) denied = false
        refreshJob?.cancel()
        refreshJob = scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { InterfaceResolver.resolve(context.applicationContext) }
            }
            lan = result.getOrNull() ?: LanInterface(null, null, null, null)
            if (announce) notify(if (result.isSuccess) "Network status updated" else "Network status unavailable. Try again.")
        }
        return access.missingRequiredScanPermissions
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        refresh()
        model.refreshRuntimeStatus()
    }
    val permissions = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        refresh()
        denied = !permitted
        if (permitted) model.startScan()
    }
    fun settings() {
        val intent = if (!permitted) Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
            else Intent(Settings.ACTION_WIFI_SETTINGS)
        runCatching { context.startActivity(intent) }.onFailure { notify("Settings unavailable. Open Settings on this device.") }
    }
    fun scan() {
        if (state.scan.running) { model.cancelScan(); return }
        val missing = refresh()
        when {
            missing.isEmpty() -> model.startScan()
            denied && missing.none(canRequestAgain) -> settings()
            else -> permissions.launch(missing.toTypedArray())
        }
    }
    fun navigate(next: Page) {
        address = null
        page = next
    }
    fun resetSearch() { query = ""; filter = null; model.selectSavedFilter(null) }
    BackHandler(!editing && history == null && (address != null || page != Page.RADAR)) {
        if (address != null) address = null else navigate(Page.RADAR)
    }
    LaunchedEffect(state.loading, state.scan.running, detail, address) {
        if (!state.loading && !state.scan.running && address != null && detail == null) {
            address = null
            notify("This device is no longer in the list.")
        }
    }
    Surface(Modifier.fillMaxSize()) {
        BoxWithConstraints(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
            val largeText = LocalDensity.current.fontScale > 1.35f
            val rail = maxWidth >= 600.dp && maxHeight >= 360.dp
            val dual = maxWidth >= (if (largeText) 1040.dp else 840.dp) && page != Page.PRIVACY
            val showNav = !editing && history == null && (address == null || dual)
            val select: (Page) -> Unit = { navigate(it) }
            if (draft != null) {
                InventoryEditor(draft, model, onClose = model::closeEditor, onSaved = {
                    model.closeEditor(); resetSearch(); navigate(Page.RADAR); notify("Inventory saved")
                })
            } else if (history != null) {
                HistoryPage(model, history, { historyId = 0L }, export)
            } else Column(Modifier.fillMaxSize()) {
                Row(Modifier.weight(1f).fillMaxWidth()) {
                    if (rail && showNav) {
                        AppNavigation(page, true, select)
                        VerticalDivider()
                    }
                    if (address == null || dual) Box(Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                        Box(Modifier.widthIn(max = 760.dp).fillMaxSize()) {
                            when (page) {
                                Page.RADAR -> RadarPage(state, radar, lan, permitted, denied, address,
                                    query, filter, { query = it.take(256) }, { filter = it }, { resetSearch() },
                                    model::selectSavedFilter,
                                    { name ->
                                        val st = filter?.let { Presence.valueOf(it.name) }
                                        model.saveFilterTemplate(name, query, null, st)
                                    },
                                    model::deleteFilterTemplate,
                                    ::launchExport,
                                    { scan() }, { settings() }, { edit(false) }, { edit(true) },
                                    { historyId = it }, { address = it },
                                    { address = null; model.select(it); resetSearch() }, model::reload)
                                Page.CAMERAS -> CamerasPage(state, cameras, address, { address = it }, { navigate(Page.RADAR) }, model::reload)
                                Page.PRIVACY -> PrivacyPage(state, privacy, lan, permitted, model, mode, setMode,
                                    { settings() }, { refresh(announce = true) }, ::launchExport)
                            }
                        }
                    }
                    if (dual) VerticalDivider()
                    if (dual || address != null) Box(Modifier.weight(if (dual) .87f else 1f).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                        if (address != null) key(state.active?.key(), address) {
                            val activeKey = state.active?.key()
                            val annotation = state.annotations[DeviceAnnotationStore.storageKey(activeKey, address.orEmpty())]
                                ?: DeviceAnnotation()
                            DevicePage(
                                entry = detail,
                                gateway = state.active?.gateway ?: state.scan.gateway ?: lan.gateway,
                                subnet = state.active?.subnet?.ifBlank { state.scan.subnet } ?: state.scan.subnet.ifBlank { lan.cidr.orEmpty() },
                                annotation = annotation,
                                onSaveAnnotation = { note, custom -> model.saveAnnotation(address!!, note, custom) },
                                onNotify = ::notify,
                                onBack = { address = null },
                            )
                        }
                        else NetworkSummary(state, lan, page)
                    }
                }
                if (!rail && showNav) {
                    HorizontalDivider()
                    AppNavigation(page, false, select)
                }
            }
            SnackbarHost(notices, Modifier.align(Alignment.BottomCenter).padding(bottom = if (!rail && showNav) 84.dp else 8.dp))
        }
    }
}
