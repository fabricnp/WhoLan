package app.wholan.android

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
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
import androidx.core.content.edit
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // Leave the launch artwork on the system starting window only.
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
                WhoLanApp(mode, { next ->
                    mode = next
                    preferences.edit { putString("theme", next.name) }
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
private fun WhoLanApp(mode: ThemeMode,
    setMode: (ThemeMode) -> Unit, model: RadarModel = viewModel()) {
    val context = LocalContext.current
    val state by model.state.collectAsStateWithLifecycle()
    val forgetting by model.forgetting.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val notices = remember { SnackbarHostState() }
    fun notify(message: String) {
        notices.currentSnackbarData?.dismiss()
        scope.launch { notices.showSnackbar(message) }
    }
    var page by rememberSaveable { mutableStateOf(Page.RADAR) }
    var address by rememberSaveable { mutableStateOf<String?>(null) }
    val draft = model.draft.value
    val editing = draft != null
    val export = rememberExporter(model, ::notify)
    LaunchedEffect(model) { model.notices.collect { notify(it) } }
    var history by rememberSaveable { mutableStateOf(false) }
    fun edit(new: Boolean) {
        model.resetWrite()
        model.draft.value = Draft(if (new) null else state.active)
    }
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf<Change?>(null) }
    val radar = rememberLazyListState()
    val cameras = rememberLazyListState()
    val privacy = rememberLazyListState()
    val detail = state.entries.find { it.device.address == address }
    var lan by remember { mutableStateOf(LanInterface(null,null,null,null)) }
    var refreshJob by remember { mutableStateOf<Job?>(null) }
    fun refresh(announce: Boolean = false) {
        model.refreshPrivacy()
        refreshJob?.cancel()
        refreshJob = scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { InterfaceResolver.resolve(context.applicationContext) }
            }
            lan = result.getOrNull() ?: LanInterface(null, null, null, null)
            if (announce) notify(if (result.isSuccess) "Network status updated" else "Network status unavailable. Try again.")
        }
    }
    val owner = LocalLifecycleOwner.current
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { model.refreshPrivacy() }
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            networkChanges(context).catch { emit(Unit) }.collect { refresh() }
        }
    }
    fun settings() {
        runCatching { context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) }
            .onFailure { notify("Open Wi-Fi settings on this device.") }
    }
    fun navigate(next: Page) {
        address = null
        page = next
    }
    fun resetSearch() { query = ""; filter = null }
    BackHandler(!editing && (history || address != null || page != Page.RADAR)) {
        if (history) history = false else if (address != null) address = null else navigate(Page.RADAR)
    }
    LaunchedEffect(state.loading, detail, address) {
        if (!state.loading && address != null && detail == null) {
            address = null
            notify("This device is no longer in the list.")
        }
    }
    Surface(Modifier.fillMaxSize()) {
        BoxWithConstraints(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
            val largeText = LocalDensity.current.fontScale > 1.35f
            val rail = maxWidth >= 600.dp && maxHeight >= 360.dp
            val dual = maxWidth >= (if (largeText) 1040.dp else 840.dp) && page != Page.PRIVACY
            val showNav = !history && !editing && (address == null || dual)
            val select: (Page) -> Unit = { navigate(it) }
            if (forgetting || (history && state.loading)) {
                CircularProgressIndicator(Modifier.align(Alignment.Center))
            } else if (history && state.active != null) {
                HistoryPage(model, state.active!!, { history = false }, export)
            } else if (history) {
                LaunchedEffect(Unit) { history = false }
            } else if (draft != null) {
                InventoryEditor(draft, lan, model, onClose = { model.draft.value = null }, onSaved = { unavailable ->
                    model.draft.value = null
                    resetSearch()
                    navigate(Page.RADAR)
                    notify(if (unavailable) "Inventory saved. Manufacturer registry unavailable." else "Inventory saved")
                })
            } else Column(Modifier.fillMaxSize()) {
                Row(Modifier.weight(1f).fillMaxWidth()) {
                    if (rail && showNav) {
                        AppNavigation(page, true, select)
                        VerticalDivider()
                    }
                    if (address == null || dual) Box(Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                        Box(Modifier.widthIn(max = 760.dp).fillMaxSize()) {
                            when (page) {
                                Page.RADAR -> RadarPage(state, radar, lan, address,
                                    query, filter, { query = it.take(256) }, { filter = it }, { resetSearch() },
                                    { edit(true) }, { edit(false) }, { address = null; history = true }, { address = it },
                                    { address = null; model.select(it); resetSearch() }, model::reload)
                                Page.CAMERAS -> CamerasPage(state, cameras, address, { address = it }, { navigate(Page.RADAR) }, model::reload)
                                Page.PRIVACY -> PrivacyPage(state, privacy, lan, model, mode, setMode,
                                    { settings() }, { refresh(announce = true) })
                            }
                        }
                    }
                    if (dual) VerticalDivider()
                    if (dual || address != null) Box(Modifier.weight(if (dual) .87f else 1f).fillMaxHeight(), contentAlignment = Alignment.TopCenter) {
                        if (address != null) key(address) { DevicePage(detail, onBack = { address = null }) }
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
