package app.wholan.android

import android.database.ContentObserver
import android.graphics.drawable.Animatable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.ImageView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.LifecycleStartEffect
import java.text.DateFormat
import java.util.Date

internal fun List<Entry>.matching(
    query: String,
    filter: Change?,
    savedFilter: SavedFilter? = null,
    activeKey: NetworkKey? = null,
    annotations: Map<String, DeviceAnnotation> = emptyMap(),
): List<Entry> {
    val term = query.trim()
    val criteria = savedFilter?.copy(search = "")
    return filter { entry ->
        val matchesChange = filter == null || entry.change == filter
        val icon = annotations[DeviceAnnotationStore.storageKey(activeKey, entry.device.address)]?.customAppearance
        fun matchesText(value: String) = value.isBlank() || with(entry) {
            listOfNotNull(device.address, device.label, device.mac, (icon ?: appearance).title, live?.brand, live?.category?.name)
                .any { it.contains(value.trim(), ignoreCase = true) }
        }
        val matchesTerm = matchesText(term) && matchesText(savedFilter?.search.orEmpty())
        val matchesSaved = criteria == null || activeKey == null || run {
            val inv = InventoryDevice(
                address = entry.device.address,
                label = entry.device.label,
                camera = entry.device.camera,
                mac = entry.device.mac,
                vendor = entry.live?.brand,
                ports = entry.live?.openPorts?.map { it.toInt() }.orEmpty(),
                rttMs = entry.live?.rttMs?.toInt(),
            )
            criteria.matches(activeKey, DeviceChange(inv, Presence.valueOf(entry.change.name), null, null, 0L))
        }
        matchesChange && matchesTerm && matchesSaved
    }
}

internal val Change.title get() = when (this) {
    Change.NEW -> "New"
    Change.KNOWN -> "Known"
    Change.GONE -> "Missing"
}

internal fun LiveScanState.sweepResource(visible: Boolean, scale: Float): Int? = when {
    !visible || scale <= 0f -> null
    running && !stopping -> R.drawable.wholan_scanning
    else -> R.drawable.wholan_idle
}

@Composable
private fun RadarImage(scan: LiveScanState, modifier: Modifier) {
    val resolver = LocalContext.current.contentResolver
    var visible by remember { mutableStateOf(false) }
    var scale by remember { mutableFloatStateOf(0f) }
    // A visible multi-window activity can be paused without being stopped.
    LifecycleStartEffect(resolver) {
        val setting = Settings.Global.ANIMATOR_DURATION_SCALE
        fun readScale() { scale = Settings.Global.getFloat(resolver, setting, 1f) }
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) = readScale()
        }
        resolver.registerContentObserver(Settings.Global.getUriFor(setting), false, observer)
        readScale()
        visible = true
        onStopOrDispose {
            visible = false
            resolver.unregisterContentObserver(observer)
        }
    }
    val resource = scan.sweepResource(visible, scale)
    if (resource == null) {
        Image(painterResource(R.drawable.wholan_radar), null, modifier)
        return
    }
    key(resource) {
        AndroidView(factory = { context ->
            object : ImageView(context) {
                init { setImageResource(resource) }

                override fun onVisibilityAggregated(isVisible: Boolean) {
                    super.onVisibilityAggregated(isVisible)
                    val sweep = drawable as? Animatable ?: return
                    if (!isVisible) sweep.stop() else if (!sweep.isRunning) sweep.start()
                }
            }
        }, modifier = modifier, onReset = null, onRelease = { (it.drawable as? Animatable)?.stop() })
    }
}

@Composable
internal fun RadarPage(state: RadarUiState, list: LazyListState, lan: LanInterface,
    permitted: Boolean, denied: Boolean, address: String?, query: String,
    filter: Change?, onQuery: (String) -> Unit, onFilter: (Change?) -> Unit, resetSearch: () -> Unit,
    onSelectSavedFilter: (SavedFilter?) -> Unit, onSaveFilter: (String) -> Unit, onDeleteFilter: (String) -> Unit,
    onExportReport: (ReportFormat) -> Unit,
    onScan: () -> Unit, settings: () -> Unit, edit: () -> Unit, add: () -> Unit,
    history: (Long) -> Unit, selectAddress: (String) -> Unit,
    selectGateway: (NetworkKey) -> Unit, reload: () -> Unit) {
    val scan = state.scan
    val activeKey = remember(state.active, scan.gateway, scan.subnet) {
        state.active?.key() ?: scan.gateway?.let { runCatching { NetworkKey.of(it, scan.subnet) }.getOrNull() }
    }
    val results = remember(state.entries, query, filter, state.activeSavedFilter, activeKey, state.annotations) {
        state.entries.matching(query, filter, state.activeSavedFilter, activeKey, state.annotations)
    }
    val searching = query.isNotEmpty() || filter != null || state.activeSavedFilter != null
    val scanned = scan.progress == 100 || scan.running
    val large = LocalDensity.current.fontScale > 1.35f
    var showSaveFilter by rememberSaveable { mutableStateOf(false) }
    var filterName by rememberSaveable { mutableStateOf("") }
    var deleteName by rememberSaveable { mutableStateOf<String?>(null) }
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = Ui.padding,
        verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        item("network") {
            @Composable fun brand() {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Image(painterResource(R.drawable.wholan_badge), contentDescription = null, modifier = Modifier.size(40.dp))
                    Heading("WhoLan")
                }
            }
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                // Give the name a full line in narrow panes and at accessibility font sizes.
                val compact = large || maxWidth < 310.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (compact) brand()
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                        Column(Modifier.weight(1f)) {
                            if (!compact) {
                                brand()
                                Spacer(Modifier.height(6.dp))
                            }
                            Text(if (lan.address == null) "No local network" else "Local network", style = type.titleMedium)
                            Note(lan.gateway?.let { "Gateway $it" } ?: lan.cidr ?: "Connect to Wi-Fi or Ethernet.")
                        }
                        RadarImage(scan, Modifier.size(if (compact) 64.dp else 100.dp))
                    }
                }
            }
        }
        item("scan") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (scan.running) {
                    Text("Scanning ${scan.progress}%  ·  ${state.entries.size} found", style = type.titleMedium)
                    LinearProgressIndicator(progress = { scan.progress / 100f }, modifier = Modifier.fillMaxWidth())
                } else if (denied) Problem("Nearby devices access was denied. Allow access to scan this network.")
                else if (!permitted) Note("Scanning requires Nearby devices access. Saved lists work without it.")
                if (!denied && scan.failed) Problem(scan.message ?: "Scan unavailable.")
                else if (!scan.failed && scan.message != null) Text(scan.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = type.titleMedium)
                val label = when {
                    scan.stopping -> "Stopping…"
                    scan.running -> "Cancel scan"
                    denied || scan.failed || lan.address == null -> "Retry"
                    !permitted -> "Allow access and scan"
                    scanned -> "Scan again"
                    else -> "Scan network"
                }
                Action(label, Modifier.fillMaxWidth(), primary = true, enabled = !scan.stopping, click = onScan)
                if (!scan.running && (denied || lan.address == null || scan.failed)) Link(if (permitted) "Wi-Fi settings" else "App settings", settings)
            }
        }
        item("inventory") {
            HorizontalDivider()
            Column(Modifier.padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(if (scanned) "Scan results" else "Saved devices", style = type.titleLarge)
                if (state.storageError) Problem("Saved lists could not be loaded.", reload)
                if (state.loading) Note("Loading saved lists…")
                if (!scanned) state.active?.let {
                    Note("${it.gateway}  ·  ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it.savedAt))}")
                    if (it.subnet.isNotBlank()) Note("Subnet ${it.subnet}")
                }
                if (scanned && scan.gateway != null) Note("Gateway ${scan.gateway}")
                if (!scan.running && !state.loading && !state.storageError) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (state.lists.size > 1 || (scanned && state.lists.isNotEmpty())) {
                            var open by remember { mutableStateOf(false) }
                            Box {
                                Link("Saved networks") { open = true }
                                DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                                    state.lists.forEach { saved ->
                                        DropdownMenuItem(text = { Column { Text(saved.gateway); Note(saved.subnet.ifBlank { "No subnet" }) } }, onClick = feedback {
                                            open = false; selectGateway(saved.key())
                                        })
                                    }
                                }
                            }
                        }
                        if (state.active != null || scanned || state.entries.isNotEmpty()) {
                            Link(if (scanned) "Review inventory" else "Edit inventory", edit)
                            val active = state.active
                            if (active != null) {
                                Link("History & export") { history(active.revisionId) }
                                Link("Add network", add)
                            } else {
                                Link("Export CSV") { onExportReport(ReportFormat.CSV) }
                                Link("Export JSON") { onExportReport(ReportFormat.JSON) }
                            }
                        }
                    }
                }
            }
        }
        if (state.entries.isNotEmpty() || searching) item("filters") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(query, onQuery, Modifier.fillMaxWidth(), label = { Text("Search devices") }, singleLine = true,
                    shape = Ui.shape, trailingIcon = if (query.isEmpty()) null else ({
                        IconButton(onClick = feedback { onQuery("") }) { Icon(painterResource(R.drawable.ic_clear), "Clear search") }
                    }))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    (listOf(null) + Change.entries).forEach { option ->
                        FilterChip(selected = filter == option, onClick = feedback { onFilter(option) },
                            label = { Text(option?.title ?: "All") }, modifier = Modifier.heightIn(min = Ui.touch))
                    }
                }
                if (state.savedFilters.isNotEmpty() || query.isNotBlank() || filter != null) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        state.savedFilters.forEach { saved ->
                            val selected = state.activeSavedFilter?.name == saved.name
                            FilterChip(
                                selected = selected,
                                onClick = feedback {
                                    resetSearch()
                                    if (!selected) onSelectSavedFilter(saved)
                                },
                                label = { Text(saved.name) },
                                modifier = Modifier.heightIn(min = Ui.touch),
                            )
                        }
                        if (query.isNotBlank() || filter != null) {
                            Link("Save filter") {
                                filterName = ""
                                showSaveFilter = true
                            }
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val total = countLabel(state.entries.size.toLong(), "device")
                    Note("${results.size} of $total", Modifier.weight(1f))
                    if (searching) Link("Clear filters", resetSearch)
                }
                state.activeSavedFilter?.let { saved ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Note("Filter · " + saved.name, Modifier.weight(1f))
                        Link("Delete filter") { deleteName = saved.name }
                    }
                }
            }
        }
        if (results.isEmpty() && !state.loading) item("empty") {
            when {
                searching -> Note("No matching devices.")
                scan.running -> Note("Waiting for responses…")
                scanned -> Note("No devices responded. Check your connection and scan again.")
                state.active != null -> Note("This version has no devices. Edit the inventory or open history to review older lists.")
                !state.storageError -> Column(Modifier.fillMaxWidth().padding(vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
                    Icon(painterResource(R.drawable.ic_devices), null, Modifier.size(52.dp), tint = colors.primary)
                    Text("No devices saved", style = type.titleMedium)
                    Note("Saved lists are available even without Wi-Fi.")
                    Action("Add inventory", click = add)
                }
                else -> Unit
            }
        }
        deviceRows(results, state.annotations, activeKey, address, selectAddress)
        val recent = state.timeline.filter { it.gateway == activeKey?.gateway && it.subnet == activeKey?.subnet }
        if (recent.isNotEmpty()) {
            item("timeline_header") {
                HorizontalDivider()
                Text("Presence timeline", style = type.titleLarge, modifier = Modifier.padding(top = 8.dp))
            }
            items(recent.take(8), key = { "tl-${it.id}" }) { ev ->
                val whenText = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ev.savedAt))
                Note("$whenText · ${ev.event.name.lowercase().replace('_', ' ')} · ${ev.label} (${ev.address})")
            }
        }
    }
    deleteName?.let { name ->
        AlertDialog(onDismissRequest = { deleteName = null }, title = { Text("Delete filter?") },
            text = { Text("Remove the saved filter “$name” from this device?") },
            confirmButton = { Link("Delete") { onDeleteFilter(name); deleteName = null } },
            dismissButton = { Link("Cancel") { deleteName = null } })
    }
    if (showSaveFilter) {
        AlertDialog(
            onDismissRequest = { showSaveFilter = false },
            title = { Text("Save filter template") },
            text = {
                OutlinedTextField(
                    value = filterName,
                    onValueChange = { filterName = it.take(100) },
                    label = { Text("Template name") },
                    singleLine = true,
                    shape = Ui.shape,
                )
            },
            confirmButton = {
                Link("Save") {
                    if (filterName.isNotBlank()) {
                        onSaveFilter(filterName)
                        showSaveFilter = false
                    }
                }
            },
            dismissButton = { Link("Cancel") { showSaveFilter = false } },
        )
    }
}

private fun LazyListScope.deviceRows(
    entries: List<Entry>,
    annotations: Map<String, DeviceAnnotation>,
    activeKey: NetworkKey?,
    address: String?,
    select: (String) -> Unit,
) {
    items(entries, key = { it.device.address }) { entry ->
        val device = entry.device
        val active = address == device.address
        val customIcon = annotations[DeviceAnnotationStore.storageKey(activeKey, device.address)]?.customAppearance
        val appearance = customIcon ?: entry.appearance
        Column {
            Row(Modifier.fillMaxWidth().background(if (active) colors.primaryContainer else colors.surface, Ui.shape)
                .semantics { selected = active }.clickable(role = Role.Button, onClick = feedback { select(device.address) })
                .padding(vertical = 10.dp, horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                Icon(painterResource(appearance.icon), null, Modifier.size(30.dp), tint = colors.primary)
                Column(Modifier.weight(1f)) {
                    Text(device.label, style = type.titleMedium)
                    if (device.label != device.address) Note(device.address)
                    val status = if (appearance == DeviceAppearance.OTHER) entry.change.title
                        else "${appearance.title} · ${entry.change.title}"
                    Text(status, style = type.labelMedium, color = colors.primary)
                }
                Icon(painterResource(R.drawable.ic_chevron), null, tint = colors.onSurfaceVariant)
            }
            HorizontalDivider()
        }
    }
}

@Composable
internal fun CamerasPage(state: RadarUiState, list: LazyListState, address: String?,
    select: (String) -> Unit, goRadar: () -> Unit, reload: () -> Unit) {
    val cameras = state.entries.filter { it.device.camera }
    val activeKey = state.active?.key()
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = Ui.padding, verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        item { Heading("Cameras") }
        item {
            Column(Modifier.fillMaxWidth().background(colors.primaryContainer, Ui.shape).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(painterResource(R.drawable.ic_device_cctv), null, Modifier.size(32.dp), tint = colors.primary)
                Text("Local network only", style = type.titleMedium)
                Note("Only networked cameras on this subnet can appear. Offline, SD-card-only and cellular cameras are outside its scope.")
            }
        }
        item { Note("A flag is a clue. Check the device to confirm what it is.") }
        if (state.storageError) item { Problem("Saved camera flags could not be loaded.", reload) }
        item {
            when {
                state.loading -> Note("Loading devices…")
                state.scan.running -> Note("Scan in progress · ${cameras.size} flagged")
                cameras.isEmpty() -> Column { Text("No camera flags", style = type.titleLarge); Link("Open radar", goRadar) }
                else -> Text("Flagged devices · ${cameras.size}", style = type.titleLarge)
            }
        }
        deviceRows(cameras, state.annotations, activeKey, address, select)
    }
}
