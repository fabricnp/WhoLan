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

internal fun List<Entry>.matching(query: String, filter: Change?): List<Entry> {
    val term = query.trim()
    return filter { entry ->
        (filter == null || entry.change == filter) && (term.isEmpty() || with(entry) {
            listOfNotNull(device.address, device.label, device.mac, appearance.title, device.vendor)
                .any { it.contains(term, ignoreCase = true) }
        })
    }
}

internal val Change.title get() = when (this) {
    Change.NEW -> "New"
    Change.KNOWN -> "Known"
    Change.GONE -> "Missing"
}

@Composable
private fun RadarImage(modifier: Modifier) {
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
    val resource = if (visible && scale > 0f) R.drawable.wholan_idle else null
    if (resource == null) {
        Image(painterResource(R.drawable.wholan_radar), null, modifier)
        return
    }
    key(resource, LocalContext.current) {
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
private fun NetworkHeader(lan: LanInterface, largeText: Boolean) {
    @Composable fun brand() {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Image(painterResource(R.drawable.wholan_badge), contentDescription = null, modifier = Modifier.size(40.dp))
            Heading("WhoLan")
        }
    }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        // Give the name a full line in narrow panes and at accessibility font sizes.
        val compact = largeText || maxWidth < 310.dp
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
                RadarImage(Modifier.size(if (compact) 64.dp else 100.dp))
            }
        }
    }
}

@Composable
internal fun RadarPage(state: RadarUiState, list: LazyListState, lan: LanInterface,
    address: String?, query: String,
    filter: Change?, onQuery: (String) -> Unit, onFilter: (Change?) -> Unit, resetSearch: () -> Unit,
    add: () -> Unit, edit: () -> Unit, history: () -> Unit, selectAddress: (String) -> Unit,
    selectGateway: (NetworkKey) -> Unit, reload: () -> Unit) {
    val results = remember(state.entries, query, filter) { state.entries.matching(query, filter) }
    val searching = query.isNotEmpty() || filter != null
    val large = LocalDensity.current.fontScale > 1.35f
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = Ui.padding,
        verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        item("network") { NetworkHeader(lan, large) }
        item("actions") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                val saved = state.active
                Action(if (saved == null) "Add inventory" else "Edit inventory", Modifier.fillMaxWidth(),
                    primary = true, enabled = !state.loading && !state.storageError, click = if (saved == null) add else edit)
                if (saved != null) FlowRow(horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                    Link("Add network", add)
                    Link("History & export", history)
                } else Note("Add devices from your router’s list. Save a new version anytime to see what changed.")
            }
        }
        item("inventory") {
            HorizontalDivider()
            Column(Modifier.padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Saved devices", style = type.titleLarge)
                if (state.storageError) Problem("Saved lists could not be loaded.", reload)
                if (state.loading) Note("Loading saved lists…")
                state.active?.let {
                    Note("${it.gateway}  ·  ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it.savedAt))}")
                    if (it.subnet.isNotBlank()) Note("Subnet ${it.subnet}")
                }
                if (!state.loading && !state.storageError) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (state.lists.size > 1) {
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
                Note("${results.size} of ${state.entries.size} devices")
            }
        }
        if (results.isEmpty() && !state.loading) item("empty") {
            when {
                searching -> Column { Note("No matching devices."); Link("Clear filters", resetSearch) }
                !state.storageError -> Column(Modifier.fillMaxWidth().padding(vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
                    Icon(painterResource(R.drawable.ic_devices), null, Modifier.size(52.dp), tint = colors.primary)
                    Text("No devices saved", style = type.titleMedium)
                    Note("Saved lists are available even without Wi-Fi.")
                }
                else -> Unit
            }
        }
        deviceRows(results, address, selectAddress)
    }
}

private fun LazyListScope.deviceRows(entries: List<Entry>, address: String?, select: (String) -> Unit) {
    items(entries, key = { it.device.address }) { entry ->
        val device = entry.device
        val active = address == device.address
        Column {
            Row(Modifier.fillMaxWidth().background(if (active) colors.primaryContainer else colors.surface, Ui.shape)
                .semantics { selected = active }.clickable(role = Role.Button, onClick = feedback { select(device.address) })
                .padding(vertical = 10.dp, horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                Icon(painterResource(entry.appearance.icon), null, Modifier.size(30.dp), tint = colors.primary)
                Column(Modifier.weight(1f)) {
                    Text(device.label, style = type.titleMedium)
                    if (device.label != device.address) Note(device.address)
                    val status = if (entry.appearance == DeviceAppearance.OTHER) entry.change.title
                        else "${entry.appearance.title} · ${entry.change.title}"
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
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = Ui.padding, verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        item { Heading("Cameras") }
        state.active?.let { saved -> item { Note(listOf(saved.gateway, saved.subnet).filter(String::isNotBlank).joinToString(" · ")) } }
        item { Note("Only cameras you mark in this LAN inventory appear here. WhoLan cannot detect offline, SD-card or cellular cameras.") }
        if (state.storageError) item { Problem("Saved camera flags could not be loaded.", reload) }
        item {
            when {
                state.loading -> Note("Loading devices…")
                cameras.isEmpty() -> Column { Text("No camera flags", style = type.titleLarge); Link("Open radar", goRadar) }
                else -> Text("Flagged devices · ${cameras.size}", style = type.titleLarge)
            }
        }
        deviceRows(cameras, address, select)
    }
}
