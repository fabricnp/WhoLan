package app.wholan.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
private fun Appearance(mode: ThemeMode, setMode: (ThemeMode) -> Unit) {
    Text("Appearance", style = type.titleLarge)
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if (maxWidth >= 320.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                ThemeMode.entries.forEachIndexed { index, option ->
                    SegmentedButton(
                        selected = mode == option, onClick = feedback { setMode(option) },
                        shape = SegmentedButtonDefaults.itemShape(index, ThemeMode.entries.size),
                        modifier = Modifier.heightIn(min = Ui.touch),
                    ) { Text(option.title) }
                }
            }
        } else {
            Column(Modifier.selectableGroup()) {
                ThemeMode.entries.forEach { option ->
                    Row(Modifier.fillMaxWidth().heightIn(min = Ui.touch)
                        .selectable(mode == option, role = Role.RadioButton, onClick = feedback { setMode(option) }),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                        RadioButton(selected = mode == option, onClick = null)
                        Text(option.title)
                    }
                }
            }
        }
    }
}

@Composable
internal fun PrivacyPage(state: RadarUiState, list: LazyListState, lan: LanInterface,
    model: RadarModel, mode: ThemeMode, setMode: (ThemeMode) -> Unit, settings: () -> Unit, refresh: () -> Unit) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    var cleared by rememberSaveable { mutableStateOf(false) }
    val write by model.write.collectAsStateWithLifecycle()
    val storage by model.storage.collectAsStateWithLifecycle()
    val privacy by model.privacy.collectAsStateWithLifecycle()
    val status by model.status.collectAsStateWithLifecycle()
    val busy = write.status == WriteStatus.BUSY
    LaunchedEffect(write.status) {
        if (write.status == WriteStatus.DONE) {
            confirm = false
            cleared = true
            model.resetWrite()
        }
    }
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = Ui.padding, verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        item { Heading("Privacy") }
        item { Appearance(mode, setMode) }
        item { HorizontalDivider() }
        item { Note("This build reads Android’s network status and stores your lists on this device. Exports go to the document provider you choose.") }
        item {
            Fact("Internet permission", privacy?.let { if (it.internetGranted) "Granted" else "Absent" } ?: "Checking…")
            Fact("Location access", privacy?.let { if (it.locationGranted) "Granted" else "Off" } ?: "Checking…")
            Fact("Cleartext traffic", privacy?.let { if (it.cleartextAllowed) "Allowed" else "Disabled" } ?: "Checking…")
            Fact("Backup", privacy?.let { if (it.backupAllowed) "Allowed" else "Off" } ?: "Checking…")
            Fact("Android network status", status.connection.name.lowercase().replace('_', ' '))
            Fact("Power source", when (status.externallyPowered) { true -> "Plugged in"; false -> "Battery"; null -> "Unknown" })
            Fact("This device", lan.cidr ?: "No active LAN")
            Fact("Gateway", lan.gateway ?: "Unavailable")
            Fact("Interface", lan.interfaceName ?: "Unavailable")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                Action("Refresh", click = refresh)
                Link("Wi-Fi settings", settings)
            }
        }
        item { HorizontalDivider() }
        item {
            Text("On this device", style = type.titleLarge)
            Note("Inventory names, camera flags and addresses are saved locally. Manufacturer lookup uses the bundled registry.")
            Fact("Saved networks", state.lists.size.toString())
            if (state.storageError) Problem("Cannot read saved lists.", model::reload)
            if (cleared && state.lists.isEmpty()) Note("Inventory cleared.")
            Action("Clear inventory", enabled = state.lists.isNotEmpty() && !busy && !state.loading) { confirm = true }
            storage?.let {
                Fact("Saved versions", it.revisions.toString())
                Fact("History events", it.events.toString())
            }
            Fact("Offline core", state.version)
            Fact("Bundled registry prefixes", java.text.NumberFormat.getIntegerInstance().format(OfflineOuiLookup.COUNT))
        }
    }
    if (confirm) {
        fun dismiss() { if (!busy) { confirm = false; model.resetWrite() } }
        AlertDialog(onDismissRequest = { dismiss() }, title = { Text("Clear all saved lists?") },
            text = {
                if (write.status == WriteStatus.ERROR) Problem("Could not clear the inventory.")
                else Text("All saved devices and previous versions will be removed from this device. This cannot be undone.")
            }, confirmButton = {
                if (busy) Note("Clearing…") else Link(if (write.status == WriteStatus.ERROR) "Retry" else "Clear all") { model.erase() }
            }, dismissButton = { if (!busy) Link("Cancel") { dismiss() } })
    }
}
