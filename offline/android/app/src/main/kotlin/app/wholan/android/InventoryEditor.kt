package app.wholan.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
internal fun InventoryEditor(draft: Draft, lan: LanInterface, model: RadarModel, onClose: () -> Unit, onSaved: (Boolean) -> Unit) {
    val original = draft.original
    val initialGateway = rememberSaveable { original?.gateway ?: lan.networkKey()?.gateway.orEmpty() }
    val initialText = remember { original?.latest ?: "" }
    val initialSubnet = rememberSaveable { original?.subnet ?: lan.networkKey()?.subnet.orEmpty() }
    val revision = rememberSaveable { original?.revisionId ?: 0L }
    var subnet by rememberSaveable { mutableStateOf(initialSubnet) }
    var gateway by rememberSaveable { mutableStateOf(initialGateway) }
    var text by draft.text
    var confirm by rememberSaveable { mutableStateOf(false) }
    val result by model.write.collectAsStateWithLifecycle()
    val busy = result.status == WriteStatus.BUSY
    val focus = LocalFocusManager.current
    fun close() { model.resetWrite(); onClose() }
    fun leave() {
        if (busy) return
        if (gateway != initialGateway || subnet != initialSubnet || text != initialText) confirm = true else close()
    }
    fun submit() { focus.clearFocus(); model.persist(gateway, subnet, text, revision) }
    BackHandler { leave() }
    LaunchedEffect(result.status) {
        if (result.status == WriteStatus.DONE) { model.resetWrite(); onSaved(result.registryUnavailable) }
    }
    Box(Modifier.fillMaxSize().imePadding(), contentAlignment = Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 720.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(Ui.padding),
            verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
            BackButton(enabled = !busy) { leave() }
            Heading("Device inventory")
            Note("Each save keeps a new version for this gateway and subnet.")
            OutlinedTextField(gateway, { gateway = it.take(64); model.resetWrite() }, Modifier.fillMaxWidth(),
                label = { Text("Gateway IP") }, singleLine = true, enabled = !busy && revision == 0L, shape = Ui.shape)
            OutlinedTextField(subnet, { subnet = it.take(32); model.resetWrite() }, Modifier.fillMaxWidth(),
                label = { Text("IPv4 subnet (optional)") }, placeholder = { Text("192.168.1.0/24") },
                singleLine = true, enabled = !busy && revision == 0L, shape = Ui.shape)
            Note("Enter one local IP, optional MAC and name per line. Start a camera name with *.")
            OutlinedTextField(text, { text = it; model.resetWrite() }, Modifier.fillMaxWidth(),
                label = { Text("Devices") }, placeholder = { Text("192.168.1.2 Laptop\n192.168.1.3 *Front door") },
                enabled = !busy, minLines = 5, maxLines = 12, shape = Ui.shape)
            if (text.isBlank() && revision != 0L) Note("Saving an empty list marks all previous devices as missing.")
            if (!busy && lan.address != null && lan.networkKey()?.let { it.gateway == gateway && it.subnet == subnet } == true &&
                text.lineSequence().none { it.trimStart().substringBefore(' ') == lan.address }) {
                Link("Add this device") {
                    text = (text.trimEnd() + "\n" + lan.address + " This device").trimStart()
                    model.resetWrite()
                }
            }
            result.validation?.let { Problem(it) }
            if (result.status == WriteStatus.ERROR) Problem("Could not save this list. Your edits are still here.") { submit() }
            else Action(if (busy) "Saving…" else "Save inventory", Modifier.fillMaxWidth(), primary = true, enabled = !busy) { submit() }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Discard changes?") },
        text = { Text("Your unsaved edits will be lost.") }, confirmButton = { Link("Discard") { close() } },
        dismissButton = { Link("Keep editing") { confirm = false } })
}
