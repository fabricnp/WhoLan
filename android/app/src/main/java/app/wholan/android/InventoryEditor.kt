package app.wholan.android

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// Held by the activity's model. Large inventory strings must stay out of the saved-state Bundle.
internal class InventoryDraft(state: RadarUiState, lan: LanInterface, newList: Boolean) {
    private val original = state.active.takeUnless { newList }
    val revision = original?.revisionId ?: 0L
    private val reviewing = !newList && state.scan.progress == 100
    private val initialGateway = original?.gateway ?: if (reviewing) state.scan.gateway.orEmpty() else lan.gateway.orEmpty()
    private val initialSubnet = original?.subnet ?: if (reviewing) state.scan.subnet else ""
    private val initialText = if (newList) "" else state.draft()
    var gateway by mutableStateOf(initialGateway)
    var subnet by mutableStateOf(initialSubnet)
    var text by mutableStateOf(initialText)
    var importing by mutableStateOf(false)
    var preview by mutableStateOf<InventoryImport?>(null)
    var error by mutableStateOf<String?>(null)
    val changed get() = gateway != initialGateway || subnet != initialSubnet || text != initialText

    suspend fun load(resolver: ContentResolver, uri: Uri) {
        importing = true
        error = null
        try {
            val incoming = withContext(Dispatchers.IO) {
                require(uri.scheme == ContentResolver.SCHEME_CONTENT && !uri.authority.isNullOrBlank()) { "Select a document in Files." }
                checkNotNull(resolver.openInputStream(uri)).use(::readInventory)
            }
            if (revision != 0L && incoming.network != null && incoming.network != original?.key()) {
                error = "This report belongs to another network. Open its inventory or add a new network."
            } else preview = incoming
        } catch (e: CancellationException) { throw e }
        catch (e: IllegalArgumentException) { error = e.message ?: "Check the file format." }
        catch (_: Exception) { error = "Could not read this document. Choose another file." }
        finally { importing = false }
    }

    fun accept(file: InventoryImport) {
        if (revision == 0L) file.network?.let { gateway = it.gateway; subnet = it.subnet }
        text = file.text
        preview = null
    }
}

@Composable
internal fun InventoryEditor(draft: InventoryDraft, model: RadarModel, onClose: () -> Unit, onSaved: () -> Unit) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    val result by model.write.collectAsStateWithLifecycle()
    val busy = result.status == WriteStatus.BUSY || draft.importing
    val focus = LocalFocusManager.current
    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.importFile(draft, uri)
    }
    fun close() { model.resetWrite(); onClose() }
    fun leave() {
        if (result.status == WriteStatus.BUSY) return
        if (draft.changed) confirm = true else close()
    }
    fun submit() { focus.clearFocus(); model.persist(draft) }
    BackHandler { leave() }
    LaunchedEffect(result.status) {
        if (result.status == WriteStatus.DONE) { model.resetWrite(); onSaved() }
    }
    Box(Modifier.fillMaxSize().imePadding(), contentAlignment = Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 720.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(Ui.padding),
            verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                BackButton(enabled = result.status != WriteStatus.BUSY) { leave() }
                Heading("Device inventory")
            }
            if (draft.revision == 0L) {
                Note("Start a list for a gateway, or import a saved report.")
                OutlinedTextField(draft.gateway, { draft.gateway = it.take(64); model.resetWrite() }, Modifier.fillMaxWidth(),
                    label = { Text("Gateway IP") }, singleLine = true, enabled = !busy, shape = Ui.shape)
                OutlinedTextField(draft.subnet, { draft.subnet = it.take(32); model.resetWrite() }, Modifier.fillMaxWidth(),
                    label = { Text("IPv4 subnet (optional)") }, placeholder = { Text("192.168.1.0/24") },
                    singleLine = true, enabled = !busy, shape = Ui.shape)
            } else {
                Note(listOf(draft.gateway, draft.subnet).filter(String::isNotBlank).joinToString("  ·  "))
                Note("Saving adds a version to this network’s history.")
            }
            Note("Enter one local IP, optional MAC and name per line. Start a camera name with *.")
            OutlinedTextField(draft.text, { draft.text = it; draft.error = null; model.resetWrite() }, Modifier.fillMaxWidth(),
                label = { Text("Devices") }, placeholder = { Text("192.168.1.2 Laptop\n192.168.1.3 *Front door") },
                enabled = !busy, minLines = 4, maxLines = 10, shape = Ui.shape)
            Action(if (draft.importing) "Reading file…" else "Import from file", Modifier.fillMaxWidth(), enabled = !busy) {
                focus.clearFocus()
                runCatching { importer.launch(arrayOf("text/*", "application/json", "application/vnd.ms-excel")) }
                    .onFailure { draft.error = "Document picker unavailable." }
            }
            Note("UTF-8 text or WhoLan CSV and JSON reports up to 512 KiB.")
            draft.error?.let { Problem(it) }
            if (draft.text.isBlank() && draft.revision != 0L) Note("Saving an empty list marks all previous devices as missing.")
            result.validation?.let { Problem(it) }
            if (result.status == WriteStatus.ERROR) Problem("Could not save this list. Your edits are still here.") { submit() }
            else Action(if (result.status == WriteStatus.BUSY) "Saving…" else "Save inventory", Modifier.fillMaxWidth(),
                primary = true, enabled = !busy) { submit() }
        }
    }
    draft.preview?.let { file ->
        AlertDialog(onDismissRequest = { draft.preview = null }, title = { Text("Import devices?") },
            text = {
                val devices = countLabel(file.count.toLong(), "current device")
                Text("Replace the draft with $devices? Missing rows and historical measurements are excluded. Review the list before saving.")
            },
            confirmButton = { Link("Import") { draft.accept(file); model.resetWrite() } },
            dismissButton = { Link("Cancel") { draft.preview = null } })
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Discard changes?") },
        text = { Text("Your unsaved edits will be lost.") }, confirmButton = { Link("Discard") { close() } },
        dismissButton = { Link("Keep editing") { confirm = false } })
}
