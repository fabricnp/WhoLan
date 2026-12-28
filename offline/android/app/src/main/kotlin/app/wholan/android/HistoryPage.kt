package app.wholan.android

import android.app.Activity
import android.content.ActivityNotFoundException
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

private data class Version(val report: InventoryReport, val adjacent: AdjacentRevisions)

// Register at the activity level so a picker result can arrive while Room is reopening.
@Composable
internal fun rememberExporter(model: RadarModel, notify: (String) -> Unit): (Long, ReportFormat) -> Unit {
    var revision by rememberSaveable { mutableLongStateOf(0L) }
    var format by rememberSaveable { mutableStateOf<ReportFormat?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val type = format
        val uri = result.data?.data
        format = null
        when {
            result.resultCode != Activity.RESULT_OK -> notify("Export canceled")
            uri == null || type == null || revision == 0L -> notify("Choose a document and try again.")
            else -> model.export(revision, type, uri)
        }
    }
    return { id, type ->
        if (format == null) {
            revision = id
            format = type
            try { launcher.launch(type.createDocument()) }
            catch (_: ActivityNotFoundException) { format = null; notify("No document picker is available.") }
        }
    }
}

@Composable
internal fun HistoryPage(model: RadarModel, active: Snapshot, back: () -> Unit, export: (Long, ReportFormat) -> Unit) {
    val network = active.key()
    var timeline by rememberSaveable { mutableStateOf(false) }
    var id by rememberSaveable(network.gateway, network.subnet) { mutableLongStateOf(active.revisionId) }
    var retry by remember { mutableIntStateOf(0) }
    val exporting by model.exporting.collectAsStateWithLifecycle()
    var confirm by rememberSaveable { mutableStateOf(false) }
    val version by produceState<Result<Version>?>(null, network, id, retry) {
        value = null
        try {
            value = withContext(Dispatchers.Default) {
                val report = requireNotNull(model.inventory.report(id))
                check(report.key == network)
                Result.success(Version(report, model.inventory.adjacent(network, id)))
            }
        } catch (cancel: CancellationException) { throw cancel }
        catch (error: Exception) { value = Result.failure(error) }
    }
    val loaded = version?.getOrNull()?.takeIf { it.report.revisionId == id && it.report.key == network }
    if (timeline) {
        Timeline(model.inventory, network) { timeline = false }
        return
    }
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(Modifier.widthIn(max = 720.dp).fillMaxSize(), contentPadding = Ui.padding,
            verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
            item {
                BackButton(click = back)
                Heading("History & export")
                Note(listOf(network.gateway, network.subnet).filter { it.isNotBlank() }.joinToString("  ·  "))
                Link("Event timeline") { timeline = true }
            }
            if (loaded == null) {
                item {
                    if (version?.isFailure == true) Problem("This version could not be opened.") { id = active.revisionId; retry++ }
                    else Note("Loading history…")
                }
                return@LazyColumn
            }
            val report = loaded.report
            val adjacent = loaded.adjacent
            item {
                Text(if (adjacent.newer == null) "Latest version · #$id" else "Saved version · #$id", style = type.titleLarge)
                Note(DateFormat.getDateTimeInstance().format(Date(report.savedAt)))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                    Action("Older", enabled = adjacent.older != null) { adjacent.older?.let { id = it } }
                    Action("Newer", enabled = adjacent.newer != null) { adjacent.newer?.let { id = it } }
                    if (adjacent.newer != null) Link("Latest") { id = active.revisionId }
                }
            }
            item {
                Text(report.present.size.toString() + " present · " + report.newCount + " new · " + report.goneCount + " missing", style = type.titleMedium)
                Note("Camera flags in this list · " + report.cameraCount)
                if (report.repeatedMacs.isNotEmpty()) Note("Some devices share a MAC address. Check their labels before comparing IP changes.")
            }
            item {
                HorizontalDivider()
                Spacer(Modifier.height(Ui.gap))
                Text(if (exporting) "Saving document…" else "Export this version", style = type.titleLarge)
                Note("Includes names and IP addresses. MAC addresses are redacted. Choose a local folder to keep the file on this device.")
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ReportFormat.entries.forEach { format ->
                        Action(if (format == ReportFormat.MARKDOWN) "Markdown" else format.name,
                            enabled = !exporting) { export(report.revisionId, format) }
                    }
                }
            }
            item {
                HorizontalDivider()
                Spacer(Modifier.height(Ui.gap))
                Text("Changes in this version", style = type.titleLarge)
                if (report.rows.none { it.event != null }) Note("No changes since the previous version.")
            }
            items(report.rows.filter { it.event != null }) { change ->
                Column {
                    Text(change.device.label, style = type.titleMedium)
                    Note(requireNotNull(change.event).describe(change.previousIp, change.device.address))
                }
            }
            item { if (!exporting) Link("Forget network") { confirm = true } }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Forget this network?") },
        text = { Text("All versions for " + network.gateway + " " + network.subnet + " will be deleted. This cannot be undone.") },
        confirmButton = { Link("Forget") { confirm = false; back(); model.forget(network) } },
        dismissButton = { Link("Cancel") { confirm = false } })
}

private fun EventKind.describe(previous: String?, address: String): String {
    val verb = when (this) {
        EventKind.JOINED -> "Added"
        EventKind.LEFT -> "Missing"
        EventKind.UPDATED -> "Updated"
        EventKind.IP_CHANGED -> "IP changed"
    }
    return verb + " · " + (previous?.let { "$it → " } ?: "") + address
}

@Composable
private fun Timeline(inventory: Inventory, network: NetworkKey, close: () -> Unit) {
    BackHandler(onBack = close)
    var all by rememberSaveable { mutableStateOf(false) }
    var before by rememberSaveable { mutableLongStateOf(Long.MAX_VALUE) }
    var retry by remember { mutableIntStateOf(0) }
    val limit = 50
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        key(all, before, retry) {
            val page by produceState<Result<List<TimelineEvent>>?>(null) {
                try {
                    val source = if (all) inventory.timeline(before, limit + 1)
                        else inventory.timeline(network, before, limit + 1)
                    value = Result.success(source.first())
                } catch (cancel: CancellationException) { throw cancel }
                catch (error: Exception) { value = Result.failure(error) }
            }
            val events = page?.getOrNull().orEmpty()
            LazyColumn(Modifier.widthIn(max = 720.dp).fillMaxSize(), contentPadding = Ui.padding,
                verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
                item {
                    BackButton(click = close)
                    Heading("Event timeline")
                    Note(if (all) "All saved networks" else listOf(network.gateway, network.subnet).joinToString("  ").trim())
                    FlowRow {
                        Link(if (all) "This network only" else "All networks") { all = !all; before = Long.MAX_VALUE }
                        if (before != Long.MAX_VALUE) Link("Most recent") { before = Long.MAX_VALUE }
                    }
                    when {
                        page == null -> Note("Loading changes…")
                        page?.isFailure == true -> Problem("Could not load changes.") { retry++ }
                        events.isEmpty() -> Note("No saved changes for this selection.")
                    }
                }
                items(events.take(limit), key = { it.id }) { event ->
                    Column {
                        Text(event.label, style = type.titleMedium)
                        Note(event.event.describe(event.previousIp, event.address))
                        if (all) Note(listOf(event.gateway, event.subnet).joinToString("  ").trim())
                        Note(DateFormat.getDateTimeInstance().format(Date(event.savedAt)) + " · #" + event.revisionId)
                    }
                }
                if (events.size > limit) item { Action("Older changes") { before = events[limit - 1].id } }
            }
        }
    }
}
