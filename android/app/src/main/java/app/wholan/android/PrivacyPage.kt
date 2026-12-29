package app.wholan.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlinx.coroutines.CancellationException
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.wholan.android.core.ShizukuAvailability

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
internal fun PrivacyPage(state: RadarUiState, list: LazyListState, lan: LanInterface, permitted: Boolean,
    model: RadarModel, mode: ThemeMode, setMode: (ThemeMode) -> Unit, settings: () -> Unit, refresh: () -> Unit,
    onExportReport: (ReportFormat) -> Unit) {
    val context = LocalContext.current
    var pendingInterval by rememberSaveable { mutableStateOf<MonitorInterval?>(null) }
    var monitorError by rememberSaveable { mutableStateOf<String?>(null) }
    fun changeInterval(interval: MonitorInterval) {
        monitorError = if (model.setMonitorInterval(interval)) null else "Android couldn't update monitoring. Try again."
    }
    val notifyPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val requested = pendingInterval
        pendingInterval = null
        if (requested != null) {
            if (granted) changeInterval(requested)
            else monitorError = "Notifications are off. Monitoring settings stayed the same."
        }
    }
    var refreshId by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshId++ }
    val diagnostics by produceState<PrivacyDiagnostics?>(null, refreshId) {
        try { value = PrivacyDiagnostics.read(context.applicationContext) }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { value = null }
    }
    val exporting by model.exporting.collectAsStateWithLifecycle()
    var confirm by rememberSaveable { mutableStateOf(false) }
    var cleared by rememberSaveable { mutableStateOf(false) }
    val write by model.write.collectAsStateWithLifecycle()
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
        item {
            Column(Modifier.fillMaxWidth().background(colors.surfaceContainer, Ui.shape).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("On this device", style = type.titleLarge)
                Note("Saved lists, versions, notes and filter templates stay on this device. You choose where to export a report.")
                state.storageSummary?.let { summary ->
                    Text(
                        listOf(
                            countLabel(summary.networks, "network"),
                            countLabel(summary.revisions, "version"),
                            countLabel(summary.events, "event"),
                        ).joinToString(" · "),
                        style = type.titleMedium,
                    )
                }
                if (state.storageError) Problem("Cannot read saved lists.", model::reload)
                if (cleared && state.lists.isEmpty()) Note("Inventory cleared.")
            }
        }
        item { Appearance(mode, setMode) }
        item { HorizontalDivider() }
        item {
            Text("Permissions & backup", style = type.titleLarge)
            Note("Android’s Internet permission allows network connections. Only check networks you own or have permission to use.")
            diagnostics?.let { info ->
                Fact("Internet permission", if (info.internetGranted) "Granted" else "Not granted")
                Fact("Location permission", if (info.locationGranted) "Granted" else "Not requested (scans work without Location)")
                Fact("Cloud app backup", if (info.backupAllowed) "Allowed" else "Disabled (use on-device Export/Import)")
            } ?: Note("Permission details unavailable.")
        }
        item {
            Fact("Nearby devices", when {
                android.os.Build.VERSION.SDK_INT < 33 -> "Not required"
                permitted -> "Granted"
                else -> "Not granted"
            })
            Fact("This device", lan.cidr ?: "No active LAN")
            Fact("Gateway", lan.gateway ?: "Unavailable")
            Fact("Interface", lan.interfaceName ?: "Unavailable")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
                Action("Refresh") { refreshId++; refresh() }
                Link(if (permitted) "Wi-Fi settings" else "App settings", settings)
            }
        }
        item { HorizontalDivider() }
        item {
            Text("Inventory controls", style = type.titleLarge)
            Note("Clearing removes all saved lists, versions, notes, icon choices and saved filters. Exported files stay in the folder you chose.")
            Action("Clear inventory", enabled = state.lists.isNotEmpty() && !busy && !exporting && !state.scan.running && !state.loading) { confirm = true }
            if (state.scan.running) Note("Finish or cancel the scan before clearing inventory.")
        }
        item { HorizontalDivider() }
        item {
            Text("Shizuku MAC collection (optional)", style = type.titleLarge)
            Note("Uses Shizuku UserService IPC (`ip neigh show`) only when enabled by you. Normal LAN scans work without Shizuku.")
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Enable Shizuku neighbor enrichment", Modifier.weight(1f), style = type.bodyMedium)
                Switch(checked = state.shizukuOptIn, onCheckedChange = { model.setShizukuOptIn(it) })
            }
            val shizukuText = when (state.shizukuStatus) {
                ShizukuAvailability.AVAILABLE_GRANTED -> "Connected and permitted"
                ShizukuAvailability.PERMISSION_REQUIRED -> "Shizuku running — permission required"
                ShizukuAvailability.SHIZUKU_UNAVAILABLE -> "Shizuku not installed or not running"
                ShizukuAvailability.NOT_OPTED_IN -> "Opted out"
            }
            Fact("Shizuku status", shizukuText)
            if (state.shizukuOptIn && state.shizukuStatus == ShizukuAvailability.PERMISSION_REQUIRED) {
                Action("Grant Shizuku permission") { model.requestShizukuPermission() }
            }
        }
        item { HorizontalDivider() }
        item {
            Text("Background monitoring & battery", style = type.titleLarge)
            Note("Get alerts for new or camera-flagged devices. Battery saver may delay checks. Monitoring turns off when you restart your phone.")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                MonitorInterval.entries.forEach { interval ->
                    FilterChip(
                        selected = state.monitorInterval == interval,
                        onClick = feedback {
                            if (interval != MonitorInterval.OFF &&
                                Build.VERSION.SDK_INT >= 33 &&
                                context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                            ) {
                                pendingInterval = interval
                                notifyPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else changeInterval(interval)
                        },
                        label = { Text(interval.label) },
                        modifier = Modifier.heightIn(min = Ui.touch),
                    )
                }
            }
            monitorError?.let { Text(it, color = colors.error, style = type.bodyMedium) }
            Fact("Battery optimization", if (state.batteryUnrestricted) "Unrestricted" else "Restricted by system / OEM battery saver")
            if (!state.batteryUnrestricted) {
                Link("Battery optimization settings") {
                    runCatching { context.startActivity(BackgroundMonitor.batterySettingsIntent(context)) }
                }
            }
        }
        item { HorizontalDivider() }
        item {
            Text("Gateway health & local DNS", style = type.titleLarge)
            lan.gateway?.let { gw ->
                Action("Check gateway & DNS ($gw)") { model.runGatewayDiagnostics(gw) }
            } ?: Note("Connect to Wi-Fi or Ethernet to check gateway health.")
            state.gatewayHealth?.let { gw ->
                Fact("Gateway (${gw.gatewayIp})", if (gw.reachable) "Reachable · ${gw.rttMs ?: 0} ms" else "Unreachable")
                gw.adminUrl?.let { Fact("Web admin detected", it) }
                Fact("Gateway DNS UDP 53", if (gw.dnsUdpOpen) "Responded" else "No response")
            }
            state.dnsDiagnostic?.let { dns ->
                Fact("DNS probe (${dns.queryName})", if (dns.reachable) "RCODE ${dns.rcode ?: 0} · ${dns.rttMs ?: 0} ms" else "No local DNS response")
            }
        }
        item { HorizontalDivider() }
        item {
            Text("On-device reports", style = type.titleLarge)
            val available = !state.scan.running && !state.loading && (state.active != null || state.entries.isNotEmpty())
            if (available) Note("Includes device names and IP addresses. MAC addresses are redacted.")
            else Note("Save a device list to export a report.")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ReportFormat.entries.forEach { fmt ->
                    Action(if (fmt == ReportFormat.MARKDOWN) "Export Markdown" else "Export " + fmt.name,
                        enabled = available && !exporting) { onExportReport(fmt) }
                }
            }
        }
        item { HorizontalDivider() }
        item {
            Text("Socket guard log", style = type.titleLarge)
            Note("Recent decisions recorded by the app’s socket guard. This log does not cover every connection on your phone.")
            Fact("Scan engine", state.version)
            if (state.version == "Unavailable") Problem("Engine information unavailable.", model::reload)
            Fact("External requests blocked in scan", state.scan.blockedExternalCount.toString())
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Link("Refresh guard log") { model.refreshGuardEvents() }
            }
            if (state.guardEvents.isEmpty()) {
                Note("No recent guard events to display.")
            } else {
                state.guardEvents.take(10).forEach { ev ->
                    Note("#${ev.seq} · ${ev.targetIp} · ${ev.reason}")
                }
            }
        }
        item { HorizontalDivider() }
        item {
            val credit = buildAnnotatedString {
                append("Designed and Developed by ")
                withLink(
                    LinkAnnotation.Url(
                        url = "https://bibekmishra.tech",
                        styles = TextLinkStyles(
                            style = SpanStyle(
                                color = colors.primary,
                                textDecoration = TextDecoration.Underline,
                            ),
                        ),
                    ),
                ) {
                    append("Bibek Mishra")
                }
            }
            Text(credit, style = type.bodyMedium, color = colors.onSurfaceVariant)
        }
    }
    if (confirm) {
        fun dismiss() { if (!busy) { confirm = false; model.resetWrite() } }
        AlertDialog(onDismissRequest = { dismiss() }, title = { Text("Clear all saved lists?") },
            text = {
                if (write.status == WriteStatus.ERROR) Problem("Could not clear the inventory.")
                else Text("All saved networks, versions, notes, icons and filters will be deleted. This cannot be undone.")
            }, confirmButton = {
                if (busy) Note("Clearing…") else Link(if (write.status == WriteStatus.ERROR) "Retry" else "Clear all") { model.erase() }
            }, dismissButton = { if (!busy) Link("Cancel") { dismiss() } })
    }
}
