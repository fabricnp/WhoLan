package app.wholan.android

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import app.wholan.android.core.OfflineOuiLookup
import app.wholan.android.core.OuiLookupResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.wholan_core.HostPingSession
import uniffi.wholan_core.HostPortScanner
import uniffi.wholan_core.PingListener
import uniffi.wholan_core.PingSample
import uniffi.wholan_core.PortScanListener
import uniffi.wholan_core.PortScanProgress
import uniffi.wholan_core.sendWakeOnLan

@Composable
internal fun NetworkSummary(state: RadarUiState, lan: LanInterface, page: Page) {
    val entries = state.entries.filter { page != Page.CAMERAS || it.device.camera }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(Ui.padding),
        verticalArrangement = Arrangement.spacedBy(Ui.gap)) {
        Icon(painterResource(page.icon), null, Modifier.size(40.dp), tint = colors.primary)
        Heading(if (page == Page.CAMERAS) "Camera flags" else "Network overview")
        Fact("This device", lan.cidr ?: "Not connected")
        Fact("Current gateway", lan.gateway ?: "Unavailable")
        HorizontalDivider()
        Text(when {
            state.scan.running -> "Scan in progress"
            state.scan.progress == 100 -> "Last scan"
            else -> "Saved inventory"
        }, style = type.titleLarge)
        state.active?.let { Note("Inventory gateway ${it.gateway}") }
        Change.entries.forEach { change -> Fact(change.title, entries.count { it.change == change }.toString()) }
        state.storageSummary?.let { summary ->
            Fact("Committed revisions", summary.revisions.toString())
            Fact("Presence events", summary.events.toString())
        }
        Note("Missing means absent from the latest list, not necessarily offline.")
    }
}

@Composable
private fun Manufacturer(mac: String) {
    val context = LocalContext.current.applicationContext
    var attempt by remember { mutableIntStateOf(0) }
    var failed by remember(mac) { mutableStateOf(false) }
    var vendor by remember(mac) { mutableStateOf<String?>(null) }
    LaunchedEffect(mac, attempt) {
        failed = false
        try {
            vendor = when (val match = withContext(Dispatchers.IO) { OfflineOuiLookup(context).use { it.lookup(mac) } }) {
                is OuiLookupResult.Vendor -> "${match.vendorName} · ${match.matchedPrefix} (${match.prefixType.name})"
                OuiLookupResult.RandomizedMac -> "Private or locally assigned address"
                OuiLookupResult.Unknown -> "Unknown"
            }
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { failed = true }
    }
    if (failed) Problem("Manufacturer lookup unavailable.") { attempt++ }
    else Fact("Hardware manufacturer", vendor ?: "Checking…")
}

internal fun subnetBroadcast(ip: String, subnetCidr: String): String {
    val parts = subnetCidr.trim().split('/')
    val prefix = parts.getOrNull(1)?.toIntOrNull()
    val octets = ip.split('.').mapNotNull { it.toIntOrNull() }
    if (prefix == null || prefix !in 1..30 || octets.size != 4) return "255.255.255.255"
    val raw = (octets[0] shl 24) or (octets[1] shl 16) or (octets[2] shl 8) or octets[3]
    val mask = -1 shl (32 - prefix)
    val bcast = raw or mask.inv()
    return "${(bcast ushr 24) and 255}.${(bcast ushr 16) and 255}.${(bcast ushr 8) and 255}.${bcast and 255}"
}

internal fun routerAdminUrl(ip: String, gateway: String?, openPorts: List<UShort>): String? {
    val ports = openPorts.map { it.toInt() }
    return when {
        443 in ports -> "https://$ip"
        80 in ports -> "http://$ip"
        8080 in ports -> "http://$ip:8080"
        8443 in ports -> "https://$ip:8443"
        ip == gateway -> "http://$ip"
        else -> null
    }
}

@Composable
private fun PingJitterSection(ip: String) {
    val scope = rememberCoroutineScope()
    var running by remember(ip) { mutableStateOf(false) }
    var samples by remember(ip) { mutableStateOf<List<PingSample>>(emptyList()) }
    var session by remember(ip) { mutableStateOf<HostPingSession?>(null) }

    DisposableEffect(ip) {
        onDispose { session?.cancel() }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Live ping & jitter", style = type.titleLarge)
        val latest = samples.lastOrNull()
        if (latest != null) {
            val stats = buildList {
                latest.minRttMs?.let { add("Min ${it}ms") }
                latest.avgRttMs?.let { add("Avg ${it}ms") }
                latest.maxRttMs?.let { add("Max ${it}ms") }
                add("Jitter ${latest.jitterMs}ms")
                add("Loss ${latest.lossPercent}%")
            }.joinToString(" · ")
            Text(stats, style = type.bodyMedium)

            val barColor = colors.primary
            val missColor = colors.errorContainer
            Canvas(
                Modifier
                    .fillMaxWidth()
                    .height(64.dp)
                    .background(colors.surfaceContainer, Ui.shape)
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            ) {
                val recent = samples.takeLast(20)
                if (recent.isNotEmpty()) {
                    val maxRtt = recent.mapNotNull { it.rttMs?.toFloat() }.maxOrNull()?.coerceAtLeast(10f) ?: 10f
                    val slotWidth = size.width / recent.size.coerceAtLeast(1)
                    val barWidth = (slotWidth * 0.68f).coerceAtLeast(3f)
                    recent.forEachIndexed { idx, sample ->
                        val left = idx * slotWidth + (slotWidth - barWidth) / 2f
                        val rtt = sample.rttMs
                        if (rtt == null) {
                            drawRect(missColor, topLeft = Offset(left, 0f), size = Size(barWidth, size.height))
                        } else {
                            val h = ((rtt.toFloat() / maxRtt) * size.height).coerceIn(4f, size.height)
                            drawRect(barColor, topLeft = Offset(left, size.height - h), size = Size(barWidth, h))
                        }
                    }
                }
            }
        } else {
            Note("Measure live LAN round-trip latency and jitter.")
        }

        Action(if (running) "Stop ping" else "Start ping (20x)", Modifier.fillMaxWidth()) {
            if (running) {
                session?.cancel()
                running = false
            } else {
                samples = emptyList()
                val nextSession = HostPingSession()
                session = nextSession
                running = true
                scope.launch(Dispatchers.IO) {
                    runCatching {
                        nextSession.startPing(ip, 20u, 350u, object : PingListener {
                            override fun onPingSample(sample: PingSample) {
                                samples = (samples + sample).takeLast(30)
                                if (sample.completed) {
                                    running = false
                                }
                            }
                        })
                    }.onFailure { running = false }
                }
            }
        }
    }
}

@Composable
private fun PortScannerSection(ip: String) {
    val scope = rememberCoroutineScope()
    var running by remember(ip) { mutableStateOf(false) }
    var progress by remember(ip) { mutableStateOf<PortScanProgress?>(null) }
    var scanner by remember(ip) { mutableStateOf<HostPortScanner?>(null) }

    DisposableEffect(ip) {
        onDispose { scanner?.cancel() }
    }

    fun start(endPort: UShort) {
        if (running) {
            scanner?.cancel()
            running = false
            return
        }
        val next = HostPortScanner()
        scanner = next
        progress = null
        running = true
        scope.launch(Dispatchers.IO) {
            runCatching {
                next.scanPorts(ip, 1u, endPort, object : PortScanListener {
                    override fun onProgress(p: PortScanProgress) {
                        progress = p
                        if (p.completed) {
                            running = false
                        }
                    }
                })
            }.onFailure { running = false }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("TCP port scanner", style = type.titleLarge)
        progress?.let { p ->
            val pct = if (p.totalPorts > 0u) p.scannedPorts.toFloat() / p.totalPorts.toFloat() else 0f
            if (running) {
                LinearProgressIndicator(progress = { pct.coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
            }
            Note("Scanned ${p.scannedPorts} / ${p.totalPorts} ports" + if (p.cancelled) " (cancelled)" else "")
            if (p.openPorts.isNotEmpty()) {
                Fact("Open TCP ports", p.openPorts.joinToString())
            } else if (p.completed) {
                Note("No open TCP ports detected in range.")
            }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Action(if (running) "Cancel scan" else "Quick scan (1-1024)") { start(1024u) }
            if (!running) {
                Action("Full scan (1-65535)") { start(65535u) }
            }
        }
    }
}

@Composable
internal fun DevicePage(
    entry: Entry?,
    gateway: String?,
    subnet: String,
    annotation: DeviceAnnotation,
    onSaveAnnotation: (String, DeviceAppearance?) -> Unit,
    onNotify: (String) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    Column(Modifier.widthIn(max = 720.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(Ui.padding),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        BackButton(click = onBack)
        if (entry == null) {
            Note("Waiting for device information…")
            return@Column
        }
        val device = entry.device
        val effectiveAppearance = annotation.customAppearance ?: entry.appearance
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
            Icon(painterResource(effectiveAppearance.icon), null, Modifier.size(36.dp), tint = colors.primary)
            Heading(device.label, Modifier.weight(1f))
        }
        Note(when {
            entry.change == Change.GONE -> "Missing from the latest list. This does not confirm the device is offline."
            entry.live == null -> "Saved inventory · ${entry.change.title}"
            else -> "Scan result · ${entry.change.title}"
        })
        HorizontalDivider()
        Fact("Type", effectiveAppearance.title)
        Fact("IP address", device.address)
        Fact("MAC address", device.mac ?: "Unavailable (Android 11+ requires Shizuku)")
        device.mac?.let { Manufacturer(it) }
        if (device.camera) Note("Flagged as a possible camera. Verify the device before drawing conclusions.")

        // Device detail actions: Router web admin + Wake-on-LAN
        val adminUrl = routerAdminUrl(device.address, gateway, entry.live?.openPorts.orEmpty())
        if (adminUrl != null || device.mac != null) {
            HorizontalDivider()
            Text("Device actions", style = type.titleLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (adminUrl != null) {
                    Action("Open web admin") {
                        runCatching {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(adminUrl)))
                        }.onFailure { onNotify("No browser available for $adminUrl") }
                    }
                }
                device.mac?.let { mac ->
                    Action("Wake-on-LAN") {
                        val bcast = subnetBroadcast(device.address, subnet)
                        scope.launch(Dispatchers.IO) {
                            val ok = runCatching { sendWakeOnLan(mac, bcast) }.isSuccess
                            withContext(Dispatchers.Main) {
                                onNotify(if (ok) "Sent Wake-on-LAN packet to $bcast" else "Wake-on-LAN failed.")
                            }
                        }
                    }
                }
            }
        }

        HorizontalDivider()
        PingJitterSection(device.address)
        HorizontalDivider()
        PortScannerSection(device.address)

        // Notes & custom icon persistence
        HorizontalDivider()
        Text("Notes & custom icon", style = type.titleLarge)
        var noteText by rememberSaveable(device.address, annotation.note) { mutableStateOf(annotation.note) }
        var selectedIcon by rememberSaveable(device.address, annotation.customAppearance) { mutableStateOf(annotation.customAppearance) }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            FilterChip(
                selected = selectedIcon == null,
                onClick = feedback { selectedIcon = null },
                label = { Text("Auto") },
                modifier = Modifier.heightIn(min = Ui.touch),
            )
            DeviceAppearance.entries.forEach { option ->
                FilterChip(
                    selected = selectedIcon == option,
                    onClick = feedback { selectedIcon = option },
                    leadingIcon = { Icon(painterResource(option.icon), null, Modifier.size(18.dp)) },
                    label = { Text(option.title) },
                    modifier = Modifier.heightIn(min = Ui.touch),
                )
            }
        }
        OutlinedTextField(
            value = noteText,
            onValueChange = { noteText = it.take(500) },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Device note") },
            supportingText = { Text(noteText.length.toString() + " / 500") },
            minLines = 2,
            maxLines = 4,
            shape = Ui.shape,
        )
        Action("Save note & icon", Modifier.fillMaxWidth()) {
            onSaveAnnotation(noteText, selectedIcon)
            onNotify("Saved device note and icon")
        }

        entry.live?.let { live ->
            HorizontalDivider()
            Text("Scan details", style = type.titleLarge)
            live.brand?.let { Fact("Brand", it) }
            live.osHint?.let { Fact("Possible OS", it) }
            live.rttMs?.let { Fact("Response time", "$it ms") }
            if (live.isRandomizedMac) Note("Private MAC address")
            if (live.hostnames.isNotEmpty()) Fact("Host names", live.hostnames.joinToString())
            if (live.openPorts.isNotEmpty()) Fact("Reported ports", live.openPorts.joinToString())
            if (live.confidenceTags.isNotEmpty()) Fact("Identification clues", live.confidenceTags.joinToString())
            if (device.camera) Fact("Camera indication", live.cameraRisk.name.replace('_', ' '))
            if (live.cameraEvidence.isNotEmpty()) Fact("Camera clues", live.cameraEvidence.joinToString())
            live.ssdpDeviceType?.let { Fact("Advertised type", it) }
            live.ssdpLocation?.let { Fact("Advertised location", it) }
            live.httpServer?.let { Fact("Server", it) }
            live.httpTitle?.let { Fact("Page title", it) }
            live.tlsCn?.let { Fact("Certificate name", it) }
        }
    }
}
