package app.wholan.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date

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
        Text("Saved inventory", style = type.titleLarge)
        state.active?.let { Note("Inventory gateway ${it.gateway}") }
        Change.entries.forEach { change -> Fact(change.title, entries.count { it.change == change }.toString()) }
        Note("Missing means absent from the latest list, not necessarily offline.")
    }
}

@Composable
internal fun DevicePage(entry: Entry?, onBack: () -> Unit) {
    Column(Modifier.widthIn(max = 720.dp).fillMaxSize().verticalScroll(rememberScrollState()).padding(Ui.padding),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        BackButton(click = onBack)
        if (entry == null) {
            Note("Waiting for device information…")
            return@Column
        }
        val device = entry.device
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Ui.gap)) {
            Icon(painterResource(entry.appearance.icon), null, Modifier.size(36.dp), tint = colors.primary)
            Heading(device.label, Modifier.weight(1f))
        }
        Note(when {
            entry.change == Change.GONE -> "Missing from the latest list. This does not confirm the device is offline."
            else -> "Saved inventory · ${entry.change.title}"
        })
        HorizontalDivider()
        Fact("Type", entry.appearance.title)
        Fact("IP address", device.address)
        Fact("MAC address", device.mac ?: "Unavailable")
        when {
            device.localMac -> Note("Private or locally assigned address. Manufacturer lookup is unavailable.")
            device.mac != null -> Fact("Hardware manufacturer", device.vendor ?: "Unknown")
            device.vendor != null -> Fact("Manufacturer", device.vendor.orEmpty())
        }
        if (entry.lastSeenAt > 0) Fact("Last recorded", DateFormat.getDateTimeInstance().format(Date(entry.lastSeenAt)))
        entry.previousIp?.let { Fact("Previous IP", it) }
        device.rttMs?.let { Fact("Recorded response time", "$it ms") }
        if (device.ports.isNotEmpty()) Fact("Recorded ports", device.ports.take(128).joinToString() +
            if (device.ports.size > 128) " … (see full export)" else "")
        if (device.camera) Note("This camera flag was saved in the inventory. Verify it independently.")
    }
}
