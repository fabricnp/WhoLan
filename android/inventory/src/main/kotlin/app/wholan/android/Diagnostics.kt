package app.wholan.android

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

data class StorageSummary(
    val networks: Long, val revisions: Long, val events: Long, val filters: Long, val latestCommitAt: Long?,
)

/** Facts about this installed process. A permission is not evidence that a packet was sent. */
data class PrivacyDiagnostics(
    val internetGranted: Boolean,
    val locationGranted: Boolean,
    val nearbyWifiGranted: Boolean?,
    val backupAllowed: Boolean,
    val cleartextAllowed: Boolean,
) {
    companion object {
        suspend fun read(context: Context) = withContext(Dispatchers.IO) {
            fun granted(name: String) = context.checkSelfPermission(name) == PackageManager.PERMISSION_GRANTED
            PrivacyDiagnostics(
                granted(Manifest.permission.INTERNET),
                granted(Manifest.permission.ACCESS_FINE_LOCATION) || granted(Manifest.permission.ACCESS_COARSE_LOCATION),
                if (Build.VERSION.SDK_INT >= 33) granted(Manifest.permission.NEARBY_WIFI_DEVICES) else null,
                context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
                android.security.NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted,
            )
        }
    }
}

enum class DefaultConnection { UNKNOWN, DISCONNECTED, UNVALIDATED, CAPTIVE_PORTAL, VALIDATED }

data class LocalStatus(val connection: DefaultConnection, val externallyPowered: Boolean?)

/** Only listen while collected. Android's connectivity verdict and this phone's power source are
 * observations, and neither establishes that a router or the building lost power. */
fun localStatus(context: Context): Flow<LocalStatus> = combine(
    defaultConnection(context), powerStatus(context), ::LocalStatus,
).distinctUntilChanged().flowOn(Dispatchers.IO)

// Do binder reads off the main thread and outside Android's NetworkCallback dispatch.
// One conflated stream serializes refreshes even when the default network changes rapidly.
fun networkChanges(context: Context): Flow<Unit> {
    val app = context.applicationContext
    val connectivity = app.getSystemService(ConnectivityManager::class.java)
    return callbackFlow {
        val listener = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { trySend(Unit) }
            override fun onLost(network: Network) { trySend(Unit) }
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) { trySend(Unit) }
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) { trySend(Unit) }
        }
        val registered = connectivity != null && app.checkSelfPermission(Manifest.permission.ACCESS_NETWORK_STATE) == PackageManager.PERMISSION_GRANTED
        if (registered) connectivity.registerDefaultNetworkCallback(listener)
        trySend(Unit)
        awaitClose { if (registered) connectivity.unregisterNetworkCallback(listener) }
    }.conflate().flowOn(Dispatchers.IO)
}

private fun defaultConnection(context: Context): Flow<DefaultConnection> {
    val connectivity = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    return networkChanges(context).map {
        try {
            val active = connectivity?.activeNetwork
            val caps = active?.let { connectivity.getNetworkCapabilities(it) }
            when {
                connectivity == null -> DefaultConnection.UNKNOWN
                active == null -> DefaultConnection.DISCONNECTED
                caps == null -> DefaultConnection.UNKNOWN
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) -> DefaultConnection.CAPTIVE_PORTAL
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) -> DefaultConnection.VALIDATED
                else -> DefaultConnection.UNVALIDATED
            }
        } catch (_: SecurityException) { DefaultConnection.UNKNOWN }
    }
}

private fun powerStatus(context: Context): Flow<Boolean?> = callbackFlow {
    val app = context.applicationContext
    val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != Intent.ACTION_BATTERY_CHANGED) return
            val plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1)
            trySend(plugged.takeIf { it >= 0 }?.let { it != 0 })
        }
    }
    trySend(null)
    app.registerReceiver(receiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    awaitClose { app.unregisterReceiver(receiver) }
}.conflate()
