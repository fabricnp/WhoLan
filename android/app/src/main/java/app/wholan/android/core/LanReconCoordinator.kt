package app.wholan.android.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.wholan_core.KnownMacEntry
import uniffi.wholan_core.ScanCallback
import uniffi.wholan_core.ScanConfig

/**
 * Outcome of launching a live local-only LAN reconnaissance sweep.
 */
sealed interface LanScanLaunchResult {
    data class Completed(
        val activeInterface: ActiveLanInterface,
        val enrichedNeighborCount: Int,
    ) : LanScanLaunchResult

    data class MissingPermission(
        val missingPermissions: List<String>,
    ) : LanScanLaunchResult

    data object NoActiveLanInterface : LanScanLaunchResult

    data class Failed(
        val detail: String,
    ) : LanScanLaunchResult
}

internal interface NativeScanRunner {
    fun startLanScan(
        config: ScanConfig,
        knownMacs: List<KnownMacEntry>,
        callback: ScanCallback,
    )

    fun cancelScan()
}

internal interface MulticastLockScope {
    fun <T> withLock(block: () -> T): T
}

private object UniffiNativeScanRunner : NativeScanRunner {
    override fun startLanScan(
        config: ScanConfig,
        knownMacs: List<KnownMacEntry>,
        callback: ScanCallback,
    ) {
        uniffi.wholan_core.startLanScan(config, knownMacs, callback)
    }

    override fun cancelScan() {
        uniffi.wholan_core.cancelScan()
    }
}

/**
 * Coordinates Android-side live LAN reconnaissance prerequisites (`LanPermissionGate`,
 * `InterfaceResolver`, optional `ShizukuBridge` + `OfflineOuiLookup`, and scan-scoped
 * `WifiManager.MulticastLock`) with the Rust UniFFI streaming engine.
 */
class LanReconCoordinator internal constructor(
    private val shizukuBridge: ShizukuBridge,
    private val nativeRunner: NativeScanRunner,
) {
    constructor(shizukuBridge: ShizukuBridge = ShizukuBridge()) : this(
        shizukuBridge = shizukuBridge,
        nativeRunner = UniffiNativeScanRunner,
    )

    /**
     * Collects optional privileged ARP/NDP neighbors via Shizuku UserService (if opted in
     * and granted) and resolves OUI vendor + randomized MAC flags offline.
     */
    suspend fun collectKnownMacEntries(
        context: Context,
        ouiLookup: OfflineOuiLookup,
        userOptedInShizuku: Boolean,
    ): List<KnownMacEntry> {
        val ipToMac = shizukuBridge.readIpToMacMap(context, userOptedInShizuku)
        return buildKnownMacEntries(ipToMac, ouiLookup)
    }

    /**
     * Runs a complete live LAN scan over the active Wi-Fi/LAN interface while strictly
     * scoping `WifiManager.MulticastLock` to the Rust `startLanScan` call.
     */
    suspend fun scanActiveLan(
        context: Context,
        ouiLookup: OfflineOuiLookup,
        userOptedInShizuku: Boolean,
        callback: ScanCallback,
    ): LanScanLaunchResult {
        val appContext = context.applicationContext
        val permStatus = LanPermissionGate.evaluate(appContext)
        if (!permStatus.canScanLan) {
            return LanScanLaunchResult.MissingPermission(permStatus.missingRequiredScanPermissions)
        }

        val activeIface = InterfaceResolver.resolve(appContext)
            ?: return LanScanLaunchResult.NoActiveLanInterface

        val knownMacs = collectKnownMacEntries(
            context = appContext,
            ouiLookup = ouiLookup,
            userOptedInShizuku = userOptedInShizuku,
        )

        val lockScope = object : MulticastLockScope {
            override fun <T> withLock(block: () -> T): T {
                return MulticastLockManager.withMulticastLock(appContext, block)
            }
        }

        return withContext(Dispatchers.IO) {
            executeNativeScan(
                activeInterface = activeIface,
                knownMacs = knownMacs,
                lockScope = lockScope,
                callback = callback,
            )
        }
    }

    internal fun executeNativeScan(
        activeInterface: ActiveLanInterface,
        knownMacs: List<KnownMacEntry>,
        lockScope: MulticastLockScope,
        callback: ScanCallback,
    ): LanScanLaunchResult {
        val config = ScanConfig(
            cidr = activeInterface.networkCidr,
            enableMdns = true,
            enableSsdp = true,
            enableWsd = true,
            enableNetbios = true,
            enableBanners = true,
            interfaceIp = activeInterface.hostIp,
            gatewayIp = activeInterface.gatewayIp,
        )
        return runCatching {
            lockScope.withLock {
                nativeRunner.startLanScan(config, knownMacs, callback)
            }
            LanScanLaunchResult.Completed(
                activeInterface = activeInterface,
                enrichedNeighborCount = knownMacs.size,
            )
        }.getOrElse { err ->
            LanScanLaunchResult.Failed(err.message ?: err.javaClass.simpleName)
        }
    }

    fun cancelActiveScan() {
        runCatching { nativeRunner.cancelScan() }
    }

    companion object {
        /**
         * Enriches raw `ip -> mac` neighbor pairs using bundled offline SQLite IEEE OUI data
         * and randomized-MAC detection before passing hints across UniFFI into Rust.
         */
        fun buildKnownMacEntries(
            ipToMac: Map<String, String>,
            ouiLookup: OfflineOuiLookup,
        ): List<KnownMacEntry> {
            if (ipToMac.isEmpty()) return emptyList()
            val out = ArrayList<KnownMacEntry>(ipToMac.size)
            for ((ip, rawMac) in ipToMac) {
                val mac = OfflineOuiLookup.normalizeMac(rawMac) ?: continue
                when (val result = ouiLookup.lookup(mac)) {
                    is OuiLookupResult.RandomizedMac -> out.add(
                        KnownMacEntry(
                            ip = ip,
                            mac = mac,
                            ouiVendor = null,
                            isRandomized = true,
                        )
                    )
                    is OuiLookupResult.Vendor -> out.add(
                        KnownMacEntry(
                            ip = ip,
                            mac = mac,
                            ouiVendor = result.vendorName,
                            isRandomized = false,
                        )
                    )
                    is OuiLookupResult.Unknown -> out.add(
                        KnownMacEntry(
                            ip = ip,
                            mac = mac,
                            ouiVendor = null,
                            isRandomized = false,
                        )
                    )
                }
            }
            return out
        }
    }
}
