package app.wholan.android.core

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.IBinder
import app.wholan.android.shizuku.INeighborService
import app.wholan.android.shizuku.NeighborUserService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Current runtime status of optional Shizuku privileged neighbor access.
 */
enum class ShizukuAvailability {
    AVAILABLE_GRANTED,
    PERMISSION_REQUIRED,
    SHIZUKU_UNAVAILABLE,
    NOT_OPTED_IN,
}

internal interface ShizukuNeighborTransport {
    fun checkAvailability(userOptedIn: Boolean): ShizukuAvailability
    fun requestPermission(requestCode: Int): Boolean
    fun fetchRawNeighborTable(context: Context): String
}

/**
 * Optional privileged `ip neigh show` collector over Shizuku `UserService` IPC.
 *
 * Uses `Shizuku.bindUserService` exclusively (never deprecated `Shizuku#newProcess`)
 * and always falls back cleanly to an empty map whenever Shizuku is unavailable,
 * unpermitted, or not enabled by the user.
 */
class ShizukuBridge internal constructor(
    private val transport: ShizukuNeighborTransport,
) {
    constructor() : this(RealShizukuNeighborTransport)

    fun checkAvailability(userOptedIn: Boolean): ShizukuAvailability {
        return runCatching { transport.checkAvailability(userOptedIn) }
            .getOrDefault(ShizukuAvailability.SHIZUKU_UNAVAILABLE)
    }

    fun requestPermission(requestCode: Int = DEFAULT_PERMISSION_REQUEST_CODE): Boolean {
        return runCatching { transport.requestPermission(requestCode) }
            .getOrDefault(false)
    }

    /**
     * Reads IP-to-MAC pairs via `NeighborUserService` when Shizuku is opted in, running,
     * and permitted. Returns an empty map cleanly on any unavailability or IPC failure.
     */
    suspend fun readIpToMacMap(
        context: Context,
        userOptedIn: Boolean,
    ): Map<String, String> = withContext(Dispatchers.IO) {
        if (checkAvailability(userOptedIn) != ShizukuAvailability.AVAILABLE_GRANTED) {
            return@withContext emptyMap()
        }

        val rawOutput = runCatching {
            transport.fetchRawNeighborTable(context.applicationContext)
        }.getOrDefault("")

        if (rawOutput.isBlank()) {
            emptyMap()
        } else {
            val bounded = if (rawOutput.length > MAX_RAW_CHARS) {
                rawOutput.substring(0, MAX_RAW_CHARS)
            } else {
                rawOutput
            }
            NeighborParser.toIpMacMap(bounded)
        }
    }

    companion object {
        const val DEFAULT_PERMISSION_REQUEST_CODE = 13_103
        private const val MAX_RAW_CHARS = 64 * 1024
    }
}

private object RealShizukuNeighborTransport : ShizukuNeighborTransport {
    private const val MIN_SHIZUKU_VERSION = 10
    private const val BIND_TIMEOUT_SECONDS = 3L
    private const val SERVICE_PROCESS_SUFFIX = "neighbor"

    override fun checkAvailability(userOptedIn: Boolean): ShizukuAvailability {
        if (!userOptedIn) return ShizukuAvailability.NOT_OPTED_IN
        if (!Shizuku.pingBinder()) return ShizukuAvailability.SHIZUKU_UNAVAILABLE
        if (Shizuku.isPreV11() || Shizuku.getVersion() < MIN_SHIZUKU_VERSION) {
            return ShizukuAvailability.SHIZUKU_UNAVAILABLE
        }
        return if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
            ShizukuAvailability.AVAILABLE_GRANTED
        } else {
            ShizukuAvailability.PERMISSION_REQUIRED
        }
    }

    override fun requestPermission(requestCode: Int): Boolean {
        if (!Shizuku.pingBinder() || Shizuku.isPreV11()) return false
        if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) return true
        Shizuku.requestPermission(requestCode)
        return true
    }

    override fun fetchRawNeighborTable(context: Context): String {
        val componentName = ComponentName(context.packageName, NeighborUserService::class.java.name)
        val versionCode = resolveAppVersionCode(context)
        val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

        val serviceArgs = Shizuku.UserServiceArgs(componentName)
            .daemon(false)
            .processNameSuffix(SERVICE_PROCESS_SUFFIX)
            .version(versionCode)
            .debuggable(isDebuggable)

        val connectedFuture = CompletableFuture<INeighborService?>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val iface = service?.let { INeighborService.Stub.asInterface(it) }
                connectedFuture.complete(iface)
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                connectedFuture.complete(null)
            }
        }

        var bound = false
        return try {
            Shizuku.bindUserService(serviceArgs, connection)
            bound = true
            val service = connectedFuture.get(BIND_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                ?: return ""
            service.readIpNeigh().orEmpty()
        } catch (_: Throwable) {
            ""
        } finally {
            if (bound) {
                runCatching {
                    Shizuku.unbindUserService(serviceArgs, connection, true)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveAppVersionCode(context: Context): Int {
        return runCatching {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                info.longVersionCode.toInt()
            } else {
                info.versionCode
            }
        }.getOrDefault(1)
    }
}
