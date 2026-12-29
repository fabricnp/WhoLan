package app.wholan.android.core

import android.content.Context
import android.net.wifi.WifiManager

/**
 * Strictly scan-scoped wrapper around `WifiManager.MulticastLock` so incoming
 * mDNS (`224.0.0.251`), SSDP (`239.255.255.250`), and ONVIF WS-Discovery (`3702`)
 * multicast packets are delivered during active scans and never leaked afterward.
 */
object MulticastLockManager {

    private const val MULTICAST_LOCK_TAG = "wholan:lan_multicast_scan"

    inline fun <T> withMulticastLock(context: Context, block: () -> T): T {
        val lock = acquire(context)
        return try {
            block()
        } finally {
            release(lock)
        }
    }

    fun acquire(context: Context): WifiManager.MulticastLock? {
        val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java)
            ?: return null
        return runCatching {
            wifiManager.createMulticastLock(MULTICAST_LOCK_TAG).apply {
                setReferenceCounted(false)
                acquire()
            }
        }.getOrNull()
    }

    fun release(lock: WifiManager.MulticastLock?) {
        if (lock == null) return
        runCatching {
            if (lock.isHeld) {
                lock.release()
            }
        }
    }
}
