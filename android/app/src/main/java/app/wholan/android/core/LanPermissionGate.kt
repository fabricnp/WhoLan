package app.wholan.android.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/**
 * Runtime permission assessment for LAN scanning and optional Wi-Fi SSID label display.
 */
data class LanPermissionStatus(
    val canScanLan: Boolean,
    val missingRequiredScanPermissions: List<String>,
    val canReadSsid: Boolean,
)

/**
 * Enforces minimal-permission LAN scanning policy:
 * - On API 33+, uses `NEARBY_WIFI_DEVICES` (`neverForLocation`).
 * - On API 26..32, requires zero dangerous permissions to scan.
 * - `ACCESS_FINE_LOCATION` is strictly opt-in for showing Wi-Fi SSIDs and NEVER gates scanning.
 * - Isolated from `ACCESS_LOCAL_NETWORK` while `targetSdk = 36` (reserved for future API 37).
 */
object LanPermissionGate {

    internal const val COMPILED_TARGET_SDK = 36
    private const val API_33_TIRAMISU = 33
    private const val API_37_FUTURE = 37
    private const val FUTURE_ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

    fun requiredScanPermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
        targetSdk: Int = COMPILED_TARGET_SDK,
    ): List<String> {
        val perms = ArrayList<String>(2)
        if (sdkInt >= API_33_TIRAMISU) {
            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        // Keep ACCESS_LOCAL_NETWORK strictly isolated while targetSdk == 36.
        if (targetSdk >= API_37_FUTURE && sdkInt >= API_37_FUTURE) {
            perms.add(FUTURE_ACCESS_LOCAL_NETWORK)
        }
        return perms
    }

    fun optionalSsidPermission(): String = Manifest.permission.ACCESS_FINE_LOCATION

    fun evaluate(context: Context): LanPermissionStatus {
        val appContext = context.applicationContext
        val granted = HashSet<String>()

        for (perm in requiredScanPermissions()) {
            if (appContext.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED) {
                granted.add(perm)
            }
        }
        if (appContext.checkSelfPermission(optionalSsidPermission()) == PackageManager.PERMISSION_GRANTED) {
            granted.add(optionalSsidPermission())
        }

        return evaluatePermissions(
            sdkInt = Build.VERSION.SDK_INT,
            grantedPermissions = granted,
            targetSdk = COMPILED_TARGET_SDK,
        )
    }

    internal fun evaluatePermissions(
        sdkInt: Int,
        grantedPermissions: Set<String>,
        targetSdk: Int = COMPILED_TARGET_SDK,
    ): LanPermissionStatus {
        val required = requiredScanPermissions(sdkInt = sdkInt, targetSdk = targetSdk)
        val missing = required.filterNot { it in grantedPermissions }
        val canReadSsid = optionalSsidPermission() in grantedPermissions
        return LanPermissionStatus(
            canScanLan = missing.isEmpty(),
            missingRequiredScanPermissions = missing,
            canReadSsid = canReadSsid,
        )
    }
}
