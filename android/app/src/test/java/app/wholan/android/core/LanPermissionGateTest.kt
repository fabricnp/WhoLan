package app.wholan.android.core

import android.Manifest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanPermissionGateTest {

    @Test
    fun scansWorkWithoutFineLocationAcrossApiLevelsAndNeverUseAccessLocalNetworkOnTarget36() {
        // API 26..32: zero runtime permissions required for LAN scanning
        val api29 = LanPermissionGate.evaluatePermissions(
            sdkInt = 29,
            grantedPermissions = emptySet(),
            targetSdk = 36,
        )
        assertTrue(api29.canScanLan)
        assertTrue(api29.missingRequiredScanPermissions.isEmpty())
        assertFalse(api29.canReadSsid)

        // API 33..36: requires NEARBY_WIFI_DEVICES only, never ACCESS_FINE_LOCATION or ACCESS_LOCAL_NETWORK
        val api36Denied = LanPermissionGate.evaluatePermissions(
            sdkInt = 36,
            grantedPermissions = setOf(Manifest.permission.ACCESS_FINE_LOCATION),
            targetSdk = 36,
        )
        assertFalse(api36Denied.canScanLan)
        assertEquals(listOf(Manifest.permission.NEARBY_WIFI_DEVICES), api36Denied.missingRequiredScanPermissions)
        assertTrue(api36Denied.canReadSsid)

        val api36GrantedNoLocation = LanPermissionGate.evaluatePermissions(
            sdkInt = 36,
            grantedPermissions = setOf(Manifest.permission.NEARBY_WIFI_DEVICES),
            targetSdk = 36,
        )
        assertTrue(api36GrantedNoLocation.canScanLan)
        assertTrue(api36GrantedNoLocation.missingRequiredScanPermissions.isEmpty())
        assertFalse(api36GrantedNoLocation.canReadSsid)

        val requiredOn36 = LanPermissionGate.requiredScanPermissions(sdkInt = 36, targetSdk = 36)
        assertFalse(requiredOn36.contains("android.permission.ACCESS_LOCAL_NETWORK"))
        assertFalse(requiredOn36.contains(Manifest.permission.ACCESS_FINE_LOCATION))
    }
}
