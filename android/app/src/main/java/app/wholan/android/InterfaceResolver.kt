package app.wholan.android

import android.content.Context

/** UI-facing view of the active LAN interface resolved by the release scan core. */
data class LanInterface(val address: String?, val prefixLength: Int?, val gateway: String?, val interfaceName: String?) {
    val cidr: String? get() = if (address != null && prefixLength != null) "$address/$prefixLength" else null
}

object InterfaceResolver {
    fun resolve(context: Context): LanInterface {
        val active = app.wholan.android.core.InterfaceResolver.resolve(context)
            ?: return LanInterface(null, null, null, null)
        return LanInterface(active.hostIp, active.prefixLength, active.gatewayIp, active.interfaceName)
    }
}
