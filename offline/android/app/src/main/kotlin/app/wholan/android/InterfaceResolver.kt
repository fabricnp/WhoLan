package app.wholan.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import java.net.Inet4Address

data class LanInterface(val address: String?, val prefixLength: Int?, val gateway: String?, val interfaceName: String?) {
    val cidr: String? get() = if (address != null && prefixLength != null) "$address/$prefixLength" else null
    fun networkKey() = gateway?.let { runCatching { NetworkKey.of(it, cidr.orEmpty()) }.getOrNull() }
}

object InterfaceResolver {
    fun resolve(context: Context): LanInterface {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = manager.activeNetwork ?: return LanInterface(null, null, null, null)
        val caps = manager.getNetworkCapabilities(network) ?: return LanInterface(null, null, null, null)
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return LanInterface(null, null, null, null)
        val links: LinkProperties = manager.getLinkProperties(network) ?: return LanInterface(null, null, null, null)
        val local = links.linkAddresses.firstOrNull { it.address is Inet4Address }
        val gateway = links.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress
        return LanInterface(local?.address?.hostAddress, local?.prefixLength, gateway, links.interfaceName)
    }
}
