package app.wholan.android.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import java.net.Inet4Address

/**
 * Resolved local Wi-Fi / LAN interface metadata passed to Rust and Room persistence.
 */
data class ActiveLanInterface(
    val hostIp: String,
    val networkCidr: String,
    val prefixLength: Int,
    val gatewayIp: String?,
    val interfaceName: String?,
)

internal enum class LinkTransportKind {
    WIFI,
    ETHERNET,
    OTHER,
}

internal data class LinkCandidate(
    val transport: LinkTransportKind,
    val isNotVpn: Boolean,
    val isActiveDefault: Boolean,
    val interfaceName: String?,
    val ipv4Addresses: List<Pair<String, Int>>,
    val defaultRouteGateways: List<String>,
    val dhcpServerAddress: String?,
)

/**
 * Reads the active non-VPN Wi-Fi (or fallback Ethernet) IPv4 address, CIDR prefix,
 * network CIDR, and gateway from Android `ConnectivityManager` + `LinkProperties`.
 */
object InterfaceResolver {

    fun resolve(context: Context): ActiveLanInterface? {
        val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
            ?: return null

        val active = cm.activeNetwork
        val seen = LinkedHashSet<Network>()
        if (active != null) {
            seen.add(active)
        }
        @Suppress("DEPRECATION")
        cm.allNetworks.forEach { seen.add(it) }

        val candidates = seen.mapNotNull { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@mapNotNull null
            val lp = cm.getLinkProperties(network) ?: return@mapNotNull null
            buildCandidate(caps, lp, isActiveDefault = (network == active))
        }

        return selectBestInterface(candidates)
    }

    internal fun buildCandidate(
        caps: NetworkCapabilities,
        lp: LinkProperties,
        isActiveDefault: Boolean,
    ): LinkCandidate {
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> LinkTransportKind.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> LinkTransportKind.ETHERNET
            else -> LinkTransportKind.OTHER
        }
        val isNotVpn = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)

        val ipv4Addrs = lp.linkAddresses.mapNotNull { linkAddr ->
            val addr = linkAddr.address as? Inet4Address ?: return@mapNotNull null
            val host = addr.hostAddress ?: return@mapNotNull null
            if (!isUsableLocalIpv4(host) || linkAddr.prefixLength !in 1..32) return@mapNotNull null
            host to linkAddr.prefixLength
        }

        val gateways = lp.routes.mapNotNull { route ->
            if (!route.isDefaultRoute) return@mapNotNull null
            val gw = route.gateway as? Inet4Address ?: return@mapNotNull null
            val host = gw.hostAddress ?: return@mapNotNull null
            if (host == "0.0.0.0") null else host
        }

        val dhcpServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            lp.dhcpServerAddress?.hostAddress?.takeIf { it != "0.0.0.0" }
        } else {
            null
        }

        return LinkCandidate(
            transport = transport,
            isNotVpn = isNotVpn,
            isActiveDefault = isActiveDefault,
            interfaceName = lp.interfaceName,
            ipv4Addresses = ipv4Addrs,
            defaultRouteGateways = gateways,
            dhcpServerAddress = dhcpServer,
        )
    }

    internal fun selectBestInterface(candidates: List<LinkCandidate>): ActiveLanInterface? {
        val prioritized = candidates
            .filter {
                it.transport != LinkTransportKind.OTHER &&
                    it.isNotVpn &&
                    it.ipv4Addresses.isNotEmpty()
            }
            .sortedWith(
                compareByDescending<LinkCandidate> { it.transport == LinkTransportKind.WIFI }
                    .thenByDescending { it.isActiveDefault }
                    .thenByDescending { hasRfc1918Address(it.ipv4Addresses) }
            )

        val best = prioritized.firstOrNull() ?: return null
        val (hostIp, prefixLength) = selectPreferredIpv4(best.ipv4Addresses) ?: return null
        val networkCidr = computeNetworkCidr(hostIp, prefixLength) ?: return null
        val gateway = best.defaultRouteGateways.firstOrNull { isUsableLocalIpv4(it) }
            ?: best.dhcpServerAddress?.takeIf { isUsableLocalIpv4(it) }

        return ActiveLanInterface(
            hostIp = hostIp,
            networkCidr = networkCidr,
            prefixLength = prefixLength,
            gatewayIp = gateway,
            interfaceName = best.interfaceName,
        )
    }

    /**
     * Pure IPv4 CIDR network calculator (`192.168.1.42`, `24` -> `"192.168.1.0/24"`)
     * operating purely syntactically without DNS resolution.
     */
    fun computeNetworkCidr(ipv4: String, prefixLength: Int): String? {
        if (prefixLength !in 1..32) return null
        val raw = parseIpv4ToUInt32(ipv4) ?: return null
        val mask = if (prefixLength == 32) {
            0xFFFF_FFFFL
        } else {
            (0xFFFF_FFFFL shl (32 - prefixLength)) and 0xFFFF_FFFFL
        }
        val network = raw and mask
        return "${formatUInt32Ipv4(network)}/$prefixLength"
    }

    internal fun isUsableLocalIpv4(ipv4: String): Boolean {
        val octets = parseIpv4Octets(ipv4) ?: return false
        val o0 = octets[0]
        val o1 = octets[1]
        val isRfc1918 = o0 == 10 ||
            (o0 == 172 && o1 in 16..31) ||
            (o0 == 192 && o1 == 168)
        val isLinkLocal = o0 == 169 && o1 == 254
        return isRfc1918 || isLinkLocal
    }

    private fun hasRfc1918Address(addrs: List<Pair<String, Int>>): Boolean =
        addrs.any { (ip, _) -> isRfc1918(ip) }

    private fun selectPreferredIpv4(addrs: List<Pair<String, Int>>): Pair<String, Int>? {
        return addrs.firstOrNull { (ip, _) -> isRfc1918(ip) } ?: addrs.firstOrNull()
    }

    private fun isRfc1918(ipv4: String): Boolean {
        val octets = parseIpv4Octets(ipv4) ?: return false
        return octets[0] == 10 ||
            (octets[0] == 172 && octets[1] in 16..31) ||
            (octets[0] == 192 && octets[1] == 168)
    }

    private fun parseIpv4Octets(ipv4: String): IntArray? {
        val parts = ipv4.trim().split('.')
        if (parts.size != 4) return null
        val out = IntArray(4)
        for (i in 0..3) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            val value = part.toIntOrNull() ?: return null
            if (value !in 0..255) return null
            out[i] = value
        }
        return out
    }

    private fun parseIpv4ToUInt32(ipv4: String): Long? {
        val o = parseIpv4Octets(ipv4) ?: return null
        return ((o[0].toLong() shl 24) or
            (o[1].toLong() shl 16) or
            (o[2].toLong() shl 8) or
            o[3].toLong()) and 0xFFFF_FFFFL
    }

    private fun formatUInt32Ipv4(raw: Long): String {
        val a = (raw ushr 24) and 0xFF
        val b = (raw ushr 16) and 0xFF
        val c = (raw ushr 8) and 0xFF
        val d = raw and 0xFF
        return "$a.$b.$c.$d"
    }
}
