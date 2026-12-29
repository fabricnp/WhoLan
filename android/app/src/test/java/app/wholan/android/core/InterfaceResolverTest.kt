package app.wholan.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InterfaceResolverTest {

    @Test
    fun computesNetworkCidrsAcrossStandardAndLargeSubnets() {
        assertEquals("192.168.1.0/24", InterfaceResolver.computeNetworkCidr("192.168.1.42", 24))
        assertEquals("10.12.0.0/16", InterfaceResolver.computeNetworkCidr("10.12.34.56", 16))
        assertEquals("172.16.40.0/22", InterfaceResolver.computeNetworkCidr("172.16.42.19", 22))
        assertEquals("192.168.50.4/30", InterfaceResolver.computeNetworkCidr("192.168.50.6", 30))
        assertEquals("192.168.1.10/32", InterfaceResolver.computeNetworkCidr("192.168.1.10", 32))

        assertNull(InterfaceResolver.computeNetworkCidr("192.168.1.1", 0))
        assertNull(InterfaceResolver.computeNetworkCidr("192.168.1.1", 33))
        assertNull(InterfaceResolver.computeNetworkCidr("999.168.1.1", 24))
    }

    @Test
    fun prefersNonVpnActiveWifiWithRfc1918AndResolvesGateway() {
        val vpnTunnel = LinkCandidate(
            transport = LinkTransportKind.WIFI,
            isNotVpn = false,
            isActiveDefault = true,
            interfaceName = "tun0",
            ipv4Addresses = listOf("10.8.0.2" to 24),
            defaultRouteGateways = listOf("10.8.0.1"),
            dhcpServerAddress = null,
        )
        val ethernetBackup = LinkCandidate(
            transport = LinkTransportKind.ETHERNET,
            isNotVpn = true,
            isActiveDefault = false,
            interfaceName = "eth0",
            ipv4Addresses = listOf("10.0.0.50" to 24),
            defaultRouteGateways = listOf("10.0.0.1"),
            dhcpServerAddress = null,
        )
        val wifiInterface = LinkCandidate(
            transport = LinkTransportKind.WIFI,
            isNotVpn = true,
            isActiveDefault = false,
            interfaceName = "wlan0",
            ipv4Addresses = listOf("169.254.12.34" to 16, "192.168.50.77" to 24),
            defaultRouteGateways = emptyList(),
            dhcpServerAddress = "192.168.50.1",
        )

        val resolved = InterfaceResolver.selectBestInterface(
            listOf(vpnTunnel, ethernetBackup, wifiInterface)
        )
        assertEquals(
            ActiveLanInterface(
                hostIp = "192.168.50.77",
                networkCidr = "192.168.50.0/24",
                prefixLength = 24,
                gatewayIp = "192.168.50.1",
                interfaceName = "wlan0",
            ),
            resolved,
        )
    }

    @Test
    fun returnsNullWhenOnlyVpnOrNonLanInterfacesExist() {
        val vpnOnly = LinkCandidate(
            transport = LinkTransportKind.WIFI,
            isNotVpn = false,
            isActiveDefault = true,
            interfaceName = "tun0",
            ipv4Addresses = listOf("10.9.0.2" to 24),
            defaultRouteGateways = emptyList(),
            dhcpServerAddress = null,
        )
        assertNull(InterfaceResolver.selectBestInterface(listOf(vpnOnly)))
    }
}
