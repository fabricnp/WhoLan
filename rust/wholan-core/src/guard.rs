use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};

use crate::WholanError;

const MAX_GUARD_AUDIT_EVENTS: usize = 64;

static BLOCKED_EXTERNAL_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static GUARD_AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);
static GUARD_AUDIT_LOG: Mutex<VecDeque<GuardAuditEntry>> = Mutex::new(VecDeque::new());

/// Single blocked external socket/address attempt recorded by the LAN guard.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GuardAuditEntry {
    pub seq: u64,
    pub target_ip: String,
    pub reason: String,
}

#[cfg(test)]
pub(crate) static BLOCKED_COUNTER_TEST_GATE: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Returns the cumulative count of blocked non-LAN socket/address attempts.
#[uniffi::export]
pub fn blocked_external_attempts() -> u64 {
    BLOCKED_EXTERNAL_ATTEMPTS.load(Ordering::SeqCst)
}

/// Returns up to 64 most recent blocked external attempts (newest first).
#[uniffi::export]
pub fn recent_guard_events() -> Vec<GuardAuditEntry> {
    GUARD_AUDIT_LOG
        .lock()
        .map(|log| log.iter().rev().cloned().collect())
        .unwrap_or_default()
}

/// Validates that `ip` belongs strictly to an allowed RFC-1918, link-local,
/// loopback, limited broadcast, or local mDNS/SSDP multicast address.
///
/// Any other IP increments `blocked_external_attempts` and returns
/// `Err(WholanError::PublicIpBlocked)`.
pub fn validate_lan_addr(ip: IpAddr) -> Result<(), WholanError> {
    if is_allowed_lan_ip(ip) {
        Ok(())
    } else {
        BLOCKED_EXTERNAL_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
        let seq = GUARD_AUDIT_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut log) = GUARD_AUDIT_LOG.lock() {
            if log.len() >= MAX_GUARD_AUDIT_EVENTS {
                log.pop_front();
            }
            log.push_back(GuardAuditEntry {
                seq,
                target_ip: ip.to_string(),
                reason: "Public or non-LAN IP blocked".to_string(),
            });
        }
        Err(WholanError::PublicIpBlocked)
    }
}

#[inline]
const fn is_allowed_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_lan_ipv4(v4),
        IpAddr::V6(v6) => is_allowed_lan_ipv6(v6),
    }
}

#[inline]
const fn is_allowed_lan_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 10.0.0.0/8 (RFC-1918)
    let is_10 = o[0] == 10;
    // 172.16.0.0/12 (RFC-1918)
    let is_172_16 = o[0] == 172 && o[1] >= 16 && o[1] <= 31;
    // 192.168.0.0/16 (RFC-1918)
    let is_192_168 = o[0] == 192 && o[1] == 168;
    // 169.254.0.0/16 (Link-local)
    let is_link_local = o[0] == 169 && o[1] == 254;
    // 127.0.0.0/8 (Loopback)
    let is_loopback = o[0] == 127;
    // 255.255.255.255 (Limited broadcast)
    let is_broadcast = o[0] == 255 && o[1] == 255 && o[2] == 255 && o[3] == 255;
    // 224.0.0.251 (mDNS IPv4 multicast)
    let is_mdns = o[0] == 224 && o[1] == 0 && o[2] == 0 && o[3] == 251;
    // 239.255.255.250 (SSDP IPv4 multicast)
    let is_ssdp = o[0] == 239 && o[1] == 255 && o[2] == 255 && o[3] == 250;

    is_10
        || is_172_16
        || is_192_168
        || is_link_local
        || is_loopback
        || is_broadcast
        || is_mdns
        || is_ssdp
}

#[inline]
const fn is_allowed_lan_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    // fe80::/10 (Link-local unicast)
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    // fc00::/7 (Unique Local Address)
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    // ff02::fb (mDNS IPv6 multicast)
    let is_mdns = s[0] == 0xff02
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && s[6] == 0
        && s[7] == 0x00fb;
    // ff02::c (SSDP IPv6 multicast)
    let is_ssdp = s[0] == 0xff02
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && s[6] == 0
        && s[7] == 0x000c;

    is_link_local || is_ula || is_mdns || is_ssdp
}

/// Connects a TCP stream exclusively to a validated LAN/local `SocketAddr`
/// with a bounded connect timeout.
pub async fn guarded_tcp_connect(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<TcpStream, WholanError> {
    validate_lan_addr(addr.ip())?;

    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err(WholanError::ConnectionRefused)
        }
        Ok(Err(err)) => Err(WholanError::Io {
            detail: err.to_string(),
        }),
        Err(_) => Err(WholanError::TimedOut),
    }
}

/// A `tokio::net::UdpSocket` wrapper that enforces `validate_lan_addr` on
/// construction and on every outbound destination or multicast join.
#[derive(Debug)]
pub struct GuardedUdpSocket {
    inner: UdpSocket,
}

impl GuardedUdpSocket {
    /// Sends datagram bytes to `target` after re-validating that `target.ip()`
    /// is an allowed LAN address.
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, WholanError> {
        validate_lan_addr(target.ip())?;
        self.inner
            .send_to(buf, target)
            .await
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Connects the UDP socket to a validated LAN `target`.
    pub async fn connect(&self, target: SocketAddr) -> Result<(), WholanError> {
        validate_lan_addr(target.ip())?;
        self.inner
            .connect(target)
            .await
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Sends data on an already connected guarded UDP socket.
    pub async fn send(&self, buf: &[u8]) -> Result<usize, WholanError> {
        self.inner.send(buf).await.map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })
    }

    /// Receives a datagram and the sender address.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), WholanError> {
        self.inner
            .recv_from(buf)
            .await
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Returns the locally bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, WholanError> {
        self.inner.local_addr().map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })
    }

    /// Enables or disables `SO_BROADCAST`.
    pub fn set_broadcast(&self, broadcast: bool) -> Result<(), WholanError> {
        self.inner
            .set_broadcast(broadcast)
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Joins an allowed LAN IPv4 multicast group (e.g. mDNS `224.0.0.251` or SSDP `239.255.255.250`).
    pub fn join_multicast_v4(
        &self,
        multiaddr: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> Result<(), WholanError> {
        validate_lan_addr(IpAddr::V4(multiaddr))?;
        self.inner
            .join_multicast_v4(multiaddr, interface)
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Joins an allowed LAN IPv6 multicast group (e.g. `ff02::fb` or `ff02::c`).
    pub fn join_multicast_v6(
        &self,
        multiaddr: &Ipv6Addr,
        interface: u32,
    ) -> Result<(), WholanError> {
        validate_lan_addr(IpAddr::V6(*multiaddr))?;
        self.inner
            .join_multicast_v6(multiaddr, interface)
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }

    /// Sets the IPv4 multicast TTL on the underlying UDP socket.
    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> Result<(), WholanError> {
        self.inner
            .set_multicast_ttl_v4(ttl)
            .map_err(|err| WholanError::Io {
                detail: err.to_string(),
            })
    }
}

/// Constructs a non-blocking `GuardedUdpSocket` scoped to the address family
/// of `target` after validating `target.ip()` through `validate_lan_addr`.
pub async fn guarded_udp_socket(target: SocketAddr) -> Result<GuardedUdpSocket, WholanError> {
    guarded_udp_socket_bound(0, target).await
}

/// Constructs a non-blocking `GuardedUdpSocket` bound to `local_port` (with
/// `SO_REUSEADDR` and best-effort `SO_REUSEPORT` on Unix/Android) after
/// validating `target.ip()` through `validate_lan_addr`.
pub async fn guarded_udp_socket_bound(
    local_port: u16,
    target: SocketAddr,
) -> Result<GuardedUdpSocket, WholanError> {
    validate_lan_addr(target.ip())?;

    let socket = Socket::new(
        Domain::for_address(target),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .map_err(|err| WholanError::Io {
        detail: err.to_string(),
    })?;
    socket
        .set_nonblocking(true)
        .map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;
    socket
        .set_reuse_address(true)
        .map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;

    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if local_port != 0 {
        let _ = socket.set_reuse_port(true);
    }

    if matches!(target.ip(), IpAddr::V4(v4) if v4.is_broadcast()) {
        socket.set_broadcast(true).map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;
    }

    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local_port)),
        SocketAddr::V6(_) => {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, local_port, 0, 0))
        }
    };
    socket
        .bind(&bind_addr.into())
        .map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;

    let std_socket: std::net::UdpSocket = socket.into();
    let tokio_socket = UdpSocket::from_std(std_socket).map_err(|err| WholanError::Io {
        detail: err.to_string(),
    })?;

    Ok(GuardedUdpSocket {
        inner: tokio_socket,
    })
}

/// Constructs a `GuardedUdpSocket` bound to `local_port`, validating both
/// `target.ip()` and optional `interface_ipv4` through `validate_lan_addr`, and
/// binding outbound IPv4 multicast traffic to `interface_ipv4` when provided.
pub async fn guarded_udp_socket_for_interface(
    local_port: u16,
    target: SocketAddr,
    interface_ipv4: Option<Ipv4Addr>,
) -> Result<GuardedUdpSocket, WholanError> {
    if let Some(iface) = interface_ipv4 {
        validate_lan_addr(IpAddr::V4(iface))?;
    }
    let socket = guarded_udp_socket_bound(local_port, target).await?;
    if let Some(iface) = interface_ipv4 {
        let sock_ref = socket2::SockRef::from(&socket.inner);
        let _ = sock_ref.set_multicast_if_v4(&iface);
    }
    Ok(socket)
}

/// Constructs a non-blocking unprivileged ICMPv4 datagram socket (`SOCK_DGRAM` +
/// `IPPROTO_ICMP`) after validating `target.ip()` through `validate_lan_addr`.
///
/// Succeeds on Linux/Android kernels permitting `ping_group_range`, and returns
/// `WholanError::Io` when disallowed by host OS permissions.
pub fn guarded_icmp_dgram_socket(target: SocketAddr) -> Result<GuardedUdpSocket, WholanError> {
    validate_lan_addr(target.ip())?;
    if !target.is_ipv4() {
        return Err(WholanError::Io {
            detail: "ICMPv4 dgram socket requires an IPv4 target".to_string(),
        });
    }

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).map_err(|err| {
        WholanError::Io {
            detail: err.to_string(),
        }
    })?;
    socket
        .set_nonblocking(true)
        .map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    socket
        .bind(&bind_addr.into())
        .map_err(|err| WholanError::Io {
            detail: err.to_string(),
        })?;

    let std_socket: std::net::UdpSocket = socket.into();
    let tokio_socket = UdpSocket::from_std(std_socket).map_err(|err| WholanError::Io {
        detail: err.to_string(),
    })?;
    Ok(GuardedUdpSocket {
        inner: tokio_socket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).expect("valid IP literal in test")
    }

    #[test]
    fn public_ips_return_public_ip_blocked_and_increment_counter() {
        let _gate = BLOCKED_COUNTER_TEST_GATE.blocking_lock();

        for blocked in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
            let before = blocked_external_attempts();
            let err = validate_lan_addr(ip(blocked)).expect_err("public IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(
                blocked_external_attempts(),
                before + 1,
                "counter must increment by 1 for {blocked}"
            );
        }
    }

    #[test]
    fn guarded_interface_and_icmp_constructors_block_public_ips() {
        crate::runtime::block_on(async {
            let _gate = BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = blocked_external_attempts();
            let err = guarded_udp_socket_for_interface(
                0,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353)),
                Some(Ipv4Addr::new(1, 1, 1, 1)),
            )
            .await
            .expect_err("public interface IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(blocked_external_attempts(), before + 1);

            let before_icmp = blocked_external_attempts();
            let icmp_err = guarded_icmp_dgram_socket(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(8, 8, 8, 8),
                0,
            )))
            .expect_err("public ICMP target must be blocked");
            assert_eq!(icmp_err, WholanError::PublicIpBlocked);
            assert_eq!(blocked_external_attempts(), before_icmp + 1);
        })
        .expect("runtime block_on");
    }

    #[test]
    fn non_allowlisted_boundary_ips_are_blocked() {
        let _gate = BLOCKED_COUNTER_TEST_GATE.blocking_lock();

        let disallowed = [
            "0.0.0.0",
            "100.64.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.2.1",
            "192.167.255.255",
            "192.169.0.1",
            "224.0.0.1",
            "239.255.255.251",
            "::",
            "::1",
            "::ffff:192.168.1.1",
            "::ffff:1.1.1.1",
            "ff02::1",
            "ff0e::1",
            "2001:4860:4860::8888",
        ];

        for addr in disallowed {
            let before = blocked_external_attempts();
            assert_eq!(
                validate_lan_addr(ip(addr)),
                Err(WholanError::PublicIpBlocked),
                "expected PublicIpBlocked for {addr}"
            );
            assert_eq!(blocked_external_attempts(), before + 1);
        }
    }

    #[test]
    fn allowed_lan_and_multicast_ips_pass_without_incrementing_counter() {
        let _gate = BLOCKED_COUNTER_TEST_GATE.blocking_lock();
        let before = blocked_external_attempts();

        let allowed = [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.0.1",
            "169.254.255.254",
            "127.0.0.1",
            "127.0.1.1",
            "255.255.255.255",
            "224.0.0.251",
            "239.255.255.250",
            "fe80::1",
            "febf::1234",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::fb",
            "ff02::c",
        ];

        for addr in allowed {
            assert_eq!(
                validate_lan_addr(ip(addr)),
                Ok(()),
                "expected LAN IP {addr} to pass"
            );
        }
        assert_eq!(blocked_external_attempts(), before);
    }

    #[test]
    fn guarded_constructors_block_external_addresses() {
        let rt = crate::runtime::shared_runtime().expect("shared runtime");
        rt.block_on(async {
            let _gate = BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = blocked_external_attempts();

            let tcp_err = guarded_tcp_connect(
                SocketAddr::new(ip("1.1.1.1"), 80),
                Duration::from_millis(50),
            )
            .await
            .expect_err("guarded_tcp_connect must block 1.1.1.1");
            assert_eq!(tcp_err, WholanError::PublicIpBlocked);

            let udp_err = guarded_udp_socket(SocketAddr::new(ip("8.8.8.8"), 53))
                .await
                .expect_err("guarded_udp_socket must block 8.8.8.8");
            assert_eq!(udp_err, WholanError::PublicIpBlocked);

            let udp_v6_err = guarded_udp_socket(SocketAddr::new(ip("2606:4700::1111"), 443))
                .await
                .expect_err("guarded_udp_socket must block 2606:4700::1111");
            assert_eq!(udp_v6_err, WholanError::PublicIpBlocked);

            assert_eq!(blocked_external_attempts(), before + 3);

            // Even a socket created for an allowed LAN address cannot send_to a public IP.
            let lan_udp = guarded_udp_socket(SocketAddr::new(ip("127.0.0.1"), 0))
                .await
                .expect("loopback UDP socket");
            let send_err = lan_udp
                .send_to(b"ping", SocketAddr::new(ip("8.8.8.8"), 53))
                .await
                .expect_err("send_to must block public IP");
            assert_eq!(send_err, WholanError::PublicIpBlocked);
            assert_eq!(blocked_external_attempts(), before + 4);
        });
    }
}
