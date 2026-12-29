use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::guard;
use crate::probes::sweep::{build_icmp_echo_request, parse_icmp_echo_reply};
use crate::WholanError;

pub const DEFAULT_SCANNER_CONCURRENCY: usize = 80;
pub const MAX_SCANNER_CONCURRENCY: usize = 128;
pub const DEFAULT_SCANNER_TIMEOUT: Duration = Duration::from_millis(300);
pub const DEFAULT_PROGRESS_BATCH_SIZE: u32 = 256;
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Configuration for the on-demand single-host TCP port scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortScanConfig {
    pub concurrency: usize,
    pub connect_timeout: Duration,
    pub progress_batch_size: u32,
    pub progress_interval: Duration,
}

impl PortScanConfig {
    /// Creates a bounded port-scanner configuration.
    pub fn new(
        concurrency: usize,
        connect_timeout: Duration,
        progress_batch_size: u32,
        progress_interval: Duration,
    ) -> Self {
        Self {
            concurrency: concurrency.clamp(1, MAX_SCANNER_CONCURRENCY),
            connect_timeout: connect_timeout
                .clamp(Duration::from_millis(50), Duration::from_millis(5000)),
            progress_batch_size: progress_batch_size.max(1),
            progress_interval: progress_interval.max(Duration::from_millis(10)),
        }
    }
}

impl Default for PortScanConfig {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_SCANNER_CONCURRENCY,
            connect_timeout: DEFAULT_SCANNER_TIMEOUT,
            progress_batch_size: DEFAULT_PROGRESS_BATCH_SIZE,
            progress_interval: DEFAULT_PROGRESS_INTERVAL,
        }
    }
}

/// Thread-safe, race-free cancellation token for an in-flight port scan.
#[derive(Debug, Clone, Default)]
pub struct PortScanCancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl PortScanCancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals immediate cancellation to all active scanner tasks.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Returns `true` once cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Resolves immediately if cancelled, or suspends until `cancel()` is called.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn same_token(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }
}

/// Throttled progress snapshot emitted during an on-demand TCP port scan.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PortScanProgress {
    pub scanned_ports: u32,
    pub total_ports: u32,
    pub open_ports: Vec<u16>,
    pub cancelled: bool,
    pub completed: bool,
}

/// Final outcome of an on-demand single-host TCP port scan.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PortScanResult {
    pub target_ip: String,
    pub start_port: u16,
    pub end_port: u16,
    pub open_ports: Vec<u16>,
    pub scanned_ports: u32,
    pub cancelled: bool,
}

/// Foreign callback listener for coarse-grained port-scan progress updates.
#[uniffi::export(foreign)]
pub trait PortScanListener: Send + Sync {
    fn on_progress(&self, progress: PortScanProgress);
}

/// Cancellable UniFFI wrapper for running on-demand host TCP port scans.
#[derive(uniffi::Object)]
pub struct HostPortScanner {
    cancel_token: PortScanCancelToken,
}

impl Default for HostPortScanner {
    fn default() -> Self {
        Self {
            cancel_token: PortScanCancelToken::new(),
        }
    }
}

#[uniffi::export]
impl HostPortScanner {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    pub fn scan_ports(
        &self,
        target_ip: String,
        start_port: u16,
        end_port: u16,
        listener: Arc<dyn PortScanListener>,
    ) -> Result<PortScanResult, WholanError> {
        let ip = IpAddr::from_str(target_ip.trim()).map_err(|err| WholanError::InvalidIp {
            value: target_ip.clone(),
            detail: err.to_string(),
        })?;
        guard::validate_lan_addr(ip)?;

        crate::runtime::block_on(scan_host_ports(
            ip,
            start_port,
            end_port,
            PortScanConfig::default(),
            self.cancel_token.clone(),
            move |progress| listener.on_progress(progress),
        ))?
    }
}

/// Scans TCP ports `start_port..=end_port` (up to `1..=65535`) on a single
/// validated LAN IP with bounded concurrency, immediate cancellation, and
/// throttled progress emission.
pub async fn scan_host_ports<F>(
    target_ip: IpAddr,
    start_port: u16,
    end_port: u16,
    config: PortScanConfig,
    cancel_token: PortScanCancelToken,
    mut on_progress: F,
) -> Result<PortScanResult, WholanError>
where
    F: FnMut(PortScanProgress),
{
    guard::validate_lan_addr(target_ip)?;

    if start_port == 0 || start_port > end_port {
        return Err(WholanError::InvalidPortRange {
            start: start_port,
            end: end_port,
            detail: "port range must satisfy 1 <= start_port <= end_port <= 65535".to_string(),
        });
    }

    let concurrency = config.concurrency.clamp(1, MAX_SCANNER_CONCURRENCY);
    let timeout = config
        .connect_timeout
        .clamp(Duration::from_millis(50), Duration::from_millis(5000));
    let batch_size = config.progress_batch_size.max(1);
    let interval = config.progress_interval.max(Duration::from_millis(10));

    let total_ports = u32::from(end_port) - u32::from(start_port) + 1;
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut join_set: JoinSet<Option<(u16, bool)>> = JoinSet::new();

    let mut open_ports: Vec<u16> = Vec::new();
    let mut scanned_ports: u32 = 0;
    let mut last_emitted_ports: u32 = 0;
    let mut last_emitted_at = Instant::now();

    for port in start_port..=end_port {
        while let Some(joined) = join_set.try_join_next() {
            record_port_result(joined, &mut scanned_ports, &mut open_ports)?;
        }
        maybe_emit_progress(
            scanned_ports,
            total_ports,
            &mut open_ports,
            &mut last_emitted_ports,
            &mut last_emitted_at,
            batch_size,
            interval,
            cancel_token.is_cancelled(),
            &mut on_progress,
        );

        let permit = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                join_set.abort_all();
                break;
            }
            acquired = semaphore.clone().acquire_owned() => {
                acquired.map_err(|err| WholanError::Runtime {
                    detail: format!("port scanner semaphore closed: {err}"),
                })?
            }
        };

        let task_cancel = cancel_token.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let addr = SocketAddr::new(target_ip, port);
            tokio::select! {
                biased;
                _ = task_cancel.cancelled() => None,
                res = guard::guarded_tcp_connect(addr, timeout) => Some((port, res.is_ok())),
            }
        });
    }

    if cancel_token.is_cancelled() {
        join_set.abort_all();
    }

    loop {
        tokio::select! {
            biased;
            _ = cancel_token.cancelled(), if !join_set.is_empty() => {
                join_set.abort_all();
                while let Some(joined) = join_set.join_next().await {
                    record_port_result(joined, &mut scanned_ports, &mut open_ports)?;
                }
                break;
            }
            next = join_set.join_next() => {
                match next {
                    Some(joined) => {
                        record_port_result(joined, &mut scanned_ports, &mut open_ports)?;
                        maybe_emit_progress(
                            scanned_ports,
                            total_ports,
                            &mut open_ports,
                            &mut last_emitted_ports,
                            &mut last_emitted_at,
                            batch_size,
                            interval,
                            cancel_token.is_cancelled(),
                            &mut on_progress,
                        );
                    }
                    None => break,
                }
            }
        }
    }

    open_ports.sort_unstable();
    let cancelled = cancel_token.is_cancelled();

    on_progress(PortScanProgress {
        scanned_ports,
        total_ports,
        open_ports: open_ports.clone(),
        cancelled,
        completed: true,
    });

    Ok(PortScanResult {
        target_ip: target_ip.to_string(),
        start_port,
        end_port,
        open_ports,
        scanned_ports,
        cancelled,
    })
}

fn record_port_result(
    joined: Result<Option<(u16, bool)>, tokio::task::JoinError>,
    scanned_ports: &mut u32,
    open_ports: &mut Vec<u16>,
) -> Result<(), WholanError> {
    match joined {
        Ok(Some((port, is_open))) => {
            *scanned_ports += 1;
            if is_open {
                open_ports.push(port);
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) if err.is_cancelled() => Ok(()),
        Err(err) => Err(WholanError::Runtime {
            detail: format!("port scan task panicked: {err}"),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_emit_progress<F>(
    scanned_ports: u32,
    total_ports: u32,
    open_ports: &mut [u16],
    last_emitted_ports: &mut u32,
    last_emitted_at: &mut Instant,
    batch_size: u32,
    interval: Duration,
    cancelled: bool,
    on_progress: &mut F,
) where
    F: FnMut(PortScanProgress),
{
    let delta = scanned_ports.saturating_sub(*last_emitted_ports);
    if delta == 0 {
        return;
    }
    if delta >= batch_size || last_emitted_at.elapsed() >= interval {
        open_ports.sort_unstable();
        on_progress(PortScanProgress {
            scanned_ports,
            total_ports,
            open_ports: open_ports.to_vec(),
            cancelled,
            completed: false,
        });
        *last_emitted_ports = scanned_ports;
        *last_emitted_at = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[test]
    fn scanner_blocks_public_ips_and_rejects_invalid_ranges() {
        crate::runtime::block_on(async {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = crate::guard::blocked_external_attempts();

            let err = scan_host_ports(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                1,
                100,
                PortScanConfig::default(),
                PortScanCancelToken::new(),
                |_| {},
            )
            .await
            .expect_err("public IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(crate::guard::blocked_external_attempts(), before + 1);

            let zero_err = scan_host_ports(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                10,
                PortScanConfig::default(),
                PortScanCancelToken::new(),
                |_| {},
            )
            .await
            .expect_err("port 0 start must be rejected");
            assert!(matches!(zero_err, WholanError::InvalidPortRange { .. }));

            let inverted_err = scan_host_ports(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                100,
                50,
                PortScanConfig::default(),
                PortScanCancelToken::new(),
                |_| {},
            )
            .await
            .expect_err("inverted range must be rejected");
            assert!(matches!(inverted_err, WholanError::InvalidPortRange { .. }));
        })
        .expect("runtime block_on");
    }

    #[test]
    fn scanner_finds_open_local_ports_and_emits_progress() {
        crate::runtime::block_on(async {
            let listener1 = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind first test listener");
            let listener2 = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind second test listener");

            let p1 = listener1.local_addr().expect("addr1").port();
            let p2 = listener2.local_addr().expect("addr2").port();
            let start = p1.min(p2);
            let end = p1.max(p2);

            // Keep test range small even if ephemeral ports are far apart.
            let mut updates = Vec::new();

            if end - start <= 256 {
                let res = scan_host_ports(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    start,
                    end,
                    PortScanConfig::new(
                        32,
                        Duration::from_millis(120),
                        4,
                        Duration::from_millis(10),
                    ),
                    PortScanCancelToken::new(),
                    |p| updates.push(p),
                )
                .await
                .expect("scan succeeds");

                assert!(!res.cancelled);
                assert_eq!(res.scanned_ports, u32::from(end - start) + 1);
                assert!(res.open_ports.contains(&p1));
                assert!(res.open_ports.contains(&p2));
            } else {
                // Scan a small tight window around p1 if OS assigned widely separated ephemeral ports.
                drop(listener2);
                let res = scan_host_ports(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    p1,
                    p1,
                    PortScanConfig::new(
                        8,
                        Duration::from_millis(120),
                        1,
                        Duration::from_millis(10),
                    ),
                    PortScanCancelToken::new(),
                    |p| updates.push(p),
                )
                .await
                .expect("scan succeeds");
                assert!(!res.cancelled);
                assert_eq!(res.open_ports, vec![p1]);
                assert_eq!(res.scanned_ports, 1);
            }

            let last = updates.last().expect("final progress event");
            assert!(last.completed);
            assert!(!last.cancelled);
        })
        .expect("runtime block_on");
    }

    #[test]
    fn scanner_stops_promptly_when_cancelled() {
        crate::runtime::block_on(async {
            // 1. Pre-cancelled token exits immediately with 0 scanned ports.
            let pre_cancelled = PortScanCancelToken::new();
            pre_cancelled.cancel();
            let pre_res = scan_host_ports(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                1,
                1024,
                PortScanConfig::default(),
                pre_cancelled,
                |_| {},
            )
            .await
            .expect("pre-cancelled scan returns Ok");
            assert!(pre_res.cancelled);
            assert_eq!(pre_res.scanned_ports, 0);

            // 2. Mid-scan cancellation triggered deterministically on first progress event
            //    plus a 25ms safety timer in case initial sockets take longer to resolve.
            let cancel = PortScanCancelToken::new();
            let timer_cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                timer_cancel.cancel();
            });

            let cb_cancel = cancel.clone();
            let mut updates = Vec::new();
            let result = scan_host_ports(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                1,
                65535,
                PortScanConfig::new(16, Duration::from_millis(200), 1, Duration::from_millis(10)),
                cancel,
                |p| {
                    if !p.completed {
                        cb_cancel.cancel();
                    }
                    updates.push(p);
                },
            )
            .await
            .expect("cancelled scan returns Ok with partial results");

            assert!(result.cancelled);
            assert!(result.scanned_ports < 65535);
            let last = updates.last().expect("final cancelled progress event");
            assert!(last.completed);
            assert!(last.cancelled);

            // 3. UniFFI HostPortScanner wrapper propagates cancellation cleanly.
            struct TestListener(std::sync::Mutex<Vec<PortScanProgress>>);
            impl PortScanListener for TestListener {
                fn on_progress(&self, progress: PortScanProgress) {
                    if let Ok(mut guard) = self.0.lock() {
                        guard.push(progress);
                    }
                }
            }

            let scanner = HostPortScanner::new();
            assert!(!scanner.is_cancelled());
            scanner.cancel();
            assert!(scanner.is_cancelled());

            let listener = Arc::new(TestListener(std::sync::Mutex::new(Vec::new())));
            let wrapper_res = tokio::task::spawn_blocking({
                let scanner = scanner.clone();
                let listener = listener.clone();
                move || scanner.scan_ports("127.0.0.1".to_string(), 1, 100, listener)
            })
            .await
            .expect("join blocking")
            .expect("cancelled wrapper scan returns Ok");

            assert!(wrapper_res.cancelled);
            assert_eq!(wrapper_res.scanned_ports, 0);
            let events = listener.0.lock().expect("listener lock");
            assert!(events.last().is_some_and(|e| e.completed && e.cancelled));
        })
        .expect("runtime block_on");
    }

    #[test]
    fn wol_magic_packet_and_public_broadcast_guard() {
        let mac = parse_mac_bytes("aa:bb:cc:dd:ee:ff").expect("valid mac");
        let pkt = build_wol_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[0..6], &[0xff; 6]);
        assert_eq!(&pkt[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&pkt[96..102], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

        let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
        let before = crate::guard::blocked_external_attempts();
        let err = send_wake_on_lan("aa:bb:cc:dd:ee:ff".to_string(), "8.8.8.8".to_string())
            .expect_err("public WoL target must be blocked");
        assert_eq!(err, WholanError::PublicIpBlocked);
        assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
    }

    #[test]
    fn ping_session_blocks_public_ip_and_streams_local_samples() {
        struct RecordingPing(std::sync::Mutex<Vec<PingSample>>);
        impl PingListener for RecordingPing {
            fn on_ping_sample(&self, sample: PingSample) {
                if let Ok(mut g) = self.0.lock() {
                    g.push(sample);
                }
            }
        }

        let session = HostPingSession::new();
        let listener = Arc::new(RecordingPing(std::sync::Mutex::new(Vec::new())));
        {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
            let before = crate::guard::blocked_external_attempts();
            let err = session
                .start_ping("1.1.1.1".to_string(), 2, 50, listener.clone())
                .expect_err("public ping target must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
        }

        let listener_ok = Arc::new(RecordingPing(std::sync::Mutex::new(Vec::new())));
        let rt_listener = crate::runtime::block_on(async {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = l.local_addr().expect("addr").port();
            tokio::spawn(async move {
                for _ in 0..3 {
                    let _ = l.accept().await;
                }
            });
            port
        })
        .expect("bind");

        let _ = rt_listener;
        let session2 = HostPingSession::new();
        session2
            .start_ping("127.0.0.1".to_string(), 3, 20, listener_ok.clone())
            .expect("local ping succeeds");
        let samples = listener_ok.0.lock().expect("lock");
        assert!(samples.last().is_some_and(|s| s.completed && s.sent == 3));
    }

    #[test]
    fn gateway_health_and_local_dns_block_public_ips_and_parse_dns() {
        {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
            let before = crate::guard::blocked_external_attempts();
            assert_eq!(
                check_gateway_health("8.8.8.8".to_string()),
                Err(WholanError::PublicIpBlocked)
            );
            assert_eq!(
                check_local_dns("1.1.1.1".to_string(), "router.local".to_string()),
                Err(WholanError::PublicIpBlocked)
            );
            assert_eq!(crate::guard::blocked_external_attempts(), before + 2);
            assert!(!crate::guard::recent_guard_events().is_empty());
        }

        let query = build_dns_a_query(0x1234, "router.local").expect("valid DNS query");
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[4..6], &[0x00, 0x01]);
    }
}

/// Builds a 102-byte Wake-on-LAN magic packet (`6x 0xFF` + `16x MAC`).
pub fn build_wol_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0xffu8; 102];
    for chunk in pkt[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac);
    }
    pkt
}

/// Parses a 6-byte hardware MAC address from colon/hyphen/dot/compact hex format.
pub fn parse_mac_bytes(raw_mac: &str) -> Result<[u8; 6], WholanError> {
    let hex: String = raw_mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return Err(WholanError::Io {
            detail: format!("invalid MAC address '{raw_mac}'"),
        });
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|err| WholanError::Io {
            detail: format!("invalid MAC hex: {err}"),
        })?;
    }
    Ok(mac)
}

/// Sends a Wake-on-LAN UDP magic packet on port `9` to a validated LAN broadcast/host IP.
#[uniffi::export]
pub fn send_wake_on_lan(mac: String, broadcast_ip: String) -> Result<(), WholanError> {
    let mac_bytes = parse_mac_bytes(&mac)?;
    let ip = IpAddr::from_str(broadcast_ip.trim()).map_err(|err| WholanError::InvalidIp {
        value: broadcast_ip.clone(),
        detail: err.to_string(),
    })?;
    guard::validate_lan_addr(ip)?;

    let pkt = build_wol_magic_packet(mac_bytes);
    crate::runtime::block_on(async move {
        let dest = SocketAddr::new(ip, 9);
        let sock = guard::guarded_udp_socket(dest).await?;
        let _ = sock.set_broadcast(true);
        sock.send_to(&pkt, dest).await?;
        Ok::<(), WholanError>(())
    })?
}

/// Single RTT & jitter telemetry sample emitted by `HostPingSession`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PingSample {
    pub seq: u32,
    pub rtt_ms: Option<u32>,
    pub min_rtt_ms: Option<u32>,
    pub avg_rtt_ms: Option<u32>,
    pub max_rtt_ms: Option<u32>,
    pub jitter_ms: u32,
    pub sent: u32,
    pub received: u32,
    pub loss_percent: u8,
    pub completed: bool,
}

#[uniffi::export(with_foreign)]
pub trait PingListener: Send + Sync {
    fn on_ping_sample(&self, sample: PingSample);
}

/// Cancellable continuous Ping/Jitter measurement session for a validated LAN host.
#[derive(uniffi::Object)]
pub struct HostPingSession {
    cancel_token: PortScanCancelToken,
}

impl Default for HostPingSession {
    fn default() -> Self {
        Self {
            cancel_token: PortScanCancelToken::new(),
        }
    }
}

#[uniffi::export]
impl HostPingSession {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    pub fn start_ping(
        &self,
        target_ip: String,
        count: u32,
        interval_ms: u32,
        listener: Arc<dyn PingListener>,
    ) -> Result<(), WholanError> {
        let ip = IpAddr::from_str(target_ip.trim()).map_err(|err| WholanError::InvalidIp {
            value: target_ip.clone(),
            detail: err.to_string(),
        })?;
        guard::validate_lan_addr(ip)?;

        let total = count.clamp(1, 120);
        let interval = Duration::from_millis(u64::from(interval_ms.clamp(20, 5000)));
        let token = self.cancel_token.clone();

        crate::runtime::block_on(async move {
            let mut min_rtt: Option<u32> = None;
            let mut max_rtt: Option<u32> = None;
            let mut sum_rtt: u64 = 0;
            let mut received: u32 = 0;
            let mut prev_rtt: Option<u32> = None;
            let mut jitter_accum: f64 = 0.0;
            let mut sent: u32 = 0;

            for seq in 1..=total {
                if token.is_cancelled() {
                    break;
                }
                sent = seq;
                let rtt = measure_single_lan_rtt(ip, seq as u16).await;
                if let Some(ms) = rtt {
                    received += 1;
                    sum_rtt += u64::from(ms);
                    min_rtt = Some(min_rtt.map_or(ms, |m| m.min(ms)));
                    max_rtt = Some(max_rtt.map_or(ms, |m| m.max(ms)));
                    if let Some(prev) = prev_rtt {
                        let diff = ms.abs_diff(prev) as f64;
                        jitter_accum += (diff - jitter_accum) / 16.0;
                    }
                    prev_rtt = Some(ms);
                }

                let avg_rtt_ms = (received > 0).then(|| (sum_rtt / u64::from(received)) as u32);
                let loss_percent = (((sent - received) * 100) / sent).min(100) as u8;

                listener.on_ping_sample(PingSample {
                    seq,
                    rtt_ms: rtt,
                    min_rtt_ms: min_rtt,
                    avg_rtt_ms,
                    max_rtt_ms: max_rtt,
                    jitter_ms: jitter_accum.round() as u32,
                    sent,
                    received,
                    loss_percent,
                    completed: seq == total,
                });

                if seq < total {
                    tokio::select! {
                        biased;
                        _ = token.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {}
                    }
                }
            }

            if token.is_cancelled() && sent < total {
                let avg_rtt_ms = (received > 0).then(|| (sum_rtt / u64::from(received)) as u32);
                let loss_percent =
                    (((sent - received) * 100).checked_div(sent).unwrap_or(0)).min(100) as u8;
                listener.on_ping_sample(PingSample {
                    seq: sent,
                    rtt_ms: None,
                    min_rtt_ms: min_rtt,
                    avg_rtt_ms,
                    max_rtt_ms: max_rtt,
                    jitter_ms: jitter_accum.round() as u32,
                    sent,
                    received,
                    loss_percent,
                    completed: true,
                });
            }
        })
    }
}

async fn measure_single_lan_rtt(ip: IpAddr, seq: u16) -> Option<u32> {
    if let IpAddr::V4(v4) = ip {
        let target = SocketAddr::new(IpAddr::V4(v4), 0);
        if let Ok(sock) = guard::guarded_icmp_dgram_socket(target) {
            let pkt = build_icmp_echo_request(0x574C, seq);
            let started = Instant::now();
            if sock.send_to(&pkt, target).await.is_ok() {
                let mut buf = [0u8; 256];
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
                {
                    if src.ip() == ip && parse_icmp_echo_reply(&buf[..n]) == Some(seq) {
                        return Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32);
                    }
                }
            }
        }
    }

    // Fallback to fast TCP handshake/RST RTT probe on common LAN ports.
    for port in [80u16, 443, 445, 22] {
        let addr = SocketAddr::new(ip, port);
        let started = Instant::now();
        match guard::guarded_tcp_connect(addr, Duration::from_millis(350)).await {
            Ok(_) | Err(WholanError::ConnectionRefused) => {
                return Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32);
            }
            _ => {}
        }
    }
    None
}

/// Summary of local gateway reachability, admin web UI port, and DNS port 53 state.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewayHealth {
    pub gateway_ip: String,
    pub reachable: bool,
    pub rtt_ms: Option<u32>,
    pub admin_port: Option<u16>,
    pub admin_url: Option<String>,
    pub dns_udp_open: bool,
}

/// Local gateway health probe routed strictly through `guard::validate_lan_addr`.
#[uniffi::export]
pub fn check_gateway_health(gateway_ip: String) -> Result<GatewayHealth, WholanError> {
    let ip = IpAddr::from_str(gateway_ip.trim()).map_err(|err| WholanError::InvalidIp {
        value: gateway_ip.clone(),
        detail: err.to_string(),
    })?;
    guard::validate_lan_addr(ip)?;

    crate::runtime::block_on(async move {
        let rtt_ms = measure_single_lan_rtt(ip, 1).await;
        let mut admin_port = None;
        for port in [443u16, 80, 8443, 8080] {
            if guard::guarded_tcp_connect(SocketAddr::new(ip, port), Duration::from_millis(300))
                .await
                .is_ok()
            {
                admin_port = Some(port);
                break;
            }
        }
        let admin_url = admin_port.map(|p| {
            let scheme = if p == 443 || p == 8443 {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{ip}:{p}")
        });
        let dns_diag = check_local_dns_async(ip, "router.local").await;
        Ok(GatewayHealth {
            gateway_ip: ip.to_string(),
            reachable: rtt_ms.is_some() || admin_port.is_some() || dns_diag.reachable,
            rtt_ms,
            admin_port,
            admin_url,
            dns_udp_open: dns_diag.reachable,
        })
    })?
}

/// Result of querying a local LAN DNS resolver over UDP 53.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsDiagnostic {
    pub dns_ip: String,
    pub query_name: String,
    pub reachable: bool,
    pub rtt_ms: Option<u32>,
    pub rcode: Option<u8>,
    pub answer_count: u16,
}

/// Queries a local LAN DNS server on UDP 53 (blocking any public DNS IP via `guard`).
#[uniffi::export]
pub fn check_local_dns(dns_ip: String, query_name: String) -> Result<DnsDiagnostic, WholanError> {
    let ip = IpAddr::from_str(dns_ip.trim()).map_err(|err| WholanError::InvalidIp {
        value: dns_ip.clone(),
        detail: err.to_string(),
    })?;
    guard::validate_lan_addr(ip)?;

    let name = if query_name.trim().is_empty() {
        "router.local".to_string()
    } else {
        query_name.trim().to_string()
    };
    crate::runtime::block_on(async move { check_local_dns_async(ip, &name).await })
}

async fn check_local_dns_async(ip: IpAddr, query_name: &str) -> DnsDiagnostic {
    let Ok(pkt) = build_dns_a_query(0x5744, query_name) else {
        return DnsDiagnostic {
            dns_ip: ip.to_string(),
            query_name: query_name.to_string(),
            reachable: false,
            rtt_ms: None,
            rcode: None,
            answer_count: 0,
        };
    };

    let dest = SocketAddr::new(ip, 53);
    let Ok(sock) = guard::guarded_udp_socket(dest).await else {
        return DnsDiagnostic {
            dns_ip: ip.to_string(),
            query_name: query_name.to_string(),
            reachable: false,
            rtt_ms: None,
            rcode: None,
            answer_count: 0,
        };
    };

    let started = Instant::now();
    if sock.send_to(&pkt, dest).await.is_err() {
        return DnsDiagnostic {
            dns_ip: ip.to_string(),
            query_name: query_name.to_string(),
            reachable: false,
            rtt_ms: None,
            rcode: None,
            answer_count: 0,
        };
    }

    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, src))) if n >= 12 && src.ip() == ip => {
            let rtt = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
            let rcode = buf[3] & 0x0f;
            let ancount = u16::from_be_bytes([buf[6], buf[7]]);
            DnsDiagnostic {
                dns_ip: ip.to_string(),
                query_name: query_name.to_string(),
                reachable: true,
                rtt_ms: Some(rtt),
                rcode: Some(rcode),
                answer_count: ancount,
            }
        }
        _ => DnsDiagnostic {
            dns_ip: ip.to_string(),
            query_name: query_name.to_string(),
            reachable: false,
            rtt_ms: None,
            rcode: None,
            answer_count: 0,
        },
    }
}

fn build_dns_a_query(tx_id: u16, host: &str) -> Result<Vec<u8>, WholanError> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(WholanError::Io {
            detail: "DNS query name cannot be empty".to_string(),
        });
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(WholanError::Io {
                detail: "invalid DNS label".to_string(),
            });
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}
