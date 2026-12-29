use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

use crate::guard;
use crate::WholanError;

pub const MAX_SWEEP_HOSTS: usize = 1024;
pub const MIN_EFFECTIVE_PREFIX: u8 = 22;
pub const MIN_SWEEP_CONCURRENCY: usize = 64;
pub const MAX_SWEEP_CONCURRENCY: usize = 96;
pub const DEFAULT_SWEEP_CONCURRENCY: usize = 80;
pub const MIN_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_millis(350);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
pub const DEFAULT_ICMP_TIMEOUT: Duration = Duration::from_millis(250);

/// High-signal Stage-1 anchor ports spanning routers/IoT, HTTPS, Windows/NAS,
/// RTSP cameras, and iOS Lockdown so silent `/24` sweeps finish under 3.5s.
pub const ANCHOR_TCP_PORTS: [u16; 5] = [80, 443, 445, 554, 62078];

/// 16 high-signal LAN service/device TCP ports probed during the host sweep.
pub const SIGNATURE_TCP_PORTS: [u16; 16] = [
    22, 53, 80, 139, 443, 445, 554, 631, 3000, 5000, 8001, 8008, 8080, 8443, 9100, 62078,
];

/// Extended high-signal TCP ports (AFP, MQTT, RDP, WSDAPI, ADB Wi-Fi, Roku ECP)
/// probed ONLY on already-confirmed live or hinted hosts so silent IPs incur zero overhead.
pub const EXTENDED_LIVE_HOST_PORTS: [u16; 6] = [548, 1883, 3389, 5357, 5555, 8060];

/// Configuration for concurrent TCP sweep probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepConfig {
    pub concurrency: usize,
    pub connect_timeout: Duration,
}

impl SweepConfig {
    /// Creates a sweep configuration clamped to safe concurrency (`64..=96`)
    /// and connect timeout (`250ms..=350ms`) bounds.
    pub fn new(concurrency: usize, connect_timeout: Duration) -> Self {
        Self {
            concurrency: concurrency.clamp(MIN_SWEEP_CONCURRENCY, MAX_SWEEP_CONCURRENCY),
            connect_timeout: connect_timeout.clamp(MIN_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT),
        }
    }
}

impl Default for SweepConfig {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_SWEEP_CONCURRENCY,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

/// Result of safely expanding a LAN CIDR for sweeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedCidr {
    pub hosts: Vec<Ipv4Addr>,
    pub effective_cidr: String,
    pub clamped: bool,
}

/// Per-host reachability and signature port findings from a subnet sweep.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostSweepResult {
    pub ip: String,
    pub alive: bool,
    pub rtt_ms: Option<u32>,
    pub open_ports: Vec<u16>,
    pub refused_ports_count: u16,
}

/// Summary of a bounded subnet sweep.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SweepReport {
    pub cidr: String,
    pub effective_cidr: String,
    pub total_hosts_probed: u32,
    pub clamped: bool,
    pub hosts: Vec<HostSweepResult>,
}

/// Parses an IPv4 CIDR (e.g., `192.168.1.0/24`), validates that it targets an
/// allowed LAN block, and expands host IPs while clamping prefix length to `/22`
/// (`<= 1,024` hosts) to prevent OOM on `/16` or `/8` inputs.
pub fn expand_lan_cidr(cidr: &str) -> Result<ExpandedCidr, WholanError> {
    let trimmed = cidr.trim();
    let (ip_part, prefix_part) =
        trimmed
            .split_once('/')
            .ok_or_else(|| WholanError::InvalidCidr {
                cidr: cidr.to_string(),
                detail: "missing '/' prefix separator".to_string(),
            })?;

    if prefix_part.contains('/') {
        return Err(WholanError::InvalidCidr {
            cidr: cidr.to_string(),
            detail: "multiple '/' separators".to_string(),
        });
    }

    let ip = Ipv4Addr::from_str(ip_part).map_err(|err| WholanError::InvalidCidr {
        cidr: cidr.to_string(),
        detail: format!("invalid IPv4 address: {err}"),
    })?;

    let prefix: u8 = prefix_part
        .parse()
        .map_err(|err| WholanError::InvalidCidr {
            cidr: cidr.to_string(),
            detail: format!("invalid prefix length: {err}"),
        })?;

    if prefix == 0 || prefix > 32 {
        return Err(WholanError::InvalidCidr {
            cidr: cidr.to_string(),
            detail: "prefix length must be within 1..=32".to_string(),
        });
    }

    // Validate the supplied address first before expanding any subnet range.
    guard::validate_lan_addr(IpAddr::V4(ip))?;

    let clamped = prefix < MIN_EFFECTIVE_PREFIX;
    let effective_prefix = prefix.max(MIN_EFFECTIVE_PREFIX);
    let host_bits = 32 - effective_prefix;
    let mask = if effective_prefix == 0 {
        0
    } else {
        !0u32 << host_bits
    };
    let network_u32 = u32::from(ip) & mask;
    let total_addrs = 1u32 << host_bits;
    let broadcast_u32 = network_u32 | (total_addrs - 1);

    let (first_host, last_host) = if effective_prefix == 32 {
        (network_u32, network_u32)
    } else if effective_prefix == 31 {
        (network_u32, broadcast_u32)
    } else {
        (network_u32 + 1, broadcast_u32 - 1)
    };

    let host_count = (last_host - first_host + 1) as usize;
    debug_assert!(host_count <= MAX_SWEEP_HOSTS);

    let mut hosts = Vec::with_capacity(host_count.min(MAX_SWEEP_HOSTS));
    for raw in first_host..=last_host {
        if hosts.len() >= MAX_SWEEP_HOSTS {
            break;
        }
        let addr = Ipv4Addr::from(raw);
        guard::validate_lan_addr(IpAddr::V4(addr))?;
        hosts.push(addr);
    }

    let effective_network = Ipv4Addr::from(network_u32);
    Ok(ExpandedCidr {
        hosts,
        effective_cidr: format!("{effective_network}/{effective_prefix}"),
        clamped,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Open { ip: IpAddr, port: u16, rtt_ms: u32 },
    Refused { ip: IpAddr, rtt_ms: u32 },
    Unreachable { ip: IpAddr },
}

#[derive(Debug, Default)]
struct HostProbeAcc {
    min_rtt_ms: Option<u32>,
    open_ports: Vec<u16>,
    refused_ports_count: u16,
}

impl HostProbeAcc {
    fn apply(&mut self, outcome: ProbeOutcome) {
        match outcome {
            ProbeOutcome::Open { port, rtt_ms, .. } => {
                self.min_rtt_ms = Some(self.min_rtt_ms.map_or(rtt_ms, |m| m.min(rtt_ms)));
                self.open_ports.push(port);
            }
            ProbeOutcome::Refused { rtt_ms, .. } => {
                self.min_rtt_ms = Some(self.min_rtt_ms.map_or(rtt_ms, |m| m.min(rtt_ms)));
                self.refused_ports_count = self.refused_ports_count.saturating_add(1);
            }
            ProbeOutcome::Unreachable { .. } => {}
        }
    }

    fn is_alive(&self) -> bool {
        !self.open_ports.is_empty() || self.refused_ports_count > 0
    }
}

fn classify_connect_result(
    ip: IpAddr,
    port: u16,
    elapsed: Duration,
    result: Result<tokio::net::TcpStream, WholanError>,
) -> Result<ProbeOutcome, WholanError> {
    let rtt_ms = elapsed.as_millis().min(u32::MAX as u128) as u32;
    match result {
        Ok(_stream) => Ok(ProbeOutcome::Open { ip, port, rtt_ms }),
        Err(WholanError::ConnectionRefused) => Ok(ProbeOutcome::Refused { ip, rtt_ms }),
        Err(WholanError::PublicIpBlocked) => Err(WholanError::PublicIpBlocked),
        Err(WholanError::TimedOut) | Err(WholanError::Io { .. }) => {
            Ok(ProbeOutcome::Unreachable { ip })
        }
        Err(other) => Err(other),
    }
}

async fn probe_single_port(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> Result<ProbeOutcome, WholanError> {
    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();
    let res = guard::guarded_tcp_connect(addr, timeout).await;
    classify_connect_result(ip, port, started.elapsed(), res)
}

/// Sweeps all expanded LAN hosts in `cidr` across the 16 signature TCP ports
/// using a bounded semaphore (`64..=96` permits) and `250..=350ms` connect timeouts.
pub async fn sweep_subnet(cidr: &str, config: SweepConfig) -> Result<SweepReport, WholanError> {
    let expanded = expand_lan_cidr(cidr)?;
    let ips: Vec<IpAddr> = expanded.hosts.iter().copied().map(IpAddr::V4).collect();
    let hosts = sweep_targets(&ips, &SIGNATURE_TCP_PORTS, config).await?;

    Ok(SweepReport {
        cidr: cidr.trim().to_string(),
        effective_cidr: expanded.effective_cidr,
        total_hosts_probed: ips.len() as u32,
        clamped: expanded.clamped,
        hosts,
    })
}

/// UniFFI-exported synchronous entry point running `sweep_subnet` on the shared
/// clamped Tokio runtime.
#[uniffi::export]
pub fn run_lan_sweep(cidr: String) -> Result<SweepReport, WholanError> {
    crate::runtime::block_on(sweep_subnet(&cidr, SweepConfig::default()))?
}

/// Executes a bounded-concurrency TCP probe matrix over explicit LAN `ips` and
/// `ports`, validating every address through `guard::validate_lan_addr`.
pub async fn sweep_targets(
    ips: &[IpAddr],
    ports: &[u16],
    config: SweepConfig,
) -> Result<Vec<HostSweepResult>, WholanError> {
    for &ip in ips {
        guard::validate_lan_addr(ip)?;
    }
    if ips.is_empty() || ports.is_empty() {
        return Ok(Vec::new());
    }

    let concurrency = config
        .concurrency
        .clamp(MIN_SWEEP_CONCURRENCY, MAX_SWEEP_CONCURRENCY);
    let timeout = config
        .connect_timeout
        .clamp(MIN_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT);

    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut join_set: JoinSet<Result<ProbeOutcome, WholanError>> = JoinSet::new();
    let mut states: BTreeMap<IpAddr, HostProbeAcc> = BTreeMap::new();

    for &ip in ips {
        for &port in ports {
            while let Some(joined) = join_set.try_join_next() {
                record_joined(&mut states, joined)?;
            }

            let permit =
                semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|err| WholanError::Runtime {
                        detail: format!("sweep semaphore closed: {err}"),
                    })?;

            join_set.spawn(async move {
                let _permit = permit;
                probe_single_port(ip, port, timeout).await
            });
        }
    }

    while let Some(joined) = join_set.join_next().await {
        record_joined(&mut states, joined)?;
    }

    let mut results = Vec::new();
    for (ip, mut acc) in states {
        if acc.is_alive() {
            acc.open_ports.sort_unstable();
            results.push(HostSweepResult {
                ip: ip.to_string(),
                alive: true,
                rtt_ms: acc.min_rtt_ms,
                open_ports: acc.open_ports,
                refused_ports_count: acc.refused_ports_count,
            });
        }
    }
    Ok(results)
}

/// Computes the RFC 1071 one's-complement internet checksum for ICMP payloads.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let Some(&odd) = remainder.first() {
        sum = sum.wrapping_add(u32::from(odd) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a 16-byte ICMPv4 Echo Request packet (`type=8, code=0`) with checksum.
pub fn build_icmp_echo_request(identifier: u16, sequence: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0; // Code 0
    pkt[4..6].copy_from_slice(&identifier.to_be_bytes());
    pkt[6..8].copy_from_slice(&sequence.to_be_bytes());
    pkt[8..16].copy_from_slice(b"WHOLAN01");
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Parses an ICMPv4 Echo Reply (`type=0, code=0`), handling both stripped-header
/// Linux/Android `SOCK_DGRAM` ICMP replies and raw IPv4-prefixed packets, and
/// returns the echoed sequence number.
pub fn parse_icmp_echo_reply(packet: &[u8]) -> Option<u16> {
    if packet.len() < 8 {
        return None;
    }
    let icmp_slice = if (packet[0] >> 4) == 4 && packet.len() >= 28 && packet[9] == 1 {
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        if ihl < 20 || packet.len() < ihl + 8 {
            return None;
        }
        &packet[ihl..]
    } else {
        packet
    };

    if icmp_slice.len() < 8 || icmp_slice[0] != 0 || icmp_slice[1] != 0 {
        return None;
    }
    Some(u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]))
}

/// Performs unprivileged parallel ICMPv4 Echo sweeps over validated LAN IPs.
/// Gracefully returns an empty map if the host OS restricts `SOCK_DGRAM` ICMP.
pub async fn probe_icmp_hosts(
    ips: &[IpAddr],
    timeout: Duration,
) -> Result<BTreeMap<IpAddr, u32>, WholanError> {
    let mut v4_targets = Vec::new();
    for &ip in ips {
        guard::validate_lan_addr(ip)?;
        if let IpAddr::V4(v4) = ip {
            if !v4_targets.contains(&v4) {
                v4_targets.push(v4);
            }
        }
    }
    if v4_targets.is_empty() {
        return Ok(BTreeMap::new());
    }

    let first_target = SocketAddr::new(IpAddr::V4(v4_targets[0]), 0);
    let socket = match guard::guarded_icmp_dgram_socket(first_target) {
        Ok(sock) => sock,
        Err(WholanError::PublicIpBlocked) => return Err(WholanError::PublicIpBlocked),
        Err(_) => return Ok(BTreeMap::new()),
    };

    let mut sent_times: Vec<Option<Instant>> = vec![None; v4_targets.len()];
    let mut expected_by_ip: BTreeMap<IpAddr, usize> = BTreeMap::new();

    for (idx, &v4) in v4_targets.iter().enumerate() {
        if idx > 0 && idx % 32 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let seq = (idx as u16).wrapping_add(1);
        let pkt = build_icmp_echo_request(0x574C, seq);
        let dest = SocketAddr::new(IpAddr::V4(v4), 0);
        let sent_at = Instant::now();
        match socket.send_to(&pkt, dest).await {
            Ok(_) => {
                sent_times[idx] = Some(sent_at);
                expected_by_ip.insert(IpAddr::V4(v4), idx);
            }
            Err(WholanError::PublicIpBlocked) => return Err(WholanError::PublicIpBlocked),
            Err(_) => {}
        }
    }

    if expected_by_ip.is_empty() {
        return Ok(BTreeMap::new());
    }

    let mut rtts: BTreeMap<IpAddr, u32> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let wave2_at = tokio::time::Instant::now()
        + timeout
            .min(Duration::from_millis(440))
            .checked_div(2)
            .unwrap_or(Duration::from_millis(220));
    let mut wave2_sent = false;
    let mut buf = [0u8; 256];

    while rtts.len() < expected_by_ip.len() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        if !wave2_sent && now >= wave2_at {
            wave2_sent = true;
            let mut sent_in_wave2 = 0usize;
            for (idx, &v4) in v4_targets.iter().enumerate() {
                let ip = IpAddr::V4(v4);
                if rtts.contains_key(&ip) {
                    continue;
                }
                if sent_in_wave2 > 0 && sent_in_wave2 % 32 == 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                sent_in_wave2 += 1;
                let seq = (idx as u16).wrapping_add(1);
                let pkt = build_icmp_echo_request(0x574C, seq);
                let dest = SocketAddr::new(ip, 0);
                let sent_at = Instant::now();
                if socket.send_to(&pkt, dest).await.is_ok() {
                    sent_times[idx] = Some(sent_at);
                }
            }
        }
        let next_stop = if !wave2_sent {
            wave2_at.min(deadline)
        } else {
            deadline
        };
        let rem = next_stop.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            continue;
        }
        match tokio::time::timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let src_ip = src.ip();
                let Some(&idx) = expected_by_ip.get(&src_ip) else {
                    continue;
                };
                let Some(reply_seq) = parse_icmp_echo_reply(&buf[..n]) else {
                    continue;
                };
                let expected_seq = (idx as u16).wrapping_add(1);
                if reply_seq == expected_seq {
                    if let Some(sent_at) = sent_times[idx] {
                        let rtt = sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        rtts.entry(src_ip).or_insert(rtt);
                    }
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                if wave2_sent {
                    break;
                }
            }
        }
    }

    Ok(rtts)
}

#[derive(Debug, Default)]
struct AdaptiveHostState {
    acc: HostProbeAcc,
    alive: bool,
    remaining_probes: usize,
    full_ports_queued: bool,
    emitted: bool,
}

/// Runs a fast, two-stage adaptive TCP sweep over `ips` that keeps `/24` scans
/// under 3.5 seconds while probing all 16 `SIGNATURE_TCP_PORTS` on every live or
/// hinted host and streaming each completed `HostSweepResult` immediately.
pub async fn sweep_targets_adaptive(
    ips: &[IpAddr],
    hinted_live: &BTreeSet<IpAddr>,
    icmp_rtts: &BTreeMap<IpAddr, u32>,
    config: SweepConfig,
    on_live_host: mpsc::Sender<HostSweepResult>,
) -> Result<Vec<HostSweepResult>, WholanError> {
    for &ip in ips {
        guard::validate_lan_addr(ip)?;
    }
    if ips.is_empty() {
        return Ok(Vec::new());
    }

    let concurrency = config
        .concurrency
        .clamp(MIN_SWEEP_CONCURRENCY, MAX_SWEEP_CONCURRENCY);
    let timeout = config
        .connect_timeout
        .clamp(MIN_CONNECT_TIMEOUT, MAX_CONNECT_TIMEOUT);

    let mut host_states: BTreeMap<IpAddr, AdaptiveHostState> = BTreeMap::new();
    let mut initial_work: Vec<(IpAddr, u16)> = Vec::new();
    let mut remaining_ports: Vec<u16> = SIGNATURE_TCP_PORTS
        .iter()
        .copied()
        .filter(|p| !ANCHOR_TCP_PORTS.contains(p))
        .collect();
    remaining_ports.extend_from_slice(&EXTENDED_LIVE_HOST_PORTS);

    for &ip in ips {
        let mut st = AdaptiveHostState::default();
        if let Some(&rtt) = icmp_rtts.get(&ip) {
            st.acc.min_rtt_ms = Some(rtt);
            st.alive = true;
        }
        if hinted_live.contains(&ip) {
            st.alive = true;
        }

        if st.alive {
            st.full_ports_queued = true;
            st.remaining_probes = SIGNATURE_TCP_PORTS.len() + EXTENDED_LIVE_HOST_PORTS.len();
            for &port in SIGNATURE_TCP_PORTS
                .iter()
                .chain(EXTENDED_LIVE_HOST_PORTS.iter())
            {
                initial_work.push((ip, port));
            }
        } else {
            st.remaining_probes = ANCHOR_TCP_PORTS.len();
            for &port in &ANCHOR_TCP_PORTS {
                initial_work.push((ip, port));
            }
        }
        host_states.insert(ip, st);
    }

    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut join_set: JoinSet<Result<ProbeOutcome, WholanError>> = JoinSet::new();
    let mut queue = std::collections::VecDeque::from(initial_work);

    loop {
        while let Some((ip, port)) = queue.pop_front() {
            while let Some(joined) = join_set.try_join_next() {
                let outcome = joined.map_err(|err| WholanError::Runtime {
                    detail: format!("adaptive sweep task failed: {err}"),
                })??;
                handle_adaptive_outcome(
                    outcome,
                    &mut host_states,
                    &remaining_ports,
                    &mut queue,
                    &on_live_host,
                )
                .await;
            }

            let permit =
                semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|err| WholanError::Runtime {
                        detail: format!("sweep semaphore closed: {err}"),
                    })?;

            join_set.spawn(async move {
                let _permit = permit;
                probe_single_port(ip, port, timeout).await
            });
        }

        if join_set.is_empty() {
            break;
        }
        if let Some(joined) = join_set.join_next().await {
            let outcome = joined.map_err(|err| WholanError::Runtime {
                detail: format!("adaptive sweep task failed: {err}"),
            })??;
            handle_adaptive_outcome(
                outcome,
                &mut host_states,
                &remaining_ports,
                &mut queue,
                &on_live_host,
            )
            .await;
        }
    }

    let mut results = Vec::new();
    for (ip, mut st) in host_states {
        if st.alive || st.acc.is_alive() {
            st.acc.open_ports.sort_unstable();
            let res = HostSweepResult {
                ip: ip.to_string(),
                alive: true,
                rtt_ms: st.acc.min_rtt_ms,
                open_ports: st.acc.open_ports,
                refused_ports_count: st.acc.refused_ports_count,
            };
            if !st.emitted {
                let _ = on_live_host.send(res.clone()).await;
            }
            results.push(res);
        }
    }
    Ok(results)
}

async fn handle_adaptive_outcome(
    outcome: ProbeOutcome,
    host_states: &mut BTreeMap<IpAddr, AdaptiveHostState>,
    remaining_ports: &[u16],
    queue: &mut std::collections::VecDeque<(IpAddr, u16)>,
    on_live_host: &mpsc::Sender<HostSweepResult>,
) {
    let ip = match outcome {
        ProbeOutcome::Open { ip, .. }
        | ProbeOutcome::Refused { ip, .. }
        | ProbeOutcome::Unreachable { ip } => ip,
    };

    let Some(st) = host_states.get_mut(&ip) else {
        return;
    };
    st.remaining_probes = st.remaining_probes.saturating_sub(1);
    st.acc.apply(outcome);

    if (st.alive || st.acc.is_alive()) && !st.full_ports_queued {
        st.alive = true;
        st.full_ports_queued = true;
        st.remaining_probes += remaining_ports.len();
        // Prioritize finishing remaining ports for confirmed live hosts ahead of cold IPs.
        for &port in remaining_ports.iter().rev() {
            queue.push_front((ip, port));
        }
    }

    if st.remaining_probes == 0 && (st.alive || st.acc.is_alive()) && !st.emitted {
        st.emitted = true;
        st.acc.open_ports.sort_unstable();
        let res = HostSweepResult {
            ip: ip.to_string(),
            alive: true,
            rtt_ms: st.acc.min_rtt_ms,
            open_ports: st.acc.open_ports.clone(),
            refused_ports_count: st.acc.refused_ports_count,
        };
        let _ = on_live_host.send(res).await;
    }
}

fn record_joined(
    states: &mut BTreeMap<IpAddr, HostProbeAcc>,
    joined: Result<Result<ProbeOutcome, WholanError>, tokio::task::JoinError>,
) -> Result<(), WholanError> {
    let outcome = joined.map_err(|err| WholanError::Runtime {
        detail: format!("sweep probe task failed: {err}"),
    })??;

    let ip = match outcome {
        ProbeOutcome::Open { ip, .. } | ProbeOutcome::Refused { ip, .. } => ip,
        ProbeOutcome::Unreachable { .. } => return Ok(()),
    };
    states.entry(ip).or_default().apply(outcome);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn cidr_expansion_24_enumerates_254_usable_hosts() {
        let expanded = expand_lan_cidr("192.168.1.0/24").expect("valid /24 CIDR");
        assert!(!expanded.clamped);
        assert_eq!(expanded.effective_cidr, "192.168.1.0/24");
        assert_eq!(expanded.hosts.len(), 254);
        assert_eq!(
            expanded.hosts.first().copied(),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            expanded.hosts.last().copied(),
            Some(Ipv4Addr::new(192, 168, 1, 254))
        );

        // Host address inside /24 masks cleanly to the same network.
        let from_host = expand_lan_cidr("192.168.1.42/24").expect("valid host/prefix CIDR");
        assert_eq!(from_host.hosts, expanded.hosts);
        assert!(!from_host.clamped);
    }

    #[test]
    fn cidr_expansion_handles_small_and_point_to_point_prefixes() {
        let single = expand_lan_cidr("192.168.1.50/32").expect("valid /32");
        assert_eq!(single.hosts, vec![Ipv4Addr::new(192, 168, 1, 50)]);
        assert!(!single.clamped);

        let p2p = expand_lan_cidr("10.0.0.0/31").expect("valid /31");
        assert_eq!(
            p2p.hosts,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 1)]
        );
        assert!(!p2p.clamped);

        let p30 = expand_lan_cidr("172.16.0.0/30").expect("valid /30");
        assert_eq!(
            p30.hosts,
            vec![Ipv4Addr::new(172, 16, 0, 1), Ipv4Addr::new(172, 16, 0, 2)]
        );
    }

    #[test]
    fn cidr_16_and_8_safety_clamping_caps_hosts_at_or_below_1024() {
        let slash_16 = expand_lan_cidr("192.168.0.0/16").expect("clamped /16");
        assert!(slash_16.clamped);
        assert_eq!(slash_16.effective_cidr, "192.168.0.0/22");
        assert!(slash_16.hosts.len() <= MAX_SWEEP_HOSTS);
        assert_eq!(slash_16.hosts.len(), 1022);
        assert_eq!(
            slash_16.hosts.first().copied(),
            Some(Ipv4Addr::new(192, 168, 0, 1))
        );
        assert_eq!(
            slash_16.hosts.last().copied(),
            Some(Ipv4Addr::new(192, 168, 3, 254))
        );

        let slash_8 = expand_lan_cidr("10.0.0.0/8").expect("clamped /8");
        assert!(slash_8.clamped);
        assert_eq!(slash_8.effective_cidr, "10.0.0.0/22");
        assert!(slash_8.hosts.len() <= MAX_SWEEP_HOSTS);
        assert_eq!(slash_8.hosts.len(), 1022);

        // Host IP in a large /16 anchors the clamped /22 neighborhood around that host.
        let anchored = expand_lan_cidr("172.16.42.10/16").expect("clamped anchored /16");
        assert!(anchored.clamped);
        assert_eq!(anchored.effective_cidr, "172.16.40.0/22");
        assert!(anchored.hosts.contains(&Ipv4Addr::new(172, 16, 42, 10)));
        assert!(anchored.hosts.len() <= MAX_SWEEP_HOSTS);
    }

    #[test]
    fn cidr_expansion_blocks_public_cidrs_and_rejects_invalid_syntax() {
        let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
        let before = crate::guard::blocked_external_attempts();

        assert_eq!(
            expand_lan_cidr("8.8.8.0/24"),
            Err(WholanError::PublicIpBlocked)
        );
        assert_eq!(crate::guard::blocked_external_attempts(), before + 1);

        assert!(matches!(
            expand_lan_cidr("192.168.1.0"),
            Err(WholanError::InvalidCidr { .. })
        ));
        assert!(matches!(
            expand_lan_cidr("192.168.1.0/0"),
            Err(WholanError::InvalidCidr { .. })
        ));
        assert!(matches!(
            expand_lan_cidr("192.168.1.0/33"),
            Err(WholanError::InvalidCidr { .. })
        ));
    }

    #[test]
    fn connection_refused_is_treated_as_alive_with_rtt() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
        let mut acc = HostProbeAcc::default();

        let outcome = classify_connect_result(
            ip,
            80,
            Duration::from_millis(4),
            Err(WholanError::ConnectionRefused),
        )
        .expect("refused outcome");
        acc.apply(outcome);

        assert!(acc.is_alive());
        assert!(acc.open_ports.is_empty());
        assert_eq!(acc.refused_ports_count, 1);
        assert_eq!(acc.min_rtt_ms, Some(4));
    }

    #[test]
    fn sweep_targets_detects_open_local_tcp_listener() {
        crate::runtime::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local test listener");
            let port = listener.local_addr().expect("listener local_addr").port();

            let results = sweep_targets(
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                &[port],
                SweepConfig::default(),
            )
            .await
            .expect("sweep targets");

            assert_eq!(results.len(), 1);
            let host = &results[0];
            assert_eq!(host.ip, "127.0.0.1");
            assert!(host.alive);
            assert!(host.rtt_ms.is_some());
            assert_eq!(host.open_ports, vec![port]);
        })
        .expect("runtime block_on");
    }

    #[test]
    fn icmp_echo_request_and_reply_roundtrip_parsing() {
        let req = build_icmp_echo_request(0x574C, 42);
        assert_eq!(req[0], 8);
        assert_eq!(req[1], 0);
        assert_eq!(internet_checksum(&req), 0);

        // Simulated Linux SOCK_DGRAM stripped ICMP Echo Reply (type=0, code=0, seq=42)
        let mut dgram_reply = req;
        dgram_reply[0] = 0;
        let csum = internet_checksum(&[dgram_reply[0], 0, 0, 0, req[4], req[5], req[6], req[7]]);
        dgram_reply[2..4].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(parse_icmp_echo_reply(&dgram_reply), Some(42));

        // Simulated raw IPv4 (IHL=20, proto=1) + ICMP Echo Reply
        let mut raw_v4 = vec![0u8; 20];
        raw_v4[0] = 0x45;
        raw_v4[9] = 1;
        raw_v4.extend_from_slice(&dgram_reply);
        assert_eq!(parse_icmp_echo_reply(&raw_v4), Some(42));

        crate::runtime::block_on(async {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = crate::guard::blocked_external_attempts();
            let err = probe_icmp_hosts(
                &[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                DEFAULT_ICMP_TIMEOUT,
            )
            .await
            .expect_err("public IP must be blocked in ICMP sweep");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
        })
        .expect("block_on");
    }

    #[test]
    fn sweep_targets_adaptive_streams_hinted_host_across_all_signature_ports() {
        crate::runtime::block_on(async {
            let mut hinted = BTreeSet::new();
            let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
            hinted.insert(localhost);

            let mut icmp_rtts = BTreeMap::new();
            icmp_rtts.insert(localhost, 2);

            let (tx, mut rx) = mpsc::channel(8);
            let res = sweep_targets_adaptive(
                &[localhost],
                &hinted,
                &icmp_rtts,
                SweepConfig::new(96, Duration::from_millis(250)),
                tx,
            )
            .await
            .expect("adaptive sweep succeeds");

            assert_eq!(res.len(), 1);
            assert!(res[0].alive);
            assert!(res[0].rtt_ms.is_some_and(|r| r <= 2));
            let streamed = rx.recv().await.expect("live host streamed");
            assert_eq!(streamed.ip, "127.0.0.1");
            assert!(streamed.alive);
        })
        .expect("block_on");
    }

    #[test]
    fn adaptive_sweep_promotes_anchor_hit_to_all_16_signature_ports() {
        crate::runtime::block_on(async {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));
            let mut remaining_ports: Vec<u16> = SIGNATURE_TCP_PORTS
                .iter()
                .copied()
                .filter(|p| !ANCHOR_TCP_PORTS.contains(p))
                .collect();
            assert_eq!(ANCHOR_TCP_PORTS.len() + remaining_ports.len(), 16);
            remaining_ports.extend_from_slice(&EXTENDED_LIVE_HOST_PORTS);

            let mut host_states = BTreeMap::new();
            host_states.insert(
                ip,
                AdaptiveHostState {
                    remaining_probes: ANCHOR_TCP_PORTS.len(),
                    ..AdaptiveHostState::default()
                },
            );
            let mut queue = std::collections::VecDeque::new();
            let (tx, mut rx) = mpsc::channel(4);

            // First anchor hit must enqueue all 11 remaining signature + 6 extended live-host ports
            handle_adaptive_outcome(
                ProbeOutcome::Open {
                    ip,
                    port: 80,
                    rtt_ms: 3,
                },
                &mut host_states,
                &remaining_ports,
                &mut queue,
                &tx,
            )
            .await;

            assert_eq!(queue.len(), 11 + EXTENDED_LIVE_HOST_PORTS.len());
            assert!(rx.try_recv().is_err());

            // Drain remaining 4 anchor + 11 promoted probes; emits exact streamed host on last
            for _port in ANCHOR_TCP_PORTS.into_iter().skip(1) {
                handle_adaptive_outcome(
                    ProbeOutcome::Unreachable { ip },
                    &mut host_states,
                    &remaining_ports,
                    &mut queue,
                    &tx,
                )
                .await;
            }
            for (i, port) in remaining_ports.iter().copied().enumerate() {
                let outcome = if port == 22 || port == 8008 {
                    ProbeOutcome::Open {
                        ip,
                        port,
                        rtt_ms: 4 + i as u32,
                    }
                } else {
                    ProbeOutcome::Unreachable { ip }
                };
                handle_adaptive_outcome(
                    outcome,
                    &mut host_states,
                    &remaining_ports,
                    &mut queue,
                    &tx,
                )
                .await;
            }

            let emitted = rx.recv().await.expect("streamed host after 16 probes");
            assert_eq!(emitted.ip, "192.168.1.77");
            assert_eq!(emitted.rtt_ms, Some(3));
            assert_eq!(emitted.open_ports, vec![22, 80, 8008]);
        })
        .expect("block_on");
    }
}
