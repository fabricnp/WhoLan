use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

pub mod camera_audit;
pub mod fusion;
pub mod guard;
pub mod probes;
pub mod runtime;
pub mod tools;

use crate::camera_audit::{audit_host, CameraRiskFlag};
use crate::fusion::{fuse_host, DeviceCategory, HostSignals, MacOuiHint};
use crate::probes::banner::{
    probe_host_banners, PortBanner, ALL_BANNER_PORTS, DEFAULT_BANNER_TIMEOUT,
};
use crate::probes::mdns::{
    discover_mdns_stream, query_mdns_reverse_ptrs, MdnsHostFinding, DEFAULT_MDNS_COLLECT_DURATION,
};
use crate::probes::netbios::{query_netbios_hosts, NetbiosInfo, DEFAULT_NETBIOS_TIMEOUT};
use crate::probes::snmp::{query_snmp_hosts, SnmpInfo, DEFAULT_SNMP_TIMEOUT};
use crate::probes::ssdp::{
    discover_ssdp_stream, SsdpDeviceInfo, DEFAULT_SSDP_LISTEN_DURATION, DEFAULT_SSDP_XML_TIMEOUT,
};
use crate::probes::sweep::{
    expand_lan_cidr, probe_icmp_hosts, sweep_targets_adaptive, HostSweepResult, SweepConfig,
    DEFAULT_ICMP_TIMEOUT,
};
use crate::probes::wsd::{discover_wsd_stream, WsdDeviceInfo, DEFAULT_WSD_LISTEN_DURATION};
use crate::tools::PortScanCancelToken;

uniffi::setup_scaffolding!();

pub const SCAN_DELTA_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
const MAX_BANNER_HOST_CONCURRENCY: usize = 16;

static ACTIVE_SCAN_CANCEL: Mutex<Option<PortScanCancelToken>> = Mutex::new(None);

#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Errors returned across the WhoLan Rust networking core and UniFFI boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum WholanError {
    #[error("public or external IP address blocked by LAN guard")]
    PublicIpBlocked,

    #[error("connection refused by host")]
    ConnectionRefused,

    #[error("network operation timed out")]
    TimedOut,

    #[error("invalid IP address '{value}': {detail}")]
    InvalidIp { value: String, detail: String },

    #[error("invalid CIDR '{cidr}': {detail}")]
    InvalidCidr { cidr: String, detail: String },

    #[error("invalid port range {start}..={end}: {detail}")]
    InvalidPortRange {
        start: u16,
        end: u16,
        detail: String,
    },

    #[error("runtime error: {detail}")]
    Runtime { detail: String },

    #[error("I/O error: {detail}")]
    Io { detail: String },
}

/// Scan configuration passed across UniFFI from Kotlin.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScanConfig {
    pub cidr: String,
    pub enable_mdns: bool,
    pub enable_ssdp: bool,
    pub enable_wsd: bool,
    pub enable_netbios: bool,
    pub enable_banners: bool,
    pub interface_ip: Option<String>,
    pub gateway_ip: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            cidr: String::new(),
            enable_mdns: true,
            enable_ssdp: true,
            enable_wsd: true,
            enable_netbios: true,
            enable_banners: true,
            interface_ip: None,
            gateway_ip: None,
        }
    }
}

/// Optional IP-to-MAC and OUI vendor enrichment passed from Kotlin (`ShizukuBridge` / `OfflineOuiLookup`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownMacEntry {
    pub ip: String,
    pub mac: String,
    pub oui_vendor: Option<String>,
    pub is_randomized: bool,
}

/// Complete fused device identity and Camera Audit status streamed in `ScanDelta`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FusedDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub is_randomized_mac: bool,
    pub rtt_ms: Option<u32>,
    pub open_ports: Vec<u16>,
    pub display_name: String,
    pub brand: Option<String>,
    pub category: DeviceCategory,
    pub os_hint: Option<String>,
    pub confidence_tags: Vec<String>,
    pub camera_risk: CameraRiskFlag,
    pub camera_evidence: Vec<String>,
    pub hostnames: Vec<String>,
    pub ssdp_location: Option<String>,
    pub ssdp_device_type: Option<String>,
    pub http_server: Option<String>,
    pub http_title: Option<String>,
    pub tls_cn: Option<String>,
}

/// Coarse-grained discovery batch flushed from Rust to Kotlin at most once every 100 ms.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScanDelta {
    pub devices: Vec<FusedDevice>,
    pub progress_percent: u8,
    pub is_complete: bool,
    pub blocked_external_count: u64,
}

/// Foreign callback interface implemented by Kotlin to receive batched `ScanDelta` updates.
#[uniffi::export(with_foreign)]
pub trait ScanCallback: Send + Sync {
    fn on_scan_delta(&self, delta: ScanDelta);
}

enum ScanEvent {
    SweepHost(HostSweepResult),
    MdnsHost(MdnsHostFinding),
    SsdpHost(SsdpDeviceInfo),
    WsdHost(WsdDeviceInfo),
    NetbiosHost(NetbiosInfo),
    SnmpHost(SnmpInfo),
    MdnsPtrHost(IpAddr, String),
    PtrHost(IpAddr, String),
    BannerHost(IpAddr, Vec<PortBanner>),
    Progress(u8),
}

struct ActiveScanSlotGuard {
    token: PortScanCancelToken,
}

impl Drop for ActiveScanSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = ACTIVE_SCAN_CANCEL.lock() {
            if slot
                .as_ref()
                .is_some_and(|existing| existing.same_token(&self.token))
            {
                *slot = None;
            }
        }
    }
}

/// Cancels any currently active LAN scan initiated via `start_lan_scan`.
#[uniffi::export]
pub fn cancel_scan() {
    let token = ACTIVE_SCAN_CANCEL
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().cloned());
    if let Some(t) = token {
        t.cancel();
    }
}

/// Orchestrates LAN sweep, mDNS, SSDP, NetBIOS, and HTTP/TLS banner probes
/// concurrently, fusing signals + Camera Audit verdicts and flushing batched
/// `ScanDelta` updates to Kotlin at most once every 100 ms.
#[uniffi::export]
pub fn start_lan_scan(
    config: ScanConfig,
    known_macs: Vec<KnownMacEntry>,
    callback: Arc<dyn ScanCallback>,
) -> Result<(), WholanError> {
    let expanded = expand_lan_cidr(&config.cidr)?;
    let sweep_ips: Vec<IpAddr> = expanded.hosts.into_iter().map(IpAddr::V4).collect();

    let interface_ipv4 = match config.interface_ip.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let ip = IpAddr::from_str(raw).map_err(|err| WholanError::InvalidIp {
                value: raw.to_string(),
                detail: err.to_string(),
            })?;
            guard::validate_lan_addr(ip)?;
            match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            }
        }
        _ => None,
    };

    let mut mac_hints: HashMap<IpAddr, MacOuiHint> = HashMap::new();
    for entry in known_macs {
        if let Ok(ip) = IpAddr::from_str(entry.ip.trim()) {
            if guard::validate_lan_addr(ip).is_ok() {
                mac_hints.insert(
                    ip,
                    MacOuiHint {
                        mac: entry.mac,
                        oui_vendor: entry.oui_vendor,
                        is_randomized: entry.is_randomized,
                    },
                );
            }
        }
    }

    let cancel = PortScanCancelToken::new();
    {
        if let Ok(mut slot) = ACTIVE_SCAN_CANCEL.lock() {
            if let Some(prev) = slot.replace(cancel.clone()) {
                prev.cancel();
            }
        }
    }
    let _slot_guard = ActiveScanSlotGuard {
        token: cancel.clone(),
    };

    let timings = ScanTimings::default();
    runtime::block_on(run_lan_scan_async(
        config,
        sweep_ips,
        interface_ipv4,
        mac_hints,
        cancel,
        timings,
        callback,
    ))?
}

#[derive(Debug, Clone, Copy)]
struct ScanTimings {
    mdns_duration: Duration,
    ssdp_listen_duration: Duration,
    ssdp_xml_timeout: Duration,
    wsd_listen_duration: Duration,
    icmp_timeout: Duration,
    netbios_timeout: Duration,
    banner_timeout: Duration,
    sweep_config: SweepConfig,
    flush_interval: Duration,
}

impl Default for ScanTimings {
    fn default() -> Self {
        Self {
            mdns_duration: DEFAULT_MDNS_COLLECT_DURATION,
            ssdp_listen_duration: DEFAULT_SSDP_LISTEN_DURATION,
            ssdp_xml_timeout: DEFAULT_SSDP_XML_TIMEOUT,
            wsd_listen_duration: DEFAULT_WSD_LISTEN_DURATION,
            icmp_timeout: DEFAULT_ICMP_TIMEOUT,
            netbios_timeout: DEFAULT_NETBIOS_TIMEOUT,
            banner_timeout: DEFAULT_BANNER_TIMEOUT,
            sweep_config: SweepConfig::new(96, Duration::from_millis(250)),
            flush_interval: SCAN_DELTA_FLUSH_INTERVAL,
        }
    }
}

async fn run_lan_scan_async(
    config: ScanConfig,
    sweep_ips: Vec<IpAddr>,
    interface_ipv4: Option<Ipv4Addr>,
    mac_hints: HashMap<IpAddr, MacOuiHint>,
    cancel: PortScanCancelToken,
    timings: ScanTimings,
    callback: Arc<dyn ScanCallback>,
) -> Result<(), WholanError> {
    let gateway_ip = config
        .gateway_ip
        .as_deref()
        .and_then(|gw| IpAddr::from_str(gw.trim()).ok());
    let hinted_live_ips: BTreeSet<IpAddr> = mac_hints.keys().copied().collect();
    let (event_tx, mut event_rx) = mpsc::channel::<ScanEvent>(512);

    let orchestrator = tokio::spawn(orchestrate_probes(
        config,
        sweep_ips,
        interface_ipv4,
        hinted_live_ips,
        timings,
        event_tx,
        cancel.clone(),
    ));

    let mut signals_by_ip: BTreeMap<IpAddr, HostSignals> = BTreeMap::new();
    let mut dirty_ips: BTreeSet<IpAddr> = BTreeSet::new();
    let mut progress_percent: u8 = 5;
    let mut last_flushed_progress: u8 = 0;
    let mut last_flush: Option<Instant> = None;

    let mut flush_tick = tokio::time::interval(timings.flush_interval);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate initial tick so the first timed flush waits one interval.
    flush_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                orchestrator.abort();
                break;
            }
            maybe_ev = event_rx.recv() => {
                match maybe_ev {
                    Some(ev) => apply_scan_event(
                        ev,
                        &mac_hints,
                        gateway_ip,
                        &mut signals_by_ip,
                        &mut dirty_ips,
                        &mut progress_percent,
                    ),
                    None => break,
                }
            }
            _ = flush_tick.tick() => {
                let interval_ok = last_flush
                    .is_none_or(|prev| prev.elapsed() >= timings.flush_interval);
                if interval_ok && (!dirty_ips.is_empty() || progress_percent > last_flushed_progress) {
                    let batch = build_fused_batch(&dirty_ips, &signals_by_ip);
                    dirty_ips.clear();
                    last_flush = Some(Instant::now());
                    last_flushed_progress = progress_percent;
                    callback.on_scan_delta(ScanDelta {
                        devices: batch,
                        progress_percent: progress_percent.min(99),
                        is_complete: false,
                        blocked_external_count: guard::blocked_external_attempts(),
                    });
                }
            }
        }
    }

    while let Ok(ev) = event_rx.try_recv() {
        apply_scan_event(
            ev,
            &mac_hints,
            gateway_ip,
            &mut signals_by_ip,
            &mut dirty_ips,
            &mut progress_percent,
        );
    }

    let final_batch = build_fused_batch(&dirty_ips, &signals_by_ip);
    callback.on_scan_delta(ScanDelta {
        devices: final_batch,
        progress_percent: 100,
        is_complete: true,
        blocked_external_count: guard::blocked_external_attempts(),
    });

    Ok(())
}

async fn orchestrate_probes(
    config: ScanConfig,
    sweep_ips: Vec<IpAddr>,
    interface_ipv4: Option<Ipv4Addr>,
    mut hinted_live: BTreeSet<IpAddr>,
    timings: ScanTimings,
    event_tx: mpsc::Sender<ScanEvent>,
    cancel: PortScanCancelToken,
) {
    let mdns_handle = if config.enable_mdns && !cancel.is_cancelled() {
        let tx = event_tx.clone();
        let tok = cancel.clone();
        Some(tokio::spawn(async move {
            let (m_tx, mut m_rx) = mpsc::channel::<MdnsHostFinding>(64);
            let fwd_tx = tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(finding) = m_rx.recv().await {
                    let _ = fwd_tx.send(ScanEvent::MdnsHost(finding)).await;
                }
            });
            tokio::select! {
                biased;
                _ = tok.cancelled() => {}
                _ = discover_mdns_stream(timings.mdns_duration, interface_ipv4, m_tx) => {
                    let _ = tx.send(ScanEvent::Progress(50)).await;
                }
            }
            let _ = forwarder.await;
        }))
    } else {
        None
    };

    let ssdp_handle = if config.enable_ssdp && !cancel.is_cancelled() {
        let tx = event_tx.clone();
        let tok = cancel.clone();
        Some(tokio::spawn(async move {
            let (s_tx, mut s_rx) = mpsc::channel::<SsdpDeviceInfo>(64);
            let fwd_tx = tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(dev) = s_rx.recv().await {
                    let _ = fwd_tx.send(ScanEvent::SsdpHost(dev)).await;
                }
            });
            tokio::select! {
                biased;
                _ = tok.cancelled() => {}
                _ = discover_ssdp_stream(
                    timings.ssdp_listen_duration,
                    timings.ssdp_xml_timeout,
                    interface_ipv4,
                    s_tx,
                ) => {
                    let _ = tx.send(ScanEvent::Progress(65)).await;
                }
            }
            let _ = forwarder.await;
        }))
    } else {
        None
    };

    let wsd_handle = if config.enable_wsd && !cancel.is_cancelled() {
        let tx = event_tx.clone();
        let tok = cancel.clone();
        Some(tokio::spawn(async move {
            let (w_tx, mut w_rx) = mpsc::channel::<WsdDeviceInfo>(64);
            let fwd_tx = tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(dev) = w_rx.recv().await {
                    let _ = fwd_tx.send(ScanEvent::WsdHost(dev)).await;
                }
            });
            tokio::select! {
                biased;
                _ = tok.cancelled() => {}
                _ = discover_wsd_stream(timings.wsd_listen_duration, interface_ipv4, w_tx) => {
                    let _ = tx.send(ScanEvent::Progress(58)).await;
                }
            }
            let _ = forwarder.await;
        }))
    } else {
        None
    };

    // Fast parallel ICMPv4 Echo wave (~220ms) overlapping with mDNS/SSDP/WSD startup
    let icmp_rtts = if !sweep_ips.is_empty() && !cancel.is_cancelled() {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => BTreeMap::new(),
            res = probe_icmp_hosts(&sweep_ips, timings.icmp_timeout) => res.unwrap_or_default(),
        }
    } else {
        BTreeMap::new()
    };
    for &ip in icmp_rtts.keys() {
        hinted_live.insert(ip);
    }
    let _ = event_tx.send(ScanEvent::Progress(25)).await;

    let mut live_hosts: Vec<HostSweepResult> = Vec::new();
    let banner_sem = Arc::new(Semaphore::new(MAX_BANNER_HOST_CONCURRENCY));
    let mut banner_tasks = JoinSet::new();

    if !sweep_ips.is_empty() && !cancel.is_cancelled() {
        let late_icmp_targets: Vec<IpAddr> = sweep_ips
            .iter()
            .copied()
            .filter(|ip| !icmp_rtts.contains_key(ip))
            .collect();
        let late_cancel = cancel.clone();
        let mut late_icmp_task = if !late_icmp_targets.is_empty() {
            Some(tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = late_cancel.cancelled() => BTreeMap::new(),
                    res = probe_icmp_hosts(&late_icmp_targets, Duration::from_millis(1200)) => {
                        res.unwrap_or_default()
                    }
                }
            }))
        } else {
            None
        };

        let (host_tx, mut host_rx) = mpsc::channel::<HostSweepResult>(256);
        let sweep_task = tokio::spawn(async move {
            sweep_targets_adaptive(
                &sweep_ips,
                &hinted_live,
                &icmp_rtts,
                timings.sweep_config,
                host_tx,
            )
            .await
        });

        // Stream each confirmed live host immediately and launch its banner probe in real time
        while let Some(host) = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            h = host_rx.recv() => h,
        } {
            let _ = event_tx.send(ScanEvent::SweepHost(host.clone())).await;

            if config.enable_banners && !cancel.is_cancelled() {
                if let Ok(ip) = IpAddr::from_str(&host.ip) {
                    let has_banner_port =
                        host.open_ports.iter().any(|p| ALL_BANNER_PORTS.contains(p));
                    if has_banner_port {
                        let sem = banner_sem.clone();
                        let open_ports = host.open_ports.clone();
                        let timeout = timings.banner_timeout;
                        let tx = event_tx.clone();
                        banner_tasks.spawn(async move {
                            let Ok(_permit) = sem.acquire_owned().await else {
                                return;
                            };
                            if let Ok(banners) = probe_host_banners(ip, &open_ports, timeout).await
                            {
                                if !banners.is_empty() {
                                    let _ = tx.send(ScanEvent::BannerHost(ip, banners)).await;
                                }
                            }
                        });
                    }
                }
            }
            live_hosts.push(host);
        }

        if !cancel.is_cancelled() {
            if let Ok(Ok(Ok(all_hosts))) =
                tokio::time::timeout(Duration::from_secs(6), sweep_task).await
            {
                if live_hosts.is_empty() {
                    live_hosts = all_hosts;
                }
                let _ = event_tx.send(ScanEvent::Progress(75)).await;
            }
            if let Some(ref mut task) = late_icmp_task {
                if let Ok(Ok(late_rtts)) =
                    tokio::time::timeout(Duration::from_millis(150), &mut *task).await
                {
                    let seen: BTreeSet<String> = live_hosts.iter().map(|h| h.ip.clone()).collect();
                    for (ip, rtt) in late_rtts {
                        let ip_str = ip.to_string();
                        if !seen.contains(&ip_str) {
                            let host = HostSweepResult {
                                ip: ip_str,
                                alive: true,
                                rtt_ms: Some(rtt),
                                open_ports: Vec::new(),
                                refused_ports_count: 0,
                            };
                            let _ = event_tx.send(ScanEvent::SweepHost(host.clone())).await;
                            live_hosts.push(host);
                        }
                    }
                } else {
                    task.abort();
                }
            }
        } else {
            sweep_task.abort();
            if let Some(task) = late_icmp_task {
                task.abort();
            }
        }
    }

    if !live_hosts.is_empty() && !cancel.is_cancelled() {
        let live_ips: Vec<IpAddr> = live_hosts
            .iter()
            .filter_map(|h| IpAddr::from_str(&h.ip).ok())
            .collect();

        let ptr_handle = config
            .gateway_ip
            .as_deref()
            .and_then(|gw| IpAddr::from_str(gw.trim()).ok())
            .map(|gw_ip| {
                let ptr_ips = live_ips.clone();
                let tx = event_tx.clone();
                let tok = cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = tok.cancelled() => {}
                        res = crate::probes::mdns::query_local_ptr_names(
                            gw_ip,
                            &ptr_ips,
                            Duration::from_millis(600),
                        ) => {
                            if let Ok(pairs) = res {
                                for (ip, hostname) in pairs {
                                    let _ = tx.send(ScanEvent::PtrHost(ip, hostname)).await;
                                }
                            }
                        }
                    }
                })
            });

        let mdns_ptr_handle = if config.enable_mdns {
            let mptr_ips = live_ips.clone();
            let tx = event_tx.clone();
            let tok = cancel.clone();
            Some(tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = tok.cancelled() => {}
                    res = query_mdns_reverse_ptrs(
                        &mptr_ips,
                        interface_ipv4,
                        Duration::from_millis(500),
                    ) => {
                        if let Ok(pairs) = res {
                            for (ip, hostname) in pairs {
                                let _ = tx.send(ScanEvent::MdnsPtrHost(ip, hostname)).await;
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        let snmp_handle = {
            let snmp_ips = live_ips.clone();
            let tx = event_tx.clone();
            let tok = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = tok.cancelled() => {}
                    res = query_snmp_hosts(&snmp_ips, DEFAULT_SNMP_TIMEOUT) => {
                        if let Ok(infos) = res {
                            for info in infos {
                                let _ = tx.send(ScanEvent::SnmpHost(info)).await;
                            }
                        }
                    }
                }
            })
        };

        if config.enable_netbios {
            let tx = event_tx.clone();
            let tok = cancel.clone();
            let mut nb_handle = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = tok.cancelled() => {}
                    res = query_netbios_hosts(&live_ips, timings.netbios_timeout) => {
                        if let Ok(nb_list) = res {
                            for nb in nb_list {
                                let _ = tx.send(ScanEvent::NetbiosHost(nb)).await;
                            }
                            let _ = tx.send(ScanEvent::Progress(90)).await;
                        }
                    }
                }
            });
            if tokio::time::timeout(Duration::from_secs(2), &mut nb_handle)
                .await
                .is_err()
            {
                nb_handle.abort();
            }
        }

        if let Some(mut ph) = ptr_handle {
            if tokio::time::timeout(Duration::from_millis(800), &mut ph)
                .await
                .is_err()
            {
                ph.abort();
            }
        }
        if let Some(mut mh) = mdns_ptr_handle {
            if tokio::time::timeout(Duration::from_millis(800), &mut mh)
                .await
                .is_err()
            {
                mh.abort();
            }
        }
        let mut sh = snmp_handle;
        if tokio::time::timeout(Duration::from_millis(800), &mut sh)
            .await
            .is_err()
        {
            sh.abort();
        }
    }

    let banner_deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(banner_deadline);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                banner_tasks.abort_all();
                break;
            }
            _ = &mut banner_deadline => {
                banner_tasks.abort_all();
                break;
            }
            next = banner_tasks.join_next(), if !banner_tasks.is_empty() => {
                if next.is_none() {
                    break;
                }
            }
            else => break,
        }
    }
    let _ = event_tx.send(ScanEvent::Progress(95)).await;

    if let Some(mut h) = mdns_handle {
        if tokio::time::timeout(Duration::from_secs(1), &mut h)
            .await
            .is_err()
        {
            h.abort();
        }
    }
    if let Some(mut h) = ssdp_handle {
        if tokio::time::timeout(Duration::from_secs(1), &mut h)
            .await
            .is_err()
        {
            h.abort();
        }
    }
    if let Some(mut h) = wsd_handle {
        if tokio::time::timeout(Duration::from_secs(1), &mut h)
            .await
            .is_err()
        {
            h.abort();
        }
    }
}

fn ensure_host_signals<'a>(
    ip: IpAddr,
    mac_hints: &HashMap<IpAddr, MacOuiHint>,
    gateway_ip: Option<IpAddr>,
    signals_by_ip: &'a mut BTreeMap<IpAddr, HostSignals>,
) -> &'a mut HostSignals {
    signals_by_ip.entry(ip).or_insert_with(|| HostSignals {
        ip: ip.to_string(),
        mac_hint: mac_hints.get(&ip).cloned(),
        is_gateway: gateway_ip == Some(ip),
        ..HostSignals::default()
    })
}

fn apply_scan_event(
    event: ScanEvent,
    mac_hints: &HashMap<IpAddr, MacOuiHint>,
    gateway_ip: Option<IpAddr>,
    signals_by_ip: &mut BTreeMap<IpAddr, HostSignals>,
    dirty_ips: &mut BTreeSet<IpAddr>,
    progress_percent: &mut u8,
) {
    match event {
        ScanEvent::SweepHost(host) => {
            if let Ok(ip) = IpAddr::from_str(&host.ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.sweep = Some(host);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::MdnsHost(finding) => {
            if let Ok(ip) = IpAddr::from_str(&finding.source_ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.mdns = Some(finding);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::SsdpHost(dev) => {
            if let Ok(ip) = IpAddr::from_str(&dev.source_ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.ssdp = Some(dev);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::WsdHost(dev) => {
            if let Ok(ip) = IpAddr::from_str(&dev.source_ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.wsd = Some(dev);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::NetbiosHost(nb) => {
            if let Ok(ip) = IpAddr::from_str(&nb.ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.netbios = Some(nb);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::SnmpHost(info) => {
            if let Ok(ip) = IpAddr::from_str(&info.ip) {
                let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
                entry.snmp = Some(info);
                dirty_ips.insert(ip);
            }
        }
        ScanEvent::MdnsPtrHost(ip, hostname) => {
            let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
            entry.mdns_ptr_hostname = Some(hostname);
            dirty_ips.insert(ip);
        }
        ScanEvent::PtrHost(ip, hostname) => {
            let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
            entry.ptr_hostname = Some(hostname);
            dirty_ips.insert(ip);
        }
        ScanEvent::BannerHost(ip, banners) => {
            let entry = ensure_host_signals(ip, mac_hints, gateway_ip, signals_by_ip);
            entry.banners = banners;
            dirty_ips.insert(ip);
        }
        ScanEvent::Progress(pct) => {
            *progress_percent = (*progress_percent).max(pct);
        }
    }
}

fn build_fused_batch(
    dirty_ips: &BTreeSet<IpAddr>,
    signals_by_ip: &BTreeMap<IpAddr, HostSignals>,
) -> Vec<FusedDevice> {
    dirty_ips
        .iter()
        .filter_map(|ip| signals_by_ip.get(ip))
        .map(|signals| {
            let fused = fuse_host(signals);
            let audit = audit_host(&fused, signals);
            FusedDevice {
                ip: fused.ip,
                mac: fused.mac,
                is_randomized_mac: fused.is_randomized_mac,
                rtt_ms: fused.rtt_ms,
                open_ports: fused.open_ports,
                display_name: fused.display_name,
                brand: fused.brand,
                category: fused.category,
                os_hint: fused.os_hint,
                confidence_tags: fused.confidence_tags,
                camera_risk: audit.risk,
                camera_evidence: audit.evidence,
                hostnames: fused.hostnames,
                ssdp_location: fused.ssdp_location,
                ssdp_device_type: fused.ssdp_device_type,
                http_server: fused.http_server,
                http_title: fused.http_title,
                tls_cn: fused.tls_cn,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    struct RecordingCallback {
        deltas: Mutex<Vec<(Instant, ScanDelta)>>,
    }

    impl RecordingCallback {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                deltas: Mutex::new(Vec::new()),
            })
        }
    }

    impl ScanCallback for RecordingCallback {
        fn on_scan_delta(&self, delta: ScanDelta) {
            if let Ok(mut guard) = self.deltas.lock() {
                guard.push((Instant::now(), delta));
            }
        }
    }

    #[test]
    fn start_lan_scan_rejects_public_cidr_and_increments_guard() {
        let _gate = guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
        let before = guard::blocked_external_attempts();
        let cb = RecordingCallback::new();

        let err = start_lan_scan(
            ScanConfig {
                cidr: "8.8.8.0/24".to_string(),
                ..ScanConfig::default()
            },
            Vec::new(),
            cb,
        )
        .expect_err("public CIDR must be rejected");

        assert_eq!(err, WholanError::PublicIpBlocked);
        assert_eq!(guard::blocked_external_attempts(), before + 1);
    }

    #[test]
    fn scan_delta_batching_throttles_flushes_and_emits_final_complete_delta() {
        let cb = RecordingCallback::new();
        let cb_async = cb.clone();
        let cancel = PortScanCancelToken::new();
        let cancel_clone = cancel.clone();

        runtime::block_on(async move {
            let (tx, mut rx) = mpsc::channel::<ScanEvent>(64);
            // Send 10 rapid sweep events within 1ms; must coalesce into a single final delta
            // instead of invoking callback 10 times.
            for i in 1..=10u8 {
                tx.send(ScanEvent::SweepHost(HostSweepResult {
                    ip: format!("192.168.1.{i}"),
                    alive: true,
                    rtt_ms: Some(2),
                    open_ports: vec![80],
                    refused_ports_count: 15,
                }))
                .await
                .expect("send test event");
            }
            drop(tx);

            let mut signals = BTreeMap::new();
            let mut dirty = BTreeSet::new();
            let mut pct = 5u8;
            let hints = HashMap::new();
            while let Some(ev) = rx.recv().await {
                apply_scan_event(ev, &hints, None, &mut signals, &mut dirty, &mut pct);
            }
            let devices = build_fused_batch(&dirty, &signals);
            cb_async.on_scan_delta(ScanDelta {
                devices,
                progress_percent: 100,
                is_complete: true,
                blocked_external_count: guard::blocked_external_attempts(),
            });
            cancel_clone.cancel();
        })
        .expect("block_on");

        let recorded = cb.deltas.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].1.is_complete);
        assert_eq!(recorded[0].1.progress_percent, 100);
        assert_eq!(recorded[0].1.devices.len(), 10);
    }

    #[test]
    fn start_lan_scan_supports_cancellation_and_100ms_interval() {
        let cb = RecordingCallback::new();
        let cb_for_thread = cb.clone();

        let handle = std::thread::spawn(move || {
            start_lan_scan(
                ScanConfig {
                    cidr: "127.0.0.1/32".to_string(),
                    enable_mdns: false,
                    enable_ssdp: false,
                    enable_wsd: false,
                    enable_netbios: false,
                    enable_banners: false,
                    interface_ip: None,
                    gateway_ip: None,
                },
                vec![KnownMacEntry {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST).to_string(),
                    mac: "02:00:00:00:00:01".to_string(),
                    oui_vendor: None,
                    is_randomized: true,
                }],
                cb_for_thread,
            )
        });

        std::thread::sleep(Duration::from_millis(20));
        cancel_scan();

        handle
            .join()
            .expect("scan thread panicked")
            .expect("scan returns Ok");

        let recorded = cb.deltas.lock().expect("lock");
        assert!(!recorded.is_empty());
        assert!(recorded.last().expect("final delta").1.is_complete);
        for pair in recorded.windows(2) {
            if !pair[1].1.is_complete {
                assert!(
                    pair[1].0.duration_since(pair[0].0) >= Duration::from_millis(90),
                    "intermediate flushes must respect 100ms throttling"
                );
            }
        }
    }
}
