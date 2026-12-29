use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::guard::{self, GuardedUdpSocket};
use crate::WholanError;

pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MAX_COMPRESSION_HOPS: usize = 16;
pub const MAX_DNS_NAME_LEN: usize = 255;
pub const MAX_DNS_RECORDS: usize = 256;
pub const MAX_MDNS_PACKET_BYTES: usize = 4096;
pub const DEFAULT_MDNS_COLLECT_DURATION: Duration = Duration::from_millis(2000);

/// Required DNS-SD PTR service queries for passive/active LAN mDNS discovery.
pub const MDNS_SERVICE_QUERIES: [&str; 8] = [
    "_services._dns-sd._udp.local",
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_companion-link._tcp.local",
    "_ipp._tcp.local",
    "_ssh._tcp.local",
    "_smb._tcp.local",
    "_hap._tcp.local",
];

/// Extended DNS-SD queries improving live brand, model, printer, media,
/// camera, and smart-home identification beyond the 8 baseline services.
pub const EXTENDED_MDNS_QUERIES: [&str; 13] = [
    "_device-info._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",
    "_raop._tcp.local",
    "_sonos._tcp.local",
    "_esphomelib._tcp.local",
    "_rtsp._tcp.local",
    "_http._tcp.local",
    "_mi-connect._udp.local",
    "_miio._udp.local",
    "_androidtvremote2._tcp.local",
    "_adb-tls-connect._tcp.local",
    "_workstation._tcp.local",
];

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;

/// Key/value (or boolean flag) entry parsed from an mDNS TXT record.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MdnsTxtEntry {
    pub key: String,
    pub value: Option<String>,
}

/// Parsed DNS-SD resource record variants (`A`, `AAAA`, `PTR`, `SRV`, `TXT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsRecord {
    A {
        name: String,
        addr: Ipv4Addr,
        ttl: u32,
    },
    Aaaa {
        name: String,
        addr: Ipv6Addr,
        ttl: u32,
    },
    Ptr {
        name: String,
        target: String,
        ttl: u32,
    },
    Srv {
        name: String,
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
        ttl: u32,
    },
    Txt {
        name: String,
        entries: Vec<MdnsTxtEntry>,
        ttl: u32,
    },
}

/// Parsed mDNS response packet containing decoded records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsPacket {
    pub transaction_id: u16,
    pub is_response: bool,
    pub records: Vec<MdnsRecord>,
}

/// Aggregated mDNS findings grouped by responder source IP.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MdnsHostFinding {
    pub source_ip: String,
    pub hostnames: Vec<String>,
    pub ipv4_addrs: Vec<String>,
    pub ptr_targets: Vec<String>,
    pub srv_ports: Vec<u16>,
    pub txt_entries: Vec<MdnsTxtEntry>,
}

/// Errors encountered while decoding raw mDNS/DNS-SD packets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MdnsParseError {
    #[error("packet shorter than 12-byte DNS header")]
    TruncatedHeader,
    #[error("unexpected end of DNS packet while parsing")]
    TruncatedPacket,
    #[error("DNS compression pointer exceeded max {MAX_COMPRESSION_HOPS} hops")]
    CompressionLoop,
    #[error("DNS compression pointer out of bounds or points into header")]
    InvalidPointer,
    #[error("unsupported DNS label type bits")]
    InvalidLabelType,
    #[error("DNS domain name exceeded {MAX_DNS_NAME_LEN} bytes")]
    NameTooLong,
    #[error("invalid DNS record length")]
    InvalidRecordLength,
}

/// Builds a standard mDNS PTR query packet for `service_name` (e.g. `_airplay._tcp.local`).
pub fn build_ptr_query(service_name: &str, unicast_reply: bool) -> Result<Vec<u8>, WholanError> {
    let trimmed = service_name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(WholanError::Io {
            detail: "mDNS service name cannot be empty".to_string(),
        });
    }

    let mut packet = Vec::with_capacity(64);
    // Transaction ID = 0 (RFC 6762 §18.1), Flags = 0 (standard query)
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(WholanError::Io {
                detail: format!("invalid DNS label '{label}' in '{service_name}'"),
            });
        }
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0);

    // QTYPE = PTR (12)
    packet.extend_from_slice(&TYPE_PTR.to_be_bytes());
    // QCLASS = IN (1), optionally setting QU bit (0x8000) if bound ephemerally
    let qclass = if unicast_reply {
        CLASS_IN | 0x8000
    } else {
        CLASS_IN
    };
    packet.extend_from_slice(&qclass.to_be_bytes());

    Ok(packet)
}

/// Decodes a DNS domain name starting at `start_offset`, enforcing strict
/// compression pointer loop protection (maximum `16` pointer hops).
pub fn read_dns_name(
    packet: &[u8],
    start_offset: usize,
) -> Result<(String, usize), MdnsParseError> {
    let mut offset = start_offset;
    let mut next_offset: Option<usize> = None;
    let mut hops: usize = 0;
    let mut total_len: usize = 0;
    let mut labels: Vec<String> = Vec::new();

    loop {
        if offset >= packet.len() {
            return Err(MdnsParseError::TruncatedPacket);
        }
        let len_byte = packet[offset];

        if len_byte == 0 {
            if next_offset.is_none() {
                next_offset = Some(offset + 1);
            }
            break;
        }

        let tag = len_byte & 0b1100_0000;
        if tag == 0b1100_0000 {
            if offset + 1 >= packet.len() {
                return Err(MdnsParseError::TruncatedPacket);
            }
            let ptr =
                ((usize::from(len_byte & 0b0011_1111)) << 8) | usize::from(packet[offset + 1]);
            if next_offset.is_none() {
                next_offset = Some(offset + 2);
            }
            hops += 1;
            if hops > MAX_COMPRESSION_HOPS {
                return Err(MdnsParseError::CompressionLoop);
            }
            if ptr < 12 || ptr >= packet.len() {
                return Err(MdnsParseError::InvalidPointer);
            }
            offset = ptr;
        } else if tag != 0 {
            return Err(MdnsParseError::InvalidLabelType);
        } else {
            let label_len = usize::from(len_byte);
            let start = offset + 1;
            let end = start + label_len;
            if end > packet.len() {
                return Err(MdnsParseError::TruncatedPacket);
            }
            total_len += 1 + label_len;
            if total_len > MAX_DNS_NAME_LEN {
                return Err(MdnsParseError::NameTooLong);
            }
            labels.push(String::from_utf8_lossy(&packet[start..end]).into_owned());
            offset = end;
        }
    }

    Ok((labels.join("."), next_offset.unwrap_or(offset)))
}

/// Parses raw mDNS packet bytes into `A`, `PTR`, `SRV`, and `TXT` records.
pub fn parse_mdns_packet(packet: &[u8]) -> Result<MdnsPacket, MdnsParseError> {
    if packet.len() < 12 {
        return Err(MdnsParseError::TruncatedHeader);
    }

    let transaction_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;

    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let nscount = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
    let arcount = usize::from(u16::from_be_bytes([packet[10], packet[11]]));

    let mut offset = 12usize;
    for _ in 0..qdcount.min(MAX_DNS_RECORDS) {
        let (_, next) = read_dns_name(packet, offset)?;
        if next + 4 > packet.len() {
            return Err(MdnsParseError::TruncatedPacket);
        }
        offset = next + 4;
    }

    let total_rrs = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(MAX_DNS_RECORDS);
    let mut records = Vec::new();

    for _ in 0..total_rrs {
        if offset >= packet.len() {
            break;
        }
        let (name, rr_header) = read_dns_name(packet, offset)?;
        if rr_header + 10 > packet.len() {
            return Err(MdnsParseError::TruncatedPacket);
        }

        let rtype = u16::from_be_bytes([packet[rr_header], packet[rr_header + 1]]);
        let _rclass = u16::from_be_bytes([packet[rr_header + 2], packet[rr_header + 3]]) & 0x7fff;
        let ttl = u32::from_be_bytes([
            packet[rr_header + 4],
            packet[rr_header + 5],
            packet[rr_header + 6],
            packet[rr_header + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([
            packet[rr_header + 8],
            packet[rr_header + 9],
        ]));

        let rdata_start = rr_header + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(MdnsParseError::InvalidRecordLength)?;
        if rdata_end > packet.len() {
            return Err(MdnsParseError::TruncatedPacket);
        }

        match rtype {
            TYPE_A => {
                if rdlength != 4 {
                    return Err(MdnsParseError::InvalidRecordLength);
                }
                let addr = Ipv4Addr::new(
                    packet[rdata_start],
                    packet[rdata_start + 1],
                    packet[rdata_start + 2],
                    packet[rdata_start + 3],
                );
                records.push(MdnsRecord::A { name, addr, ttl });
            }
            TYPE_PTR => {
                let (target, ptr_end) = read_dns_name(packet, rdata_start)?;
                if ptr_end > rdata_end {
                    return Err(MdnsParseError::InvalidRecordLength);
                }
                records.push(MdnsRecord::Ptr { name, target, ttl });
            }
            TYPE_SRV => {
                if rdlength < 6 {
                    return Err(MdnsParseError::InvalidRecordLength);
                }
                let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
                let weight = u16::from_be_bytes([packet[rdata_start + 2], packet[rdata_start + 3]]);
                let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
                let (target, srv_end) = read_dns_name(packet, rdata_start + 6)?;
                if srv_end > rdata_end {
                    return Err(MdnsParseError::InvalidRecordLength);
                }
                records.push(MdnsRecord::Srv {
                    name,
                    priority,
                    weight,
                    port,
                    target,
                    ttl,
                });
            }
            TYPE_TXT => {
                let entries = parse_txt_rdata(&packet[rdata_start..rdata_end])?;
                records.push(MdnsRecord::Txt { name, entries, ttl });
            }
            TYPE_AAAA => {
                if rdlength != 16 {
                    return Err(MdnsParseError::InvalidRecordLength);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                records.push(MdnsRecord::Aaaa {
                    name,
                    addr: Ipv6Addr::from(octets),
                    ttl,
                });
            }
            _ => {}
        }

        offset = rdata_end;
    }

    Ok(MdnsPacket {
        transaction_id,
        is_response,
        records,
    })
}

fn parse_txt_rdata(rdata: &[u8]) -> Result<Vec<MdnsTxtEntry>, MdnsParseError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            return Err(MdnsParseError::TruncatedPacket);
        }
        let raw = &rdata[pos..pos + len];
        pos += len;

        if raw.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(raw);
        if let Some((k, v)) = text.split_once('=') {
            entries.push(MdnsTxtEntry {
                key: k.to_string(),
                value: Some(v.to_string()),
            });
        } else {
            entries.push(MdnsTxtEntry {
                key: text.into_owned(),
                value: None,
            });
        }
    }

    Ok(entries)
}

/// Builds a reverse IPv4 `.in-addr.arpa` PTR mDNS query for resolving local hostnames.
pub fn build_reverse_ptr_query(
    ipv4: Ipv4Addr,
    unicast_reply: bool,
) -> Result<Vec<u8>, WholanError> {
    let o = ipv4.octets();
    let reverse_name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    build_ptr_query(&reverse_name, unicast_reply)
}

async fn bind_mdns_socket(
    dest: SocketAddr,
    interface_ipv4: Option<Ipv4Addr>,
) -> Result<(GuardedUdpSocket, bool), WholanError> {
    let iface = interface_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED);
    match guard::guarded_udp_socket_for_interface(MDNS_PORT, dest, interface_ipv4).await {
        Ok(sock) => {
            let _ = sock.join_multicast_v4(MDNS_MULTICAST_V4, iface);
            let _ = sock.set_multicast_ttl_v4(255);
            Ok((sock, false))
        }
        Err(WholanError::PublicIpBlocked) => Err(WholanError::PublicIpBlocked),
        Err(_) => {
            let sock = guard::guarded_udp_socket_for_interface(0, dest, interface_ipv4).await?;
            let _ = sock.join_multicast_v4(MDNS_MULTICAST_V4, iface);
            let _ = sock.set_multicast_ttl_v4(255);
            Ok((sock, true))
        }
    }
}

/// Binds UDP multicast to `224.0.0.251:5353` (`SO_REUSEADDR`) via `guard`,
/// sends baseline + extended DNS-SD PTR queries (with a mid-window Wi-Fi
/// packet-loss retry burst), and streams incremental `MdnsHostFinding` updates.
pub async fn discover_mdns_stream(
    collect_duration: Duration,
    interface_ipv4: Option<Ipv4Addr>,
    on_finding: mpsc::Sender<MdnsHostFinding>,
) -> Result<Vec<MdnsHostFinding>, WholanError> {
    let dest = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
    let (socket, ephemeral_mode) = bind_mdns_socket(dest, interface_ipv4).await?;

    for service in MDNS_SERVICE_QUERIES
        .iter()
        .chain(EXTENDED_MDNS_QUERIES.iter())
    {
        let query = build_ptr_query(service, ephemeral_mode)?;
        socket.send_to(&query, dest).await?;
    }

    let mut findings: BTreeMap<IpAddr, MdnsHostFinding> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + collect_duration;
    let requery_at = if collect_duration >= Duration::from_millis(1000) {
        Some(tokio::time::Instant::now() + Duration::from_millis(650))
    } else {
        None
    };
    let mut requery_sent = false;
    let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let mut wait = deadline.saturating_duration_since(now);
        if let Some(rq) = requery_at.filter(|_| !requery_sent) {
            if now >= rq {
                requery_sent = true;
                for service in MDNS_SERVICE_QUERIES.iter().take(4) {
                    if let Ok(q) = build_ptr_query(service, ephemeral_mode) {
                        let _ = socket.send_to(&q, dest).await;
                    }
                }
            } else {
                wait = wait.min(rq.saturating_duration_since(now));
            }
        }

        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if guard::validate_lan_addr(src.ip()).is_err() {
                    continue;
                }
                if let Ok(parsed) = parse_mdns_packet(&buf[..n]) {
                    if !parsed.is_response || parsed.records.is_empty() {
                        continue;
                    }
                    let entry = findings.entry(src.ip()).or_insert_with(|| MdnsHostFinding {
                        source_ip: src.ip().to_string(),
                        hostnames: Vec::new(),
                        ipv4_addrs: Vec::new(),
                        ptr_targets: Vec::new(),
                        srv_ports: Vec::new(),
                        txt_entries: Vec::new(),
                    });
                    if merge_records_into_finding(entry, parsed.records) {
                        let _ = on_finding.send(entry.clone()).await;
                    }
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                if let Some(rq) = requery_at {
                    if !requery_sent && tokio::time::Instant::now() >= rq {
                        requery_sent = true;
                        for service in MDNS_SERVICE_QUERIES {
                            if let Ok(q) = build_ptr_query(service, ephemeral_mode) {
                                let _ = socket.send_to(&q, dest).await;
                            }
                        }
                        continue;
                    }
                }
                break;
            }
        }
    }

    Ok(findings.into_values().collect())
}

/// Binds UDP multicast to `224.0.0.251:5353` (`SO_REUSEADDR`) via `guard`,
/// sends DNS-SD PTR queries for the 8 core + extended service types, and
/// collects mDNS responses for `collect_duration`.
pub async fn discover_mdns(
    collect_duration: Duration,
) -> Result<Vec<MdnsHostFinding>, WholanError> {
    let (tx, _rx) = mpsc::channel(64);
    discover_mdns_stream(collect_duration, None, tx).await
}

fn push_unique_str(vec: &mut Vec<String>, val: String) -> bool {
    if !val.is_empty() && !vec.contains(&val) {
        vec.push(val);
        true
    } else {
        false
    }
}

fn merge_records_into_finding(finding: &mut MdnsHostFinding, records: Vec<MdnsRecord>) -> bool {
    let mut changed = false;
    for record in records {
        match record {
            MdnsRecord::A { name, addr, .. } => {
                changed |= push_unique_str(&mut finding.hostnames, name);
                changed |= push_unique_str(&mut finding.ipv4_addrs, addr.to_string());
            }
            MdnsRecord::Aaaa { name, .. } => {
                changed |= push_unique_str(&mut finding.hostnames, name);
            }
            MdnsRecord::Ptr { target, .. } => {
                changed |= push_unique_str(&mut finding.ptr_targets, target);
            }
            MdnsRecord::Srv { port, target, .. } => {
                changed |= push_unique_str(&mut finding.hostnames, target);
                if !finding.srv_ports.contains(&port) {
                    finding.srv_ports.push(port);
                    changed = true;
                }
            }
            MdnsRecord::Txt { entries, .. } => {
                for item in entries {
                    if !finding.txt_entries.contains(&item) {
                        finding.txt_entries.push(item);
                        changed = true;
                    }
                }
            }
        }
    }
    changed
}

/// Queries the local router/gateway DNS (`dns_ip:53`) with guarded UDP PTR
/// lookups (`<ip>.in-addr.arpa`) for discovered live IPv4 hosts so silent DHCP
/// clients (phones, laptops) can still be named from local router leases.
pub async fn query_local_ptr_names(
    dns_ip: IpAddr,
    live_ips: &[IpAddr],
    timeout: Duration,
) -> Result<Vec<(IpAddr, String)>, WholanError> {
    guard::validate_lan_addr(dns_ip)?;
    if live_ips.is_empty() {
        return Ok(Vec::new());
    }
    let target = SocketAddr::new(dns_ip, 53);
    let sock = guard::guarded_udp_socket(target).await?;
    let mut tx_map: BTreeMap<u16, IpAddr> = BTreeMap::new();

    for (idx, &ip) in live_ips.iter().take(128).enumerate() {
        let IpAddr::V4(v4) = ip else { continue };
        if guard::validate_lan_addr(ip).is_err() {
            continue;
        }
        let octets = v4.octets();
        let rev = format!(
            "{}.{}.{}.{}.in-addr.arpa",
            octets[3], octets[2], octets[1], octets[0]
        );
        let Ok(mut pkt) = build_ptr_query(&rev, false) else {
            continue;
        };
        let tx_id = 0x7000u16.wrapping_add(idx as u16);
        pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
        pkt[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1 for local DNS
        if sock.send_to(&pkt, target).await.is_ok() {
            tx_map.insert(tx_id, ip);
        }
    }

    if tx_map.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;

    while tx_map.len() > out.len() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if src.ip() != dns_ip || len < 12 {
                    continue;
                }
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let Some(&ip) = tx_map.get(&tx_id) else {
                    continue;
                };
                if let Ok(packet) = parse_mdns_packet(&buf[..len]) {
                    for rec in packet.records {
                        if let MdnsRecord::Ptr { target, .. } = rec {
                            let cleaned = target.trim().trim_end_matches('.');
                            if !cleaned.is_empty()
                                && !out.iter().any(|(existing_ip, _)| *existing_ip == ip)
                            {
                                out.push((ip, cleaned.to_string()));
                                break;
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }

    Ok(out)
}

fn parse_in_addr_arpa(name: &str) -> Option<Ipv4Addr> {
    let trimmed = name.trim().trim_end_matches('.');
    let prefix = trimmed.strip_suffix(".in-addr.arpa").or_else(|| {
        trimmed
            .get(..trimmed.len().saturating_sub(13))
            .filter(|_| trimmed.to_ascii_lowercase().ends_with(".in-addr.arpa"))
    })?;
    let mut parts = prefix.split('.');
    let d: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let a: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

/// Sends guarded multicast reverse-PTR queries (`<d>.<c>.<b>.<a>.in-addr.arpa`)
/// to `224.0.0.251:5353` for discovered live IPv4 hosts so silent Apple/Linux/Android
/// devices respond with their `.local` hostname.
pub async fn query_mdns_reverse_ptrs(
    live_ips: &[IpAddr],
    interface_ipv4: Option<Ipv4Addr>,
    timeout: Duration,
) -> Result<Vec<(IpAddr, String)>, WholanError> {
    for &ip in live_ips {
        guard::validate_lan_addr(ip)?;
    }
    let targets: Vec<Ipv4Addr> = live_ips
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .take(64)
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let dest = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
    let (socket, ephemeral_mode) = bind_mdns_socket(dest, interface_ipv4).await?;

    for &v4 in &targets {
        if let Ok(pkt) = build_reverse_ptr_query(v4, ephemeral_mode) {
            let _ = socket.send_to(&pkt, dest).await;
        }
    }

    let mut found: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
    let deadline = tokio::time::Instant::now() + timeout;

    while found.len() < targets.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if guard::validate_lan_addr(src.ip()).is_err() {
                    continue;
                }
                if let Ok(packet) = parse_mdns_packet(&buf[..len]) {
                    if !packet.is_response {
                        continue;
                    }
                    for rec in packet.records {
                        if let MdnsRecord::Ptr { name, target, .. } = rec {
                            let cleaned = target.trim().trim_end_matches('.');
                            if cleaned.is_empty() {
                                continue;
                            }
                            if let Some(v4) = parse_in_addr_arpa(&name) {
                                let resolved_ip = IpAddr::V4(v4);
                                if targets.contains(&v4) {
                                    found
                                        .entry(resolved_ip)
                                        .or_insert_with(|| cleaned.to_string());
                                }
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }

    Ok(found.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            let b = label.as_bytes();
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        out.push(0);
        out
    }

    #[test]
    fn builds_valid_ptr_queries_for_all_eight_services() {
        assert_eq!(MDNS_SERVICE_QUERIES.len(), 8);
        for svc in MDNS_SERVICE_QUERIES {
            let pkt = build_ptr_query(svc, false).expect("valid PTR query");
            assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 1);
            let (decoded, end) = read_dns_name(&pkt, 12).expect("decode QNAME");
            assert_eq!(decoded, svc);
            assert_eq!(u16::from_be_bytes([pkt[end], pkt[end + 1]]), TYPE_PTR);
            assert_eq!(u16::from_be_bytes([pkt[end + 2], pkt[end + 3]]), CLASS_IN);
        }
    }

    #[test]
    fn parses_mdns_response_with_ptr_srv_txt_and_a_records() {
        // Construct a realistic DNS-SD mDNS response packet using compression pointers.
        let mut pkt = Vec::new();
        // Header: ID=0, QR=1 AA=1 (0x8400), QD=0, AN=4, NS=0, AR=0
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        // RR1: PTR _googlecast._tcp.local -> LivingRoom._googlecast._tcp.local
        let ptr_name_offset = pkt.len(); // 12
        pkt.extend_from_slice(&encode_dns_name("_googlecast._tcp.local"));
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());

        let instance_label = b"\x0aLivingRoom";
        let ptr_rdata_len = instance_label.len() + 2;
        pkt.extend_from_slice(&(ptr_rdata_len as u16).to_be_bytes());
        let instance_name_offset = pkt.len();
        pkt.extend_from_slice(instance_label);
        // Compression pointer back to _googlecast._tcp.local at ptr_name_offset (12)
        pkt.extend_from_slice(&[0xC0, ptr_name_offset as u8]);

        // RR2: SRV for instance_name_offset -> Chromecast-123.local:8009
        pkt.extend_from_slice(&[0xC0, instance_name_offset as u8]);
        pkt.extend_from_slice(&TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes()); // cache-flush bit set
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let target_wire = encode_dns_name("Chromecast-123.local");
        pkt.extend_from_slice(&((6 + target_wire.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // priority
        pkt.extend_from_slice(&0u16.to_be_bytes()); // weight
        pkt.extend_from_slice(&8009u16.to_be_bytes()); // port
        let target_host_offset = pkt.len();
        pkt.extend_from_slice(&target_wire);

        // RR3: TXT for instance_name_offset -> md=Chromecast HD, id=abc123
        pkt.extend_from_slice(&[0xC0, instance_name_offset as u8]);
        pkt.extend_from_slice(&TYPE_TXT.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&4500u32.to_be_bytes());
        let txt1 = b"md=Chromecast HD";
        let txt2 = b"id=abc123";
        let txt_len = 1 + txt1.len() + 1 + txt2.len();
        pkt.extend_from_slice(&(txt_len as u16).to_be_bytes());
        pkt.push(txt1.len() as u8);
        pkt.extend_from_slice(txt1);
        pkt.push(txt2.len() as u8);
        pkt.extend_from_slice(txt2);

        // RR4: A for Chromecast-123.local -> 192.168.1.77
        pkt.extend_from_slice(&[0xC0, target_host_offset as u8]);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 1, 77]);

        let parsed = parse_mdns_packet(&pkt).expect("fixture packet must parse");
        assert!(parsed.is_response);
        assert_eq!(parsed.records.len(), 4);

        assert_eq!(
            parsed.records[0],
            MdnsRecord::Ptr {
                name: "_googlecast._tcp.local".to_string(),
                target: "LivingRoom._googlecast._tcp.local".to_string(),
                ttl: 120,
            }
        );
        assert_eq!(
            parsed.records[1],
            MdnsRecord::Srv {
                name: "LivingRoom._googlecast._tcp.local".to_string(),
                priority: 0,
                weight: 0,
                port: 8009,
                target: "Chromecast-123.local".to_string(),
                ttl: 120,
            }
        );
        assert_eq!(
            parsed.records[2],
            MdnsRecord::Txt {
                name: "LivingRoom._googlecast._tcp.local".to_string(),
                entries: vec![
                    MdnsTxtEntry {
                        key: "md".to_string(),
                        value: Some("Chromecast HD".to_string()),
                    },
                    MdnsTxtEntry {
                        key: "id".to_string(),
                        value: Some("abc123".to_string()),
                    },
                ],
                ttl: 4500,
            }
        );
        assert_eq!(
            parsed.records[3],
            MdnsRecord::A {
                name: "Chromecast-123.local".to_string(),
                addr: Ipv4Addr::new(192, 168, 1, 77),
                ttl: 120,
            }
        );
    }

    #[test]
    fn rejects_cyclic_and_excessive_compression_pointers() {
        // 1. Direct self-pointer cycle at offset 12: 0xC0 0x0C
        let mut self_loop = vec![0u8; 14];
        self_loop[2] = 0x80; // response
        self_loop[6..8].copy_from_slice(&1u16.to_be_bytes());
        self_loop[12] = 0xC0;
        self_loop[13] = 0x0C;
        assert_eq!(
            parse_mdns_packet(&self_loop),
            Err(MdnsParseError::CompressionLoop)
        );

        // 2. Mutual 2-node cycle: offset 12 -> offset 14 -> offset 12
        let mut two_loop = vec![0u8; 16];
        two_loop[2] = 0x80;
        two_loop[6..8].copy_from_slice(&1u16.to_be_bytes());
        two_loop[12..14].copy_from_slice(&[0xC0, 14]);
        two_loop[14..16].copy_from_slice(&[0xC0, 12]);
        assert_eq!(
            parse_mdns_packet(&two_loop),
            Err(MdnsParseError::CompressionLoop)
        );

        // 3. Chain of 17 hops exceeds MAX_COMPRESSION_HOPS (16)
        let mut chain = vec![0u8; 12 + 18 * 2 + 1];
        chain[2] = 0x80;
        chain[6..8].copy_from_slice(&1u16.to_be_bytes());
        for i in 0..17 {
            let off = 12 + i * 2;
            let next = 12 + (i + 1) * 2;
            chain[off] = 0xC0;
            chain[off + 1] = next as u8;
        }
        chain[12 + 17 * 2] = 0; // root terminator
        assert_eq!(
            read_dns_name(&chain, 12),
            Err(MdnsParseError::CompressionLoop)
        );

        // 4. Truncated packet never panics
        assert_eq!(
            parse_mdns_packet(&[0u8; 5]),
            Err(MdnsParseError::TruncatedHeader)
        );
    }

    #[test]
    fn parses_reverse_in_addr_arpa_and_blocks_public_mdns_reverse_ptr() {
        assert_eq!(
            parse_in_addr_arpa("42.1.168.192.in-addr.arpa."),
            Some(Ipv4Addr::new(192, 168, 1, 42))
        );
        assert_eq!(parse_in_addr_arpa("not-an-ip.in-addr.arpa"), None);

        let pkt = build_reverse_ptr_query(Ipv4Addr::new(192, 168, 31, 58), true)
            .expect("valid reverse PTR query");
        let (qname, _) = read_dns_name(&pkt, 12).expect("decode reverse QNAME");
        assert_eq!(qname, "58.31.168.192.in-addr.arpa");

        crate::runtime::block_on(async {
            let err = query_mdns_reverse_ptrs(
                &[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                None,
                Duration::from_millis(50),
            )
            .await
            .expect_err("public IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
        })
        .expect("block_on");
    }
}
