use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::guard;
use crate::WholanError;

pub const NETBIOS_NS_PORT: u16 = 137;
pub const MAX_NBSTAT_PACKET_BYTES: usize = 2048;
pub const DEFAULT_NETBIOS_TIMEOUT: Duration = Duration::from_millis(600);

const TYPE_NBSTAT: u16 = 0x0021;

/// Parsed NetBIOS Node Status (`NBSTAT`) host identity.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NetbiosInfo {
    pub ip: String,
    pub machine_name: Option<String>,
    pub workgroup: Option<String>,
    pub unit_mac: Option<String>,
}

/// Builds a 50-byte RFC 1002 NetBIOS Node Status (`NBSTAT`) UDP query packet
/// targeting the wildcard `*` NetBIOS name.
pub fn build_nbstat_query(transaction_id: u16) -> [u8; 50] {
    let mut pkt = [0u8; 50];
    pkt[0..2].copy_from_slice(&transaction_id.to_be_bytes());
    // Flags = 0x0000 (standard unicast query)
    // QDCOUNT = 1
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    // Question name: length 32 ('CK' followed by 30 'A's), then NUL terminator
    pkt[12] = 0x20;
    pkt[13] = b'C';
    pkt[14] = b'K';
    for b in &mut pkt[15..45] {
        *b = b'A';
    }
    pkt[45] = 0x00;
    // QTYPE = NBSTAT (0x0021), QCLASS = IN (0x0001)
    pkt[46..48].copy_from_slice(&TYPE_NBSTAT.to_be_bytes());
    pkt[48..50].copy_from_slice(&1u16.to_be_bytes());
    pkt
}

/// Safely skips a DNS/NetBIOS wire-encoded name (labels or compression pointer)
/// with strict bounds checking and loop protection.
fn skip_wire_name(buf: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    let mut hops = 0usize;

    loop {
        if offset >= buf.len() {
            return None;
        }
        let len = buf[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        let tag = len & 0b1100_0000;
        if tag == 0b1100_0000 {
            if offset + 1 >= buf.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if tag != 0 {
            return None;
        }
        hops += 1;
        if hops > 16 {
            return None;
        }
        let next = offset.checked_add(1 + usize::from(len))?;
        if next > buf.len() {
            return None;
        }
        offset = next;
    }
}

/// Safely parses a NetBIOS `NBSTAT` (Node Status) response buffer into machine
/// name, workgroup, and unit MAC address (when non-zero).
pub fn parse_nbstat_response(buf: &[u8]) -> Option<NetbiosInfo> {
    if buf.len() < 12 {
        return None;
    }
    // Require QR=1 (response) and RCODE=0 (success)
    if (buf[2] & 0x80) == 0 || (buf[3] & 0x0f) != 0 {
        return None;
    }

    let qdcount = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let ancount = usize::from(u16::from_be_bytes([buf[6], buf[7]]));
    if ancount == 0 {
        return None;
    }

    let mut offset = 12usize;
    for _ in 0..qdcount.min(16) {
        offset = skip_wire_name(buf, offset)?;
        offset = offset.checked_add(4)?;
        if offset > buf.len() {
            return None;
        }
    }

    for _ in 0..ancount.min(16) {
        let rr_hdr = skip_wire_name(buf, offset)?;
        if rr_hdr + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[rr_hdr], buf[rr_hdr + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([buf[rr_hdr + 8], buf[rr_hdr + 9]]));
        let rdata_start = rr_hdr + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > buf.len() {
            return None;
        }

        if rtype == TYPE_NBSTAT {
            if rdata_start >= rdata_end {
                return None;
            }
            let num_names = usize::from(buf[rdata_start]);
            let mut pos = rdata_start + 1;

            let mut machine_name: Option<String> = None;
            let mut file_server_fallback: Option<String> = None;
            let mut workgroup: Option<String> = None;
            let mut browser_group_fallback: Option<String> = None;

            for _ in 0..num_names {
                if pos + 18 > rdata_end {
                    break;
                }
                let raw_name = &buf[pos..pos + 15];
                let suffix = buf[pos + 15];
                let name_flags = u16::from_be_bytes([buf[pos + 16], buf[pos + 17]]);
                let is_group = (name_flags & 0x8000) != 0;
                pos += 18;

                let cleaned = String::from_utf8_lossy(raw_name)
                    .trim_end_matches([' ', '\0'])
                    .trim()
                    .to_string();
                if cleaned.is_empty() || cleaned == "*" || cleaned.contains("__MSBROWSE__") {
                    continue;
                }

                if !is_group {
                    if suffix == 0x00 && machine_name.is_none() {
                        machine_name = Some(cleaned);
                    } else if suffix == 0x20 && file_server_fallback.is_none() {
                        file_server_fallback = Some(cleaned);
                    }
                } else if suffix == 0x00 && workgroup.is_none() {
                    workgroup = Some(cleaned);
                } else if suffix == 0x1e && browser_group_fallback.is_none() {
                    browser_group_fallback = Some(cleaned);
                }
            }

            let unit_mac = if pos + 6 <= rdata_end {
                let mac = &buf[pos..pos + 6];
                if mac.iter().any(|&b| b != 0) {
                    Some(format!(
                        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                    ))
                } else {
                    None
                }
            } else {
                None
            };

            return Some(NetbiosInfo {
                ip: String::new(),
                machine_name: machine_name.or(file_server_fallback),
                workgroup: workgroup.or(browser_group_fallback),
                unit_mac,
            });
        }

        offset = rdata_end;
    }

    None
}

/// Sends UDP port `137` `NBSTAT` queries to discovered live LAN IPv4 hosts
/// (validating every IP via `guard::validate_lan_addr`) and collects replies.
pub async fn query_netbios_hosts(
    hosts: &[IpAddr],
    timeout: Duration,
) -> Result<Vec<NetbiosInfo>, WholanError> {
    let mut ipv4_targets = Vec::new();
    let mut seen = HashSet::new();

    for &ip in hosts {
        guard::validate_lan_addr(ip)?;
        if ip.is_ipv4() && seen.insert(ip) {
            ipv4_targets.push(ip);
        }
    }

    if ipv4_targets.is_empty() {
        return Ok(Vec::new());
    }

    let first_dest = SocketAddr::new(ipv4_targets[0], NETBIOS_NS_PORT);
    let socket = guard::guarded_udp_socket(first_dest).await?;

    for (idx, &ip) in ipv4_targets.iter().enumerate() {
        let tx_id = 0x4E42u16.wrapping_add(idx as u16);
        let query = build_nbstat_query(tx_id);
        let dest = SocketAddr::new(ip, NETBIOS_NS_PORT);
        match socket.send_to(&query, dest).await {
            Ok(_) => {}
            Err(err @ WholanError::PublicIpBlocked) => return Err(err),
            Err(_) => {}
        }
    }

    let expected_ips: HashSet<IpAddr> = ipv4_targets.into_iter().collect();
    let mut results: BTreeMap<IpAddr, NetbiosInfo> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; MAX_NBSTAT_PACKET_BYTES];

    while results.len() < expected_ips.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if !expected_ips.contains(&src.ip()) || guard::validate_lan_addr(src.ip()).is_err()
                {
                    continue;
                }
                if let Some(mut info) = parse_nbstat_response(&buf[..n]) {
                    info.ip = src.ip().to_string();
                    results.insert(src.ip(), info);
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    Ok(results.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_nb_entry(name: &str, suffix: u8, flags: u16) -> [u8; 18] {
        let mut entry = [b' '; 18];
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(15);
        entry[..copy_len].copy_from_slice(&bytes[..copy_len]);
        entry[15] = suffix;
        entry[16..18].copy_from_slice(&flags.to_be_bytes());
        entry
    }

    #[test]
    fn builds_50_byte_wildcard_nbstat_query() {
        let query = build_nbstat_query(0x1337);
        assert_eq!(query.len(), 50);
        assert_eq!(&query[0..2], &[0x13, 0x37]);
        assert_eq!(query[12], 0x20);
        assert_eq!(&query[13..15], b"CK");
        assert!(query[15..45].iter().all(|&b| b == b'A'));
        assert_eq!(query[45], 0x00);
        assert_eq!(&query[46..50], &[0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn parses_nbstat_reply_machine_name_workgroup_and_mac() {
        let mut pkt = Vec::new();
        // Header: TX=0x1337, Flags=0x8400 (Response, AA), QD=0, AN=1, NS=0, AR=0
        pkt.extend_from_slice(&0x1337u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        // Answer RR Name: CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA (len 32 + NUL)
        pkt.push(0x20);
        pkt.extend_from_slice(b"CK");
        pkt.extend_from_slice(&[b'A'; 30]);
        pkt.push(0x00);

        // TYPE=NBSTAT (0x0021), CLASS=IN (0x0001), TTL=0
        pkt.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());

        let entries = [
            make_nb_entry("DESKTOP-NAS", 0x00, 0x0400),
            make_nb_entry("WORKGROUP", 0x00, 0x8400),
            make_nb_entry("DESKTOP-NAS", 0x20, 0x0400),
            make_nb_entry("WORKGROUP", 0x1e, 0x8400),
        ];
        let mut rdata = Vec::new();
        rdata.push(entries.len() as u8);
        for e in entries {
            rdata.extend_from_slice(&e);
        }
        // 6-byte Unit ID (MAC) + zeroed statistics padding
        rdata.extend_from_slice(&[0xD8, 0x3A, 0xDD, 0x12, 0x34, 0x56]);
        rdata.extend_from_slice(&[0u8; 40]);

        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let parsed = parse_nbstat_response(&pkt).expect("valid NBSTAT reply");
        assert_eq!(parsed.machine_name.as_deref(), Some("DESKTOP-NAS"));
        assert_eq!(parsed.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(parsed.unit_mac.as_deref(), Some("D8:3A:DD:12:34:56"));
    }

    #[test]
    fn rejects_truncated_or_malformed_nbstat_safely() {
        assert_eq!(parse_nbstat_response(&[0u8; 8]), None);

        // Claim NUM_NAMES = 250 in a truncated RDATA buffer; must never panic.
        let mut truncated = vec![
            0x00, 0x01, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
        ];
        truncated.push(250); // claims 250 entries
        truncated.extend_from_slice(&make_nb_entry("PRINTER01", 0x00, 0x0400));
        truncated.push(0x00); // trailing 1 byte instead of full 18-byte second entry

        let parsed = parse_nbstat_response(&truncated).expect("graceful bounded parse");
        assert_eq!(parsed.machine_name.as_deref(), Some("PRINTER01"));
        assert_eq!(parsed.workgroup, None);
    }

    #[test]
    fn query_netbios_hosts_blocks_public_ips() {
        crate::runtime::block_on(async {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = crate::guard::blocked_external_attempts();

            let err = query_netbios_hosts(
                &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
                DEFAULT_NETBIOS_TIMEOUT,
            )
            .await
            .expect_err("public IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
        })
        .expect("runtime block_on");
    }
}
