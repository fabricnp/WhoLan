use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::guard;
use crate::WholanError;

pub const SNMP_PORT: u16 = 161;
pub const DEFAULT_SNMP_TIMEOUT: Duration = Duration::from_millis(500);
pub const MAX_SNMP_PACKET_BYTES: usize = 2048;
pub const MAX_SNMP_HOSTS: usize = 64;

/// Encoded BER OID bytes for `sysDescr.0` (`1.3.6.1.2.1.1.1.0`).
const OID_SYS_DESCR: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
/// Encoded BER OID bytes for `sysName.0` (`1.3.6.1.2.1.1.5.0`).
const OID_SYS_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];

/// Parsed SNMPv2c `sysDescr.0` and `sysName.0` metadata for a single LAN host.
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct SnmpInfo {
    pub ip: String,
    pub sys_descr: Option<String>,
    pub sys_name: Option<String>,
}

fn encode_ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(tag);
    encode_ber_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn encode_integer(val: i32) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    while start < 3 {
        let b0 = bytes[start];
        let b1 = bytes[start + 1];
        if (b0 == 0x00 && (b1 & 0x80) == 0) || (b0 == 0xff && (b1 & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(0x02, &bytes[start..])
}

fn encode_varbind_null(oid: &[u8]) -> Vec<u8> {
    let mut inner = encode_tlv(0x06, oid);
    inner.extend_from_slice(&[0x05, 0x00]); // NULL
    encode_tlv(0x30, &inner)
}

/// Builds a minimal SNMPv2c `GetRequest` (`public`) querying `sysDescr.0` and `sysName.0`.
pub fn build_snmp_v2c_sys_get(request_id: i32) -> Vec<u8> {
    let mut varbinds = Vec::new();
    varbinds.extend_from_slice(&encode_varbind_null(OID_SYS_DESCR));
    varbinds.extend_from_slice(&encode_varbind_null(OID_SYS_NAME));
    let varbind_list = encode_tlv(0x30, &varbinds);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&encode_integer(request_id));
    pdu_body.extend_from_slice(&encode_integer(0)); // error-status
    pdu_body.extend_from_slice(&encode_integer(0)); // error-index
    pdu_body.extend_from_slice(&varbind_list);
    let pdu = encode_tlv(0xa0, &pdu_body); // GetRequest-PDU

    let mut msg_body = Vec::new();
    msg_body.extend_from_slice(&encode_integer(1)); // version = 1 (SNMPv2c)
    msg_body.extend_from_slice(&encode_tlv(0x04, b"public"));
    msg_body.extend_from_slice(&pdu);
    encode_tlv(0x30, &msg_body)
}

fn read_ber_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let tag = data[offset];
    let len_byte = data[offset + 1];

    let (len, val_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), offset + 2)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[offset + 2..offset + 2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, offset + 2 + count)
    };

    let val_end = val_start.checked_add(len)?;
    if val_end > data.len() {
        return None;
    }
    Some((tag, &data[val_start..val_end], val_end))
}

fn decode_ber_i32(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc: i32 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        acc = (acc << 8) | i32::from(b);
    }
    Some(acc)
}

fn sanitize_snmp_text(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let bounded = cleaned.chars().take(256).collect::<String>();
    (!bounded.is_empty()).then_some(bounded)
}

/// Parses an SNMPv1/v2c `GetResponse` payload and extracts `(request_id, sysDescr, sysName)`.
pub fn parse_snmp_sys_response(raw: &[u8]) -> Option<(i32, Option<String>, Option<String>)> {
    let bounded = &raw[..raw.len().min(MAX_SNMP_PACKET_BYTES)];
    let (msg_tag, msg_val, _) = read_ber_tlv(bounded, 0)?;
    if msg_tag != 0x30 {
        return None;
    }

    // version (INTEGER)
    let (ver_tag, _, pos) = read_ber_tlv(msg_val, 0)?;
    if ver_tag != 0x02 {
        return None;
    }
    // community (OCTET STRING)
    let (comm_tag, _, pos) = read_ber_tlv(msg_val, pos)?;
    if comm_tag != 0x04 {
        return None;
    }
    // GetResponse-PDU (0xa2)
    let (pdu_tag, pdu_val, _) = read_ber_tlv(msg_val, pos)?;
    if pdu_tag != 0xa2 {
        return None;
    }

    // request-id, error-status, error-index
    let (req_tag, req_bytes, ppos) = read_ber_tlv(pdu_val, 0)?;
    if req_tag != 0x02 {
        return None;
    }
    let request_id = decode_ber_i32(req_bytes)?;

    let (es_tag, _, ppos) = read_ber_tlv(pdu_val, ppos)?;
    if es_tag != 0x02 {
        return None;
    }
    let (ei_tag, _, ppos) = read_ber_tlv(pdu_val, ppos)?;
    if ei_tag != 0x02 {
        return None;
    }

    // varbind-list (SEQUENCE)
    let (vbl_tag, vbl_val, _) = read_ber_tlv(pdu_val, ppos)?;
    if vbl_tag != 0x30 {
        return None;
    }

    let mut sys_descr: Option<String> = None;
    let mut sys_name: Option<String> = None;
    let mut vpos = 0usize;

    while vpos < vbl_val.len() {
        let (vb_tag, vb_val, next_vpos) = read_ber_tlv(vbl_val, vpos)?;
        vpos = next_vpos;
        if vb_tag != 0x30 {
            continue;
        }
        let (oid_tag, oid_val, val_off) = read_ber_tlv(vb_val, 0)?;
        if oid_tag != 0x06 {
            continue;
        }
        let (val_tag, val_bytes, _) = read_ber_tlv(vb_val, val_off)?;
        if val_tag != 0x04 {
            continue;
        }
        if oid_val == OID_SYS_DESCR && sys_descr.is_none() {
            sys_descr = sanitize_snmp_text(val_bytes);
        } else if oid_val == OID_SYS_NAME && sys_name.is_none() {
            sys_name = sanitize_snmp_text(val_bytes);
        }
    }

    if sys_descr.is_none() && sys_name.is_none() {
        return None;
    }

    Some((request_id, sys_descr, sys_name))
}

/// Sends guarded SNMPv2c `public` `sysDescr`/`sysName` queries on `UDP 161`
/// to up to `MAX_SNMP_HOSTS` live IPv4 LAN hosts and collects responses within `timeout`.
pub async fn query_snmp_hosts(
    ips: &[IpAddr],
    timeout: Duration,
) -> Result<Vec<SnmpInfo>, WholanError> {
    for &ip in ips {
        guard::validate_lan_addr(ip)?;
    }
    let v4_targets: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| ip.is_ipv4())
        .take(MAX_SNMP_HOSTS)
        .collect();
    if v4_targets.is_empty() {
        return Ok(Vec::new());
    }

    let first_dest = SocketAddr::new(v4_targets[0], SNMP_PORT);
    let socket = guard::guarded_udp_socket(first_dest).await?;
    let mut req_to_ip: BTreeMap<i32, IpAddr> = BTreeMap::new();

    for (idx, &ip) in v4_targets.iter().enumerate() {
        let req_id = 0x534E_0000i32 + (idx as i32);
        let pkt = build_snmp_v2c_sys_get(req_id);
        let dest = SocketAddr::new(ip, SNMP_PORT);
        if socket.send_to(&pkt, dest).await.is_ok() {
            req_to_ip.insert(req_id, ip);
        }
    }

    if req_to_ip.is_empty() {
        return Ok(Vec::new());
    }

    let mut by_ip: BTreeMap<IpAddr, SnmpInfo> = BTreeMap::new();
    let mut buf = [0u8; MAX_SNMP_PACKET_BYTES];
    let deadline = tokio::time::Instant::now() + timeout;

    while by_ip.len() < req_to_ip.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if guard::validate_lan_addr(src.ip()).is_err() {
                    continue;
                }
                if let Some((req_id, sys_descr, sys_name)) = parse_snmp_sys_response(&buf[..len]) {
                    if let Some(&expected_ip) = req_to_ip.get(&req_id) {
                        if expected_ip == src.ip() {
                            by_ip.entry(expected_ip).or_insert(SnmpInfo {
                                ip: expected_ip.to_string(),
                                sys_descr,
                                sys_name,
                            });
                        }
                    }
                }
            }
            _ => break,
        }
    }

    Ok(by_ip.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn build_mock_snmp_response(req_id: i32, descr: &str, name: &str) -> Vec<u8> {
        let mut vb1 = encode_tlv(0x06, OID_SYS_DESCR);
        vb1.extend_from_slice(&encode_tlv(0x04, descr.as_bytes()));
        let vb1 = encode_tlv(0x30, &vb1);

        let mut vb2 = encode_tlv(0x06, OID_SYS_NAME);
        vb2.extend_from_slice(&encode_tlv(0x04, name.as_bytes()));
        let vb2 = encode_tlv(0x30, &vb2);

        let mut vbs = Vec::new();
        vbs.extend_from_slice(&vb1);
        vbs.extend_from_slice(&vb2);
        let vbl = encode_tlv(0x30, &vbs);

        let mut pdu_body = Vec::new();
        pdu_body.extend_from_slice(&encode_integer(req_id));
        pdu_body.extend_from_slice(&encode_integer(0));
        pdu_body.extend_from_slice(&encode_integer(0));
        pdu_body.extend_from_slice(&vbl);
        let pdu = encode_tlv(0xa2, &pdu_body);

        let mut msg = Vec::new();
        msg.extend_from_slice(&encode_integer(1));
        msg.extend_from_slice(&encode_tlv(0x04, b"public"));
        msg.extend_from_slice(&pdu);
        encode_tlv(0x30, &msg)
    }

    #[test]
    fn builds_and_parses_snmp_v2c_sys_descr_and_sys_name() {
        let req = build_snmp_v2c_sys_get(4242);
        assert_eq!(req[0], 0x30);
        assert!(req.windows(6).any(|w| w == b"public"));

        let resp = build_mock_snmp_response(
            4242,
            "Linux RouterOS 7.14.2 MikroTik\r\nRB5009",
            "Main-Gateway",
        );
        let parsed = parse_snmp_sys_response(&resp).expect("valid SNMP response");
        assert_eq!(parsed.0, 4242);
        assert_eq!(
            parsed.1.as_deref(),
            Some("Linux RouterOS 7.14.2 MikroTik RB5009")
        );
        assert_eq!(parsed.2.as_deref(), Some("Main-Gateway"));
    }

    #[test]
    fn rejects_truncated_or_malformed_snmp_safely() {
        assert!(parse_snmp_sys_response(&[]).is_none());
        assert!(parse_snmp_sys_response(&[0x30, 0x82, 0xff, 0xff]).is_none());
        assert!(parse_snmp_sys_response(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_none());
        let valid = build_mock_snmp_response(1, "Brother HL-L2350DW", "BRN-Printer");
        for cut in 0..valid.len() {
            let _ = parse_snmp_sys_response(&valid[..cut]);
        }
    }

    #[test]
    fn query_snmp_hosts_blocks_public_ips() {
        crate::runtime::block_on(async {
            let err = query_snmp_hosts(
                &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
                Duration::from_millis(100),
            )
            .await
            .expect_err("public IP must be blocked");
            assert_eq!(err, WholanError::PublicIpBlocked);
        })
        .expect("block_on");
    }
}
