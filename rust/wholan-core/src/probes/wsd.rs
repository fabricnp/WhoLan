use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::guard;
use crate::probes::find_ascii_case_insensitive;
use crate::WholanError;

pub const WSD_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const WSD_PORT: u16 = 3702;
pub const MAX_WSD_PACKET_BYTES: usize = 16 * 1024;
pub const DEFAULT_WSD_LISTEN_DURATION: Duration = Duration::from_millis(1400);

/// Parsed WS-Discovery (`UDP 3702`) announcement, commonly emitted by ONVIF
/// network cameras, NVRs, network printers, and Windows hosts.
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct WsdDeviceInfo {
    pub source_ip: String,
    pub types: Vec<String>,
    pub scopes: Vec<String>,
    pub xaddrs: Vec<String>,
    pub friendly_name: Option<String>,
    pub hardware_model: Option<String>,
}

/// Builds a WS-Discovery SOAP Probe payload targeting ONVIF
/// `dn:NetworkVideoTransmitter` devices (or general WSD devices when `types` is empty).
pub fn build_wsd_probe(message_uuid: &str, types: &str) -> String {
    let types_el = if types.trim().is_empty() {
        String::new()
    } else {
        format!("<d:Types>{types}</d:Types>")
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" \
xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" \
xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">\
<e:Header>\
<w:MessageID>urn:uuid:{message_uuid}</w:MessageID>\
<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>\
<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>\
</e:Header>\
<e:Body><d:Probe>{types_el}</d:Probe></e:Body>\
</e:Envelope>"
    )
}

/// Parses a bounded WS-Discovery SOAP `ProbeMatches` or `Hello` XML payload,
/// extracting `Types`, `Scopes`, `XAddrs` (filtering strictly to LAN IPs),
/// and ONVIF `name`/`hardware` tokens.
pub fn parse_wsd_response(
    source_ip: IpAddr,
    raw: &[u8],
) -> Result<Option<WsdDeviceInfo>, WholanError> {
    guard::validate_lan_addr(source_ip)?;
    if raw.is_empty() {
        return Ok(None);
    }
    let bounded = &raw[..raw.len().min(MAX_WSD_PACKET_BYTES)];
    let xml = String::from_utf8_lossy(bounded);

    let types = extract_local_tag_text(&xml, "Types")
        .map(|s| {
            s.split_whitespace()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let scopes = extract_local_tag_text(&xml, "Scopes")
        .map(|s| {
            s.split_whitespace()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let raw_xaddrs = extract_local_tag_text(&xml, "XAddrs")
        .map(|s| {
            s.split_whitespace()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut xaddrs = Vec::new();
    for url in raw_xaddrs {
        if validate_wsd_xaddr(&url)? {
            xaddrs.push(url);
        }
    }

    if types.is_empty() && scopes.is_empty() && xaddrs.is_empty() {
        return Ok(None);
    }

    let friendly_name = extract_onvif_scope_value(&scopes, "/name/");
    let hardware_model = extract_onvif_scope_value(&scopes, "/hardware/");

    Ok(Some(WsdDeviceInfo {
        source_ip: source_ip.to_string(),
        types,
        scopes,
        xaddrs,
        friendly_name,
        hardware_model,
    }))
}

fn validate_wsd_xaddr(url: &str) -> Result<bool, WholanError> {
    let trimmed = url.trim();
    let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else {
        return Ok(false);
    };

    let authority = rest.split('/').next().unwrap_or("");
    let host_str = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };

    let Ok(ip) = IpAddr::from_str(host_str) else {
        return Ok(false);
    };
    guard::validate_lan_addr(ip)?;
    Ok(true)
}

fn extract_onvif_scope_value(scopes: &[String], marker: &str) -> Option<String> {
    for scope in scopes {
        let lower = scope.to_ascii_lowercase();
        if let Some(idx) = lower.find(marker) {
            let val = &scope[idx + marker.len()..];
            let decoded = percent_decode(val.trim());
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extracts text inside `<prefix:TagName ...>...</prefix:TagName>` or `<TagName>...</TagName>`.
fn extract_local_tag_text(xml: &str, local_name: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut search = 0usize;
    let needle = local_name.as_bytes();

    while let Some(rel) = find_ascii_case_insensitive(&bytes[search..], needle) {
        let name_start = search + rel;
        let name_end = name_start + needle.len();
        search = name_end;

        if name_start == 0 || name_end >= bytes.len() {
            continue;
        }
        // Check tag boundary before name: either `<` or `:` preceded by `<prefix`
        let open_lt = match bytes[name_start - 1] {
            b'<' => name_start - 1,
            b':' => {
                let Some(lt) = bytes[..name_start].iter().rposition(|&b| b == b'<') else {
                    continue;
                };
                if bytes.get(lt + 1) == Some(&b'/') {
                    continue;
                }
                if !bytes[lt + 1..name_start - 1]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    continue;
                }
                lt
            }
            _ => continue,
        };
        let _ = open_lt;

        let next = bytes[name_end];
        if next != b'>' && !next.is_ascii_whitespace() {
            continue;
        }
        let gt_rel = bytes[name_end..].iter().position(|&b| b == b'>')?;
        let gt_pos = name_end + gt_rel;
        if gt_pos > 0 && bytes[gt_pos - 1] == b'/' {
            continue;
        }
        let content_start = gt_pos + 1;

        // Locate matching closing `</` + optional `prefix:` + `local_name>`
        let close_needle = format!("{local_name}>");
        let mut close_pos = content_start;
        while let Some(c_rel) =
            find_ascii_case_insensitive(&bytes[close_pos..], close_needle.as_bytes())
        {
            let c_name_start = close_pos + c_rel;
            let prefix_slice = &bytes[content_start..c_name_start];
            if let Some(rel_lt) = prefix_slice.windows(2).rposition(|w| w == b"</") {
                let between = &prefix_slice[rel_lt + 2..];
                let valid_prefix = between.is_empty()
                    || (between.ends_with(b":")
                        && between[..between.len() - 1]
                            .iter()
                            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
                if valid_prefix {
                    let content_end = content_start + rel_lt;
                    let text = xml.get(content_start..content_end)?.trim();
                    if !text.is_empty() {
                        return Some(text.to_string());
                    }
                    break;
                }
            }
            close_pos = c_name_start + close_needle.len();
        }
    }
    None
}

/// Sends guarded WS-Discovery probes (`239.255.255.250:3702`) for ONVIF cameras
/// and general WSD devices, streaming unique host results incrementally as replies arrive.
pub async fn discover_wsd_stream(
    listen_duration: Duration,
    interface_ipv4: Option<Ipv4Addr>,
    on_device: mpsc::Sender<WsdDeviceInfo>,
) -> Result<Vec<WsdDeviceInfo>, WholanError> {
    let dest = SocketAddr::V4(SocketAddrV4::new(WSD_MULTICAST_V4, WSD_PORT));
    let socket = guard::guarded_udp_socket_for_interface(0, dest, interface_ipv4).await?;
    let _ = socket.set_multicast_ttl_v4(2);

    let onvif_probe = build_wsd_probe(
        "77686f6c-616e-4f4e-5649-460000000001",
        "dn:NetworkVideoTransmitter",
    );
    let generic_probe = build_wsd_probe("77686f6c-616e-5753-4400-000000000002", "");

    socket.send_to(onvif_probe.as_bytes(), dest).await?;
    let _ = socket.send_to(generic_probe.as_bytes(), dest).await;

    let mut devices: BTreeMap<IpAddr, WsdDeviceInfo> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + listen_duration;
    let mut buf = [0u8; MAX_WSD_PACKET_BYTES];

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let Ok(Some(parsed)) = parse_wsd_response(src.ip(), &buf[..n]) else {
                    continue;
                };
                let entry = devices.entry(src.ip()).or_default();
                let changed = merge_wsd_device(entry, parsed);
                if changed {
                    let _ = on_device.send(entry.clone()).await;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    Ok(devices.into_values().collect())
}

fn merge_wsd_device(dst: &mut WsdDeviceInfo, src: WsdDeviceInfo) -> bool {
    let mut changed = false;
    if dst.source_ip.is_empty() && !src.source_ip.is_empty() {
        dst.source_ip = src.source_ip;
        changed = true;
    }
    for t in src.types {
        if !dst.types.contains(&t) {
            dst.types.push(t);
            changed = true;
        }
    }
    for s in src.scopes {
        if !dst.scopes.contains(&s) {
            dst.scopes.push(s);
            changed = true;
        }
    }
    for x in src.xaddrs {
        if !dst.xaddrs.contains(&x) {
            dst.xaddrs.push(x);
            changed = true;
        }
    }
    if dst.friendly_name.is_none() && src.friendly_name.is_some() {
        dst.friendly_name = src.friendly_name;
        changed = true;
    }
    if dst.hardware_model.is_none() && src.hardware_model.is_some() {
        dst.hardware_model = src.hardware_model;
        changed = true;
    }
    changed
}

/// Convenience wrapper collecting WS-Discovery devices without incremental streaming.
pub async fn discover_wsd(listen_duration: Duration) -> Result<Vec<WsdDeviceInfo>, WholanError> {
    let (tx, _rx) = mpsc::channel(64);
    discover_wsd_stream(listen_duration, None, tx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_onvif_ws_discovery_probe_match_and_decodes_scopes() {
        let soap = br#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <env:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <d:Types>dn:NetworkVideoTransmitter</d:Types>
        <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Front%20Door%20Cam onvif://www.onvif.org/hardware/Reolink%20RLC-520A</d:Scopes>
        <d:XAddrs>http://192.168.1.90:8000/onvif/device_service</d:XAddrs>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </env:Body>
</env:Envelope>"#;

        let info = parse_wsd_response(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 90)), soap)
            .expect("valid LAN WSD payload")
            .expect("extracted WsdDeviceInfo");

        assert_eq!(info.source_ip, "192.168.1.90");
        assert_eq!(info.types, vec!["dn:NetworkVideoTransmitter"]);
        assert_eq!(info.friendly_name.as_deref(), Some("Front Door Cam"));
        assert_eq!(info.hardware_model.as_deref(), Some("Reolink RLC-520A"));
        assert_eq!(
            info.xaddrs,
            vec!["http://192.168.1.90:8000/onvif/device_service"]
        );
    }

    #[test]
    fn rejects_public_source_or_public_xaddrs_in_wsd_response() {
        let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.blocking_lock();
        let before = crate::guard::blocked_external_attempts();

        let soap = br#"<e:Envelope><e:Body><d:ProbeMatches><d:ProbeMatch>
            <d:Types>dn:NetworkVideoTransmitter</d:Types>
            <d:XAddrs>http://1.1.1.1/onvif/device_service</d:XAddrs>
        </d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>"#;

        let err = parse_wsd_response(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91)), soap)
            .expect_err("public XAddrs must be rejected");
        assert_eq!(err, WholanError::PublicIpBlocked);
        assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
    }
}
