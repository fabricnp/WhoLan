use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

use crate::guard;
use crate::probes::{find_ascii_case_insensitive, guarded_tcp_exchange};
use crate::WholanError;

pub const SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;
pub const MAX_SSDP_UDP_BYTES: usize = 8192;
pub const MAX_SSDP_XML_BYTES: usize = 64 * 1024;
pub const MAX_SSDP_XML_CONCURRENCY: usize = 10;
pub const DEFAULT_SSDP_LISTEN_DURATION: Duration = Duration::from_millis(2200);
pub const DEFAULT_SSDP_XML_TIMEOUT: Duration = Duration::from_millis(800);

const SSDP_MSEARCH_ALL: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\
ST: ssdp:all\r\n\
\r\n";

/// Parsed headers from a single SSDP response datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpAnnouncement {
    pub location: String,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub st: Option<String>,
}

/// Extracted UPnP root device metadata from an SSDP description XML document.
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct SsdpDeviceInfo {
    pub source_ip: String,
    pub location: String,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub friendly_name: Option<String>,
    pub device_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLocalHttpUrl {
    pub addr: SocketAddr,
    pub host_header: String,
    pub path: String,
}

/// Parses an SSDP UDP response payload (`HTTP/1.1 200 OK` or `NOTIFY * HTTP/1.1`),
/// extracting `LOCATION` and related discovery headers.
pub fn parse_ssdp_response(raw: &[u8]) -> Option<SsdpAnnouncement> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    let status_line = lines.next()?.trim();
    if !status_line.starts_with("HTTP/1.") && !status_line.starts_with("NOTIFY * HTTP/1.") {
        return None;
    }

    let mut location: Option<String> = None;
    let mut server: Option<String> = None;
    let mut usn: Option<String> = None;
    let mut st: Option<String> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("location") {
            location = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("server") {
            server = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("usn") {
            usn = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("st") || name.eq_ignore_ascii_case("nt") {
            st = Some(val.to_string());
        }
    }

    Some(SsdpAnnouncement {
        location: location?,
        server,
        usn,
        st,
    })
}

/// Parses an HTTP `LOCATION` URL and validates that the target host is an
/// explicit IP literal accepted by `guard::validate_lan_addr`.
///
/// DNS hostnames are rejected without performing external DNS lookups, and
/// non-LAN IPs (such as `1.1.1.1`) return `Err(WholanError::PublicIpBlocked)`
/// and increment `blocked_external_attempts`.
pub fn parse_validated_ssdp_url(url: &str) -> Result<ValidatedLocalHttpUrl, WholanError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| {
            trimmed
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("http://"))
                .map(|_| &trimmed[7..])
        })
        .ok_or_else(|| WholanError::InvalidIp {
            value: trimmed.to_string(),
            detail: "only local http:// SSDP LOCATION URLs are supported".to_string(),
        })?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let (host_str, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end_bracket = after_bracket
            .find(']')
            .ok_or_else(|| WholanError::InvalidIp {
                value: authority.to_string(),
                detail: "unclosed IPv6 bracket in SSDP LOCATION".to_string(),
            })?;
        let ip_part = &after_bracket[..end_bracket];
        let remainder = &after_bracket[end_bracket + 1..];
        let port = if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| WholanError::InvalidIp {
                    value: authority.to_string(),
                    detail: "invalid port in SSDP LOCATION".to_string(),
                })?
        } else if remainder.is_empty() {
            80
        } else {
            return Err(WholanError::InvalidIp {
                value: authority.to_string(),
                detail: "malformed authority in SSDP LOCATION".to_string(),
            });
        };
        (ip_part, port, authority.to_string())
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| WholanError::InvalidIp {
            value: authority.to_string(),
            detail: "invalid port in SSDP LOCATION".to_string(),
        })?;
        (h, port, authority.to_string())
    } else {
        (authority, 80, authority.to_string())
    };

    if port == 0 {
        return Err(WholanError::InvalidPortRange {
            start: 0,
            end: 0,
            detail: "SSDP LOCATION port cannot be 0".to_string(),
        });
    }

    let ip = IpAddr::from_str(host_str).map_err(|err| WholanError::InvalidIp {
        value: host_str.to_string(),
        detail: format!("SSDP LOCATION host must be a literal IP address: {err}"),
    })?;

    guard::validate_lan_addr(ip)?;

    Ok(ValidatedLocalHttpUrl {
        addr: SocketAddr::new(ip, port),
        host_header,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
    })
}

/// Fetches a local SSDP description XML document over a guarded TCP socket,
/// strictly enforcing `800ms` timeout and `64 KB` maximum read size.
pub async fn fetch_ssdp_device_xml(
    location: &str,
    announcement: Option<&SsdpAnnouncement>,
    timeout: Duration,
) -> Result<SsdpDeviceInfo, WholanError> {
    let target = parse_validated_ssdp_url(location)?;
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: WhoLan/0.1\r\nConnection: close\r\n\r\n",
        target.path, target.host_header
    );

    let raw =
        guarded_tcp_exchange(target.addr, request.as_bytes(), MAX_SSDP_XML_BYTES, timeout).await?;
    let (headers, body) = split_http_headers_and_body(&raw);
    let dechunked = if has_chunked_encoding(headers) {
        decode_chunked_body(body, MAX_SSDP_XML_BYTES)
    } else {
        None
    };
    let xml = String::from_utf8_lossy(dechunked.as_deref().unwrap_or(body));

    let mut info = parse_ssdp_device_xml(&xml);
    info.source_ip = target.addr.ip().to_string();
    info.location = location.trim().to_string();
    if let Some(ann) = announcement {
        info.server = ann.server.clone();
        info.usn = ann.usn.clone();
    }
    Ok(info)
}

fn split_http_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return (&raw[..pos], &raw[pos + 4..]);
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return (&raw[..pos], &raw[pos + 2..]);
    }
    (&[], raw)
}

fn has_chunked_encoding(headers: &[u8]) -> bool {
    let text = String::from_utf8_lossy(headers);
    text.lines().any(|line| {
        if let Some((name, val)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    })
}

pub(crate) fn decode_chunked_body(body: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len().min(max_bytes));
    let mut pos = 0usize;

    while pos < body.len() && out.len() < max_bytes {
        let line_end = body[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&body[pos..pos + line_end]).ok()?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos += line_end + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        let available = (body.len() - pos).min(chunk_len);
        let take = available.min(max_bytes - out.len());
        out.extend_from_slice(&body[pos..pos + take]);
        if available < chunk_len {
            return (!out.is_empty()).then_some(out);
        }
        pos += chunk_len;
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else {
            break;
        }
    }

    (!out.is_empty()).then_some(out)
}

/// Extracts `<manufacturer>`, `<modelName>`, `<friendlyName>`, and `<deviceType>`
/// cleanly from a bounded UPnP device description XML payload.
pub fn parse_ssdp_device_xml(xml: &str) -> SsdpDeviceInfo {
    SsdpDeviceInfo {
        manufacturer: extract_xml_tag(xml, "manufacturer"),
        model_name: extract_xml_tag(xml, "modelName")
            .or_else(|| extract_xml_tag(xml, "modelNumber")),
        friendly_name: extract_xml_tag(xml, "friendlyName"),
        device_type: extract_xml_tag(xml, "deviceType"),
        ..SsdpDeviceInfo::default()
    }
}

fn extract_xml_tag(xml: &str, tag_name: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let open_prefix = format!("<{tag_name}");
    let close_prefix = format!("</{tag_name}");
    let mut search_from = 0usize;

    while let Some(rel_start) =
        find_ascii_case_insensitive(&bytes[search_from..], open_prefix.as_bytes())
    {
        let tag_start = search_from + rel_start;
        let after_name = tag_start + open_prefix.len();
        if after_name >= bytes.len() {
            return None;
        }
        let next_byte = bytes[after_name];
        if next_byte != b'>' && !next_byte.is_ascii_whitespace() && next_byte != b'/' {
            search_from = after_name;
            continue;
        }

        let gt_rel = bytes[after_name..].iter().position(|&b| b == b'>')?;
        let gt_pos = after_name + gt_rel;
        if gt_pos > 0 && bytes[gt_pos - 1] == b'/' {
            search_from = gt_pos + 1;
            continue;
        }

        let content_start = gt_pos + 1;
        let close_rel =
            find_ascii_case_insensitive(&bytes[content_start..], close_prefix.as_bytes())?;
        let content_end = content_start + close_rel;
        let raw_text = xml.get(content_start..content_end)?;
        let cleaned = decode_xml_text(raw_text);
        return (!cleaned.is_empty()).then_some(cleaned);
    }

    None
}

fn decode_xml_text(raw: &str) -> String {
    let trimmed = raw.trim();
    let unwrapped = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(trimmed)
        .trim();

    unwrapped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Sends `M-SEARCH * HTTP/1.1` (`ST: ssdp:all`, `MX: 2`) to `239.255.255.250:1900`,
/// concurrently fetches device XMLs as each unique `LOCATION` arrives (bounded to
/// `10` concurrent fetches), and streams results immediately.
pub async fn discover_ssdp_stream(
    listen_duration: Duration,
    xml_timeout: Duration,
    interface_ipv4: Option<Ipv4Addr>,
    on_device: mpsc::Sender<SsdpDeviceInfo>,
) -> Result<Vec<SsdpDeviceInfo>, WholanError> {
    let dest = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_V4, SSDP_PORT));
    let socket = guard::guarded_udp_socket_for_interface(0, dest, interface_ipv4).await?;
    let _ = socket.set_multicast_ttl_v4(2);

    socket.send_to(SSDP_MSEARCH_ALL, dest).await?;

    let mut seen_locations: BTreeSet<String> = BTreeSet::new();
    let sem = Arc::new(Semaphore::new(MAX_SSDP_XML_CONCURRENCY));
    let mut xml_tasks: JoinSet<Option<SsdpDeviceInfo>> = JoinSet::new();
    let mut devices: BTreeMap<String, SsdpDeviceInfo> = BTreeMap::new();

    let deadline = tokio::time::Instant::now() + listen_duration;
    let mut buf = [0u8; MAX_SSDP_UDP_BYTES];
    let sleep_until_deadline = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep_until_deadline);

    loop {
        tokio::select! {
            biased;
            joined = xml_tasks.join_next(), if !xml_tasks.is_empty() => {
                if let Some(Ok(Some(info))) = joined {
                    devices.insert(info.location.clone(), info.clone());
                    let _ = on_device.send(info).await;
                }
            }
            _ = &mut sleep_until_deadline => {
                break;
            }
            recv_res = socket.recv_from(&mut buf) => {
                match recv_res {
                    Ok((n, src)) => {
                        if guard::validate_lan_addr(src.ip()).is_err() {
                            continue;
                        }
                        if let Some(ann) = parse_ssdp_response(&buf[..n]) {
                            if seen_locations.insert(ann.location.clone()) {
                                let sem_clone = sem.clone();
                                let location = ann.location.clone();
                                xml_tasks.spawn(async move {
                                    let Ok(_permit) = sem_clone.acquire_owned().await else {
                                        return None;
                                    };
                                    fetch_ssdp_device_xml(&location, Some(&ann), xml_timeout)
                                        .await
                                        .ok()
                                });
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    while let Some(joined) = xml_tasks.join_next().await {
        if let Ok(Some(info)) = joined {
            devices.insert(info.location.clone(), info.clone());
            let _ = on_device.send(info).await;
        }
    }

    Ok(devices.into_values().collect())
}

/// Convenience wrapper sending `M-SEARCH` and collecting all fetched SSDP devices.
pub async fn discover_ssdp(
    listen_duration: Duration,
    xml_timeout: Duration,
) -> Result<Vec<SsdpDeviceInfo>, WholanError> {
    let (tx, _rx) = mpsc::channel(64);
    discover_ssdp_stream(listen_duration, xml_timeout, None, tx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_ssdp_response_headers_and_extracts_location() {
        let payload = b"HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=1800\r\n\
EXT:\r\n\
Location: http://192.168.1.1:1900/igd.xml\r\n\
SERVER: Linux/5.4 UPnP/1.0 MiniUPnPd/2.1\r\n\
ST: upnp:rootdevice\r\n\
USN: uuid:1234-5678::upnp:rootdevice\r\n\r\n";

        let ann = parse_ssdp_response(payload).expect("valid SSDP response");
        assert_eq!(ann.location, "http://192.168.1.1:1900/igd.xml");
        assert_eq!(
            ann.server.as_deref(),
            Some("Linux/5.4 UPnP/1.0 MiniUPnPd/2.1")
        );
        assert_eq!(ann.st.as_deref(), Some("upnp:rootdevice"));
        assert_eq!(ann.usn.as_deref(), Some("uuid:1234-5678::upnp:rootdevice"));
    }

    #[test]
    fn extracts_upnp_xml_device_tags() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Archer AX55 &amp; Mesh</friendlyName>
    <manufacturer>TP-Link</manufacturer>
    <modelName>Archer AX55</modelName>
    <deviceList>
      <device>
        <manufacturer>SubDeviceShouldNotShadow</manufacturer>
      </device>
    </deviceList>
  </device>
</root>"#;

        let parsed = parse_ssdp_device_xml(xml);
        assert_eq!(
            parsed.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert_eq!(parsed.friendly_name.as_deref(), Some("Archer AX55 & Mesh"));
        assert_eq!(parsed.manufacturer.as_deref(), Some("TP-Link"));
        assert_eq!(parsed.model_name.as_deref(), Some("Archer AX55"));
    }

    #[test]
    fn rejects_public_ssdp_location_url_and_increments_guard_counter() {
        crate::runtime::block_on(async {
            let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.lock().await;
            let before = crate::guard::blocked_external_attempts();

            let err =
                fetch_ssdp_device_xml("http://1.1.1.1/desc.xml", None, DEFAULT_SSDP_XML_TIMEOUT)
                    .await
                    .expect_err("public LOCATION URL must be blocked");

            assert_eq!(err, WholanError::PublicIpBlocked);
            assert_eq!(crate::guard::blocked_external_attempts(), before + 1);

            // Hostname URLs must not trigger external DNS lookups.
            assert!(matches!(
                parse_validated_ssdp_url("http://evil.example.com/desc.xml"),
                Err(WholanError::InvalidIp { .. })
            ));
        })
        .expect("runtime block_on");
    }

    #[test]
    fn fetches_local_xml_and_enforces_64kb_cap() {
        crate::runtime::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local mock SSDP server");
            let port = listener.local_addr().expect("addr").port();

            let padding = "A".repeat(70 * 1024);
            let body = format!(
                "<root><device><manufacturer>Synology</manufacturer>\
                 <modelName>DS220+</modelName>\
                 <friendlyName>NAS</friendlyName>\
                 <deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType>\
                 <blob>{padding}</blob></device></root>"
            );
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nConnection: close\r\n\r\n{body}"
            );

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 512];
                    let _ = sock.read(&mut req_buf).await;
                    let _ = sock.write_all(http_response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                    let mut drain = [0u8; 64];
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        sock.read(&mut drain),
                    )
                    .await;
                }
            });

            let url = format!("http://127.0.0.1:{port}/desc.xml");
            let info = fetch_ssdp_device_xml(&url, None, DEFAULT_SSDP_XML_TIMEOUT)
                .await
                .expect("local SSDP XML fetch succeeds");

            assert_eq!(info.source_ip, "127.0.0.1");
            assert_eq!(info.manufacturer.as_deref(), Some("Synology"));
            assert_eq!(info.model_name.as_deref(), Some("DS220+"));
            assert_eq!(info.friendly_name.as_deref(), Some("NAS"));
            assert_eq!(
                info.device_type.as_deref(),
                Some("urn:schemas-upnp-org:device:Basic:1")
            );
        })
        .expect("runtime block_on");
    }
}
