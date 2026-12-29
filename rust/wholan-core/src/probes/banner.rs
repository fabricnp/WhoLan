use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;

use crate::guard;
use crate::probes::ssdp::decode_chunked_body;
use crate::probes::{find_ascii_case_insensitive, guarded_tcp_exchange};
use crate::WholanError;

pub const MAX_BANNER_BYTES: usize = 16 * 1024;
pub const MAX_SSH_BANNER_BYTES: usize = 512;
pub const MAX_RTSP_BANNER_BYTES: usize = 2048;
pub const DEFAULT_BANNER_TIMEOUT: Duration = Duration::from_millis(600);
pub const SSH_PORT: u16 = 22;
pub const SMB_PORT: u16 = 445;
pub const ROKU_ECP_PORT: u16 = 8060;
pub const RTSP_PORTS: [u16; 2] = [554, 8554];
pub const HTTP_BANNER_PORTS: [u16; 6] = [80, 631, 5000, 8001, 8008, 8080];
pub const HTTPS_BANNER_PORTS: [u16; 2] = [443, 8443];
pub const BANNER_PORTS: [u16; 8] = [80, 443, 631, 5000, 8001, 8008, 8080, 8443];
pub const ALL_BANNER_PORTS: [u16; 13] = [
    22, 80, 443, 445, 554, 631, 5000, 8001, 8008, 8060, 8080, 8443, 8554,
];

/// Extracted HTTP/HTTPS banner metadata for a single LAN port.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PortBanner {
    pub ip: String,
    pub port: u16,
    pub is_tls: bool,
    pub server_header: Option<String>,
    pub html_title: Option<String>,
    pub tls_cn: Option<String>,
}

/// Parsed HTTP response header/title fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpBanner {
    pub server_header: Option<String>,
    pub html_title: Option<String>,
    pub truncated: bool,
}

/// Returns `true` if `port` is one of the HTTPS banner ports (`443` or `8443`).
#[inline]
pub const fn is_https_banner_port(port: u16) -> bool {
    port == 443 || port == 8443
}

/// Parses HTTP `Server:` header, `WWW-Authenticate` realm / `X-Powered-By`, and
/// `<title>...</title>` cleanly from raw HTTP bytes (including `chunked` encoding),
/// safely handling truncation at `MAX_BANNER_BYTES` (16 KB).
pub fn parse_http_banner(raw: &[u8]) -> HttpBanner {
    let truncated = raw.len() >= MAX_BANNER_BYTES;
    let bounded = &raw[..raw.len().min(MAX_BANNER_BYTES)];

    let (header_bytes, body_bytes) =
        if let Some(pos) = bounded.windows(4).position(|w| w == b"\r\n\r\n") {
            (&bounded[..pos], &bounded[pos + 4..])
        } else if let Some(pos) = bounded.windows(2).position(|w| w == b"\n\n") {
            (&bounded[..pos], &bounded[pos + 2..])
        } else {
            (bounded, &[][..])
        };

    let (server_header, auth_realm, location_hint, is_chunked) =
        extract_http_header_fields(header_bytes);
    let decoded_body = if is_chunked {
        decode_chunked_body(body_bytes, MAX_BANNER_BYTES)
    } else {
        None
    };
    let effective_body = decoded_body.as_deref().unwrap_or(body_bytes);
    let html_title = extract_html_title(effective_body)
        .or_else(|| extract_meta_generator(effective_body))
        .or(auth_realm)
        .or(location_hint);

    HttpBanner {
        server_header,
        html_title,
        truncated,
    }
}

fn extract_http_header_fields(
    header_bytes: &[u8],
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.lines();
    let Some(first_line) = lines.next().map(str::trim) else {
        return (None, None, None, false);
    };
    if !first_line.starts_with("HTTP/") {
        return (None, None, None, false);
    }

    let mut server: Option<String> = None;
    let mut powered_by: Option<String> = None;
    let mut realm: Option<String> = None;
    let mut location: Option<String> = None;
    let mut is_chunked = false;

    for line in lines {
        let trimmed = line.trim();
        let Some((raw_name, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("server") && server.is_none() {
            server = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("x-powered-by") && powered_by.is_none() {
            powered_by = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("www-authenticate") && realm.is_none() {
            realm = extract_auth_realm(val);
        } else if name.eq_ignore_ascii_case("location") && location.is_none() {
            location = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    (server.or(powered_by), realm, location, is_chunked)
}

fn extract_auth_realm(header_value: &str) -> Option<String> {
    let lower = header_value.to_ascii_lowercase();
    let idx = lower.find("realm=")?;
    let rest = header_value[idx + 6..].trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let val = after_quote[..end].trim();
        (!val.is_empty()).then(|| val.to_string())
    } else {
        let end = rest.find([',', ';', ' ']).unwrap_or(rest.len());
        let val = rest[..end].trim();
        (!val.is_empty()).then(|| val.to_string())
    }
}

/// Builds a minimal SMB2 `NEGOTIATE` request (`\xfeSMB`) framed with a 4-byte
/// NetBIOS Session Service length prefix advertising dialects 2.0.2 through 3.1.1.
pub fn build_smb2_negotiate_request() -> Vec<u8> {
    let dialects: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
    let mut smb2 = Vec::with_capacity(64 + 36 + dialects.len() * 2);

    // 64-byte SMB2 Header
    smb2.extend_from_slice(&[0xfe, b'S', b'M', b'B']); // ProtocolId
    smb2.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    smb2.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Status
    smb2.extend_from_slice(&0u16.to_le_bytes()); // Command = NEGOTIATE (0)
    smb2.extend_from_slice(&1u16.to_le_bytes()); // CreditRequest
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Flags
    smb2.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    smb2.extend_from_slice(&0u64.to_le_bytes()); // MessageId
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    smb2.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    smb2.extend_from_slice(&0u64.to_le_bytes()); // SessionId
    smb2.extend_from_slice(&[0u8; 16]); // Signature

    // 36-byte fixed SMB2 NEGOTIATE Request + Dialect array
    smb2.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    smb2.extend_from_slice(&(dialects.len() as u16).to_le_bytes()); // DialectCount
    smb2.extend_from_slice(&1u16.to_le_bytes()); // SecurityMode (signing enabled)
    smb2.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    smb2.extend_from_slice(&[0u8; 16]); // ClientGuid
    smb2.extend_from_slice(&0u64.to_le_bytes()); // ClientStartTime / NegotiateContextOffset
    for d in dialects {
        smb2.extend_from_slice(&d.to_le_bytes());
    }

    let len = smb2.len() as u32;
    let mut framed = Vec::with_capacity(4 + smb2.len());
    framed.push(0x00);
    framed.push(((len >> 16) & 0xff) as u8);
    framed.push(((len >> 8) & 0xff) as u8);
    framed.push((len & 0xff) as u8);
    framed.extend_from_slice(&smb2);
    framed
}

/// Parses an SMB2 `NEGOTIATE` response (`\xfeSMB`) and returns the negotiated dialect label.
pub fn parse_smb2_negotiate_response(raw: &[u8]) -> Option<String> {
    // 4B NetBIOS prefix + 64B SMB2 header + at least 6B of NEGOTIATE response body
    if raw.len() < 4 + 64 + 6 {
        return None;
    }
    if &raw[4..8] != b"\xfeSMB" {
        return None;
    }
    let dialect = u16::from_le_bytes([raw[4 + 64 + 4], raw[4 + 64 + 5]]);
    let label = match dialect {
        0x0202 => "SMB 2.0.2",
        0x0210 => "SMB 2.1",
        0x0300 => "SMB 3.0",
        0x0302 => "SMB 3.0.2",
        0x0311 => "SMB 3.1.1",
        0x02ff => "SMB 2/3",
        _ => "SMB 2/3",
    };
    Some(label.to_string())
}

fn extract_xml_tag_value(raw: &[u8], tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = find_ascii_case_insensitive(raw, open.as_bytes())?;
    let val_start = start + open.len();
    let end_rel = find_ascii_case_insensitive(&raw[val_start..], close.as_bytes())?;
    let text = String::from_utf8_lossy(&raw[val_start..val_start + end_rel]);
    let cleaned: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Parses a Roku ECP `/query/device-info` XML response into `(friendly_name, server_info)`.
pub fn parse_roku_ecp_device_info(raw: &[u8]) -> (Option<String>, Option<String>) {
    let bounded = &raw[..raw.len().min(MAX_BANNER_BYTES)];
    let friendly = extract_xml_tag_value(bounded, "friendly-device-name")
        .or_else(|| extract_xml_tag_value(bounded, "user-device-name"))
        .or_else(|| extract_xml_tag_value(bounded, "default-device-name"));
    let vendor = extract_xml_tag_value(bounded, "vendor-name");
    let model = extract_xml_tag_value(bounded, "model-name");
    let server = match (vendor, model) {
        (Some(v), Some(m)) => Some(format!("{v} {m}")),
        (Some(v), None) => Some(v),
        (None, Some(m)) => Some(format!("Roku {m}")),
        (None, None) => None,
    };
    (friendly, server)
}

/// Parses an SSH initial banner line (e.g., `SSH-2.0-dropbear_2022.83`).
pub fn parse_ssh_banner(raw: &[u8]) -> Option<String> {
    let bounded = &raw[..raw.len().min(MAX_SSH_BANNER_BYTES)];
    let text = String::from_utf8_lossy(bounded);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("SSH-") {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Parses an RTSP `OPTIONS` response for `Server:` and `WWW-Authenticate` realm/`Public:`.
pub fn parse_rtsp_banner(raw: &[u8]) -> (Option<String>, Option<String>) {
    let bounded = &raw[..raw.len().min(MAX_RTSP_BANNER_BYTES)];
    let text = String::from_utf8_lossy(bounded);
    let mut lines = text.lines();
    let Some(first) = lines.next().map(str::trim) else {
        return (None, None);
    };
    if !first.starts_with("RTSP/") {
        return (None, None);
    }

    let mut server: Option<String> = None;
    let mut public_methods: Option<String> = None;
    let mut realm: Option<String> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("server") && server.is_none() {
            server = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("www-authenticate") && realm.is_none() {
            realm = extract_auth_realm(val);
        } else if name.eq_ignore_ascii_case("public") && public_methods.is_none() {
            public_methods = Some(val.to_string());
        }
    }

    let effective_server = match (server, public_methods) {
        (Some(s), _) => Some(format!("RTSP {s}")),
        (None, Some(pub_hdr)) => Some(format!("RTSP ({pub_hdr})")),
        (None, None) => Some("RTSP/1.0".to_string()),
    };
    (effective_server, realm)
}

fn extract_json_string_field(raw: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(&raw[..raw.len().min(MAX_BANNER_BYTES)]).ok()?;
    let body = match text.find("\r\n\r\n") {
        Some(idx) => &text[idx + 4..],
        None => text,
    };
    let pattern = format!("\"{key}\"");
    let start = body.find(&pattern)?;
    let after_key = body[start + pattern.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;

    let mut out = String::new();
    let mut escaped = false;
    for ch in after_quote.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => {
                let trimmed = out.trim();
                return (!trimmed.is_empty()).then(|| trimmed.to_string());
            }
            c => out.push(c),
        }
    }
    None
}

fn extract_html_title(body_bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_case_insensitive(&body_bytes[pos..], b"<title") {
        let start = pos + rel;
        let after_name = start + 6;
        if after_name >= body_bytes.len() {
            return None;
        }
        let next = body_bytes[after_name];
        if next != b'>' && !next.is_ascii_whitespace() {
            pos = after_name;
            continue;
        }
        let gt_rel = body_bytes[after_name..].iter().position(|&b| b == b'>')?;
        let title_start = after_name + gt_rel + 1;
        if title_start >= body_bytes.len() {
            return None;
        }

        let end_rel = find_ascii_case_insensitive(&body_bytes[title_start..], b"</title")?;
        let raw_title = &body_bytes[title_start..title_start + end_rel];
        let lossy = String::from_utf8_lossy(raw_title);
        let collapsed: String = lossy.split_whitespace().collect::<Vec<_>>().join(" ");
        return (!collapsed.is_empty()).then_some(collapsed);
    }
    None
}

fn extract_meta_generator(body_bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_case_insensitive(&body_bytes[pos..], b"<meta") {
        let start = pos + rel;
        let rest = &body_bytes[start..];
        let gt_rel = rest.iter().position(|&b| b == b'>')?;
        let tag = String::from_utf8_lossy(&rest[..=gt_rel]);
        let lower = tag.to_ascii_lowercase();
        if lower.contains("name=\"generator\"") || lower.contains("name='generator'") {
            if let Some(cidx) = lower.find("content=") {
                let after = tag[cidx + 8..].trim_start();
                let val = if let Some(q) = after.strip_prefix('"') {
                    q.split('"').next()
                } else if let Some(q) = after.strip_prefix('\'') {
                    q.split('\'').next()
                } else {
                    after.split(|c: char| c.is_whitespace() || c == '>').next()
                };
                if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
                    return Some(v.to_string());
                }
            }
        }
        pos = start + gt_rel + 1;
    }
    None
}

/// Builds a minimal TLS 1.2 ClientHello record so embedded/router HTTPS servers
/// respond with `ServerHello` and unencrypted `Certificate` handshake bytes.
pub fn build_tls_client_hello() -> Vec<u8> {
    let cipher_suites: [u16; 9] = [
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
    ];

    let mut extensions = Vec::new();
    // supported_groups (0x000a): secp256r1 (0x0017), secp384r1 (0x0018)
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats (0x000b): uncompressed (0x00)
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d)
    extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x01, 0x04, 0x03, 0x08, 0x04, 0x02, 0x01,
    ]);

    let mut body = Vec::with_capacity(128);
    // Client version: TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte ClientRandom (fixed deterministic nonce for passive LAN identification)
    body.extend_from_slice(b"WHOLAN_LOCAL_TLS_BANNER_PROBE_V1");
    // Session ID length = 0
    body.push(0);
    // Cipher suites length & list
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    // Compression methods: 1 byte, null (0x00)
    body.extend_from_slice(&[0x01, 0x00]);
    // Extensions length & payload
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01); // ClientHello
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let rec_len = handshake.len();
    let mut record = Vec::with_capacity(5 + rec_len);
    record.push(0x16); // TLS Handshake record
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record compatibility header
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Extracts the leaf X.509 certificate Subject Common Name (`CN`, OID `2.5.4.3`)
/// from raw TLS `ServerHello` / `Certificate` handshake record bytes without
/// validating trust chains (accepting self-signed router/camera certificates).
pub fn extract_tls_cert_cn_from_handshake(raw: &[u8]) -> Option<String> {
    let bounded = &raw[..raw.len().min(MAX_BANNER_BYTES)];
    let mut hs_stream = Vec::with_capacity(bounded.len());
    let mut pos = 0usize;

    while pos + 5 <= bounded.len() {
        let content_type = bounded[pos];
        let major = bounded[pos + 1];
        let rec_len = usize::from(u16::from_be_bytes([bounded[pos + 3], bounded[pos + 4]]));
        if major != 0x03 {
            break;
        }
        let payload_start = pos + 5;
        let payload_end = payload_start.saturating_add(rec_len).min(bounded.len());
        if content_type == 0x16 {
            hs_stream.extend_from_slice(&bounded[payload_start..payload_end]);
        } else if content_type == 0x15 {
            break;
        }
        if payload_end < payload_start + rec_len {
            break;
        }
        pos = payload_end;
    }

    let mut hpos = 0usize;
    while hpos + 4 <= hs_stream.len() {
        let hs_type = hs_stream[hpos];
        let hs_len = (usize::from(hs_stream[hpos + 1]) << 16)
            | (usize::from(hs_stream[hpos + 2]) << 8)
            | usize::from(hs_stream[hpos + 3]);
        let msg_start = hpos + 4;
        let msg_end = msg_start.saturating_add(hs_len).min(hs_stream.len());

        if hs_type == 0x0b {
            // Certificate handshake message: 3B total list len, then 3B leaf cert len + DER bytes
            if msg_start + 6 > msg_end {
                return None;
            }
            let cert_len = (usize::from(hs_stream[msg_start + 3]) << 16)
                | (usize::from(hs_stream[msg_start + 4]) << 8)
                | usize::from(hs_stream[msg_start + 5]);
            let cert_start = msg_start + 6;
            let cert_end = cert_start.checked_add(cert_len)?;
            if cert_end > msg_end {
                return None;
            }
            return extract_cn_from_x509_der(&hs_stream[cert_start..cert_end]);
        }

        if msg_end < msg_start + hs_len {
            break;
        }
        hpos = msg_end;
    }

    None
}

fn read_der_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let tag = data[offset];
    let len_byte = data[offset + 1];

    let (len, val_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), offset + 2)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || offset + 2 + num_octets > data.len() {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[offset + 2..offset + 2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        (len, offset + 2 + num_octets)
    };

    let val_end = val_start.checked_add(len)?;
    if val_end > data.len() {
        return None;
    }
    Some((tag, &data[val_start..val_end], val_end))
}

/// Parses an ASN.1 DER X.509 Certificate (`TBSCertificate -> subject`) and
/// extracts `id-at-commonName` (`OID 2.5.4.3`, `[0x55, 0x04, 0x03]`).
pub fn extract_cn_from_x509_der(der: &[u8]) -> Option<String> {
    let (cert_tag, cert_seq, _) = read_der_tlv(der, 0)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs, _) = read_der_tlv(cert_seq, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }

    let mut pos = 0usize;
    let (first_tag, _, next) = read_der_tlv(tbs, pos)?;
    // Optional explicit [0] version
    if first_tag == 0xa0 {
        pos = next;
    }
    // serialNumber (INTEGER)
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // signature (AlgorithmIdentifier)
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // issuer (Name)
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // validity (Validity)
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // subject (Name SEQUENCE)
    let (subj_tag, subject, _) = read_der_tlv(tbs, pos)?;
    if subj_tag != 0x30 {
        return None;
    }

    parse_identity_from_tbs(subject, tbs, &pos)
}

fn parse_identity_from_tbs(name_seq: &[u8], tbs: &[u8], subject_pos: &usize) -> Option<String> {
    let cn = parse_oid_from_der_name(name_seq, [0x55, 0x04, 0x03]);
    let org = parse_oid_from_der_name(name_seq, [0x55, 0x04, 0x0a]);
    let ou = parse_oid_from_der_name(name_seq, [0x55, 0x04, 0x0b]);
    let _ = (tbs, subject_pos);

    if let Some(ref c) = cn {
        if !is_generic_cert_cn(c) {
            return cn;
        }
    }
    org.or(ou).or(cn)
}

fn is_generic_cert_cn(cn: &str) -> bool {
    let trimmed = cn.trim();
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed == "*"
        || trimmed.to_ascii_lowercase().ends_with(".local")
        || trimmed.parse::<IpAddr>().is_ok()
}

fn parse_oid_from_der_name(name_seq: &[u8], target_oid: [u8; 3]) -> Option<String> {
    let mut rdn_pos = 0usize;

    while rdn_pos < name_seq.len() {
        let (set_tag, rdn_set, next_rdn) = read_der_tlv(name_seq, rdn_pos)?;
        rdn_pos = next_rdn;
        if set_tag != 0x31 {
            continue;
        }

        let mut atv_pos = 0usize;
        while atv_pos < rdn_set.len() {
            let (seq_tag, atv, next_atv) = read_der_tlv(rdn_set, atv_pos)?;
            atv_pos = next_atv;
            if seq_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, val_offset) = read_der_tlv(atv, 0)?;
            if oid_tag == 0x06 && oid_val == target_oid {
                let (str_tag, str_bytes, _) = read_der_tlv(atv, val_offset)?;
                let decoded = match str_tag {
                    // UTF8String, PrintableString, IA5String, TeletexString
                    0x0c | 0x13 | 0x16 | 0x14 => String::from_utf8_lossy(str_bytes).into_owned(),
                    // BMPString (UTF-16BE)
                    0x1e if str_bytes.len().is_multiple_of(2) => {
                        let units: Vec<u16> = str_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_be_bytes(*c))
                            .collect();
                        String::from_utf16_lossy(&units)
                    }
                    _ => continue,
                };
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    None
}

/// Probes a single open SSH, RTSP, HTTP, or HTTPS port on a validated LAN IP
/// using a guarded TCP socket, bounded read cap, and `timeout` (`600ms` default).
pub async fn probe_port_banner(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> Result<PortBanner, WholanError> {
    guard::validate_lan_addr(ip)?;
    let addr = SocketAddr::new(ip, port);

    if port == SSH_PORT {
        let mut stream =
            guard::guarded_tcp_connect(addr, timeout.min(Duration::from_millis(450))).await?;
        let mut buf = [0u8; MAX_SSH_BANNER_BYTES];
        let n = match tokio::time::timeout(
            timeout.min(Duration::from_millis(450)),
            stream.read(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        let ssh_banner = parse_ssh_banner(&buf[..n]);
        return Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: false,
            server_header: ssh_banner,
            html_title: None,
            tls_cn: None,
        });
    }

    if port == SMB_PORT {
        let req = build_smb2_negotiate_request();
        let raw =
            guarded_tcp_exchange(addr, &req, 512, timeout.min(Duration::from_millis(450))).await?;
        let smb_dialect = parse_smb2_negotiate_response(&raw);
        return Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: false,
            server_header: smb_dialect,
            html_title: None,
            tls_cn: None,
        });
    }

    if port == ROKU_ECP_PORT {
        let req = format!(
            "GET /query/device-info HTTP/1.1\r\nHost: {ip}:8060\r\nUser-Agent: WhoLan/0.1\r\nConnection: close\r\n\r\n"
        );
        let raw = guarded_tcp_exchange(addr, req.as_bytes(), MAX_BANNER_BYTES, timeout).await?;
        let (friendly, server) = parse_roku_ecp_device_info(&raw);
        let http = parse_http_banner(&raw);
        return Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: false,
            server_header: server.or(http.server_header),
            html_title: friendly.or(http.html_title),
            tls_cn: None,
        });
    }

    if RTSP_PORTS.contains(&port) {
        let req = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: WhoLan/0.1\r\n\r\n";
        let raw = guarded_tcp_exchange(addr, req, MAX_RTSP_BANNER_BYTES, timeout).await?;
        let (server_header, html_title) = parse_rtsp_banner(&raw);
        return Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: false,
            server_header,
            html_title,
            tls_cn: None,
        });
    }

    if is_https_banner_port(port) {
        let hello = build_tls_client_hello();
        let raw = guarded_tcp_exchange(addr, &hello, MAX_BANNER_BYTES, timeout).await?;
        let tls_cn = extract_tls_cert_cn_from_handshake(&raw);
        Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: true,
            server_header: None,
            html_title: None,
            tls_cn,
        })
    } else {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: WhoLan/0.1\r\nConnection: close\r\n\r\n"
        );
        let raw = guarded_tcp_exchange(addr, req.as_bytes(), MAX_BANNER_BYTES, timeout).await?;
        let mut http = parse_http_banner(&raw);

        if port == 8008 && http.html_title.is_none() {
            let eureka_req = format!(
                "GET /setup/eureka_info HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
            );
            if let Ok(json_raw) =
                guarded_tcp_exchange(addr, eureka_req.as_bytes(), MAX_BANNER_BYTES, timeout).await
            {
                let name = extract_json_string_field(&json_raw, "name");
                let mfr = extract_json_string_field(&json_raw, "manufacturer");
                let model = extract_json_string_field(&json_raw, "model_name");
                if http.html_title.is_none() {
                    http.html_title = name;
                }
                if http.server_header.is_none() {
                    http.server_header = match (mfr, model) {
                        (Some(m), Some(md)) => Some(format!("{m} {md}")),
                        (Some(m), None) => Some(m),
                        (None, Some(md)) => Some(md),
                        (None, None) => None,
                    };
                }
            }
        } else if port == 8001 && http.html_title.is_none() {
            let samsung_req =
                format!("GET /api/v2/ HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
            if let Ok(json_raw) =
                guarded_tcp_exchange(addr, samsung_req.as_bytes(), MAX_BANNER_BYTES, timeout).await
            {
                let name = extract_json_string_field(&json_raw, "name");
                let model = extract_json_string_field(&json_raw, "modelName");
                let os = extract_json_string_field(&json_raw, "OS");
                if http.html_title.is_none() {
                    http.html_title = name.or(model);
                }
                if http.server_header.is_none() {
                    http.server_header = os.map(|v| format!("Samsung {v}"));
                }
            }
        }

        Ok(PortBanner {
            ip: ip.to_string(),
            port,
            is_tls: false,
            server_header: http.server_header,
            html_title: http.html_title,
            tls_cn: None,
        })
    }
}

/// Probes open SSH, RTSP, HTTP, and HTTPS banner ports (`22, 80, 443, 554, 8001,
/// 8008, 8080, 8443, 8554`) on a validated LAN host concurrently within `timeout`.
pub async fn probe_host_banners(
    ip: IpAddr,
    open_ports: &[u16],
    timeout: Duration,
) -> Result<Vec<PortBanner>, WholanError> {
    guard::validate_lan_addr(ip)?;

    let mut target_ports: Vec<u16> = open_ports
        .iter()
        .copied()
        .filter(|p| ALL_BANNER_PORTS.contains(p))
        .collect();
    target_ports.sort_unstable();
    target_ports.dedup();

    let mut join_set = JoinSet::new();
    for port in target_ports {
        join_set.spawn(async move { probe_port_banner(ip, port, timeout).await });
    }

    let mut banners = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(Ok(banner)) = joined {
            banners.push(banner);
        }
    }
    banners.sort_by_key(|b| b.port);
    Ok(banners)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn extracts_http_server_and_title_with_16kb_truncation_safety() {
        let basic = b"HTTP/1.1 200 OK\r\n\
Content-Type: text/html; charset=utf-8\r\n\
sErVeR: nginx/1.24.0 (OpenWrt)\r\n\r\n\
<!doctype html><html><head><TITLE lang=\"en\">  Router\n  Admin  </Title></head></html>";

        let parsed = parse_http_banner(basic);
        assert_eq!(
            parsed.server_header.as_deref(),
            Some("nginx/1.24.0 (OpenWrt)")
        );
        assert_eq!(parsed.html_title.as_deref(), Some("Router Admin"));
        assert!(!parsed.truncated);

        // Truncated >16 KB payload: header before 16 KB extracts cleanly, while
        // an incomplete <title> cut off at byte 16,384 never panics.
        let mut oversized =
            b"HTTP/1.1 200 OK\r\nServer: Boa/0.94.14rc21\r\n\r\n<html><head><title>".to_vec();
        oversized.resize(MAX_BANNER_BYTES + 512, b'X');
        oversized.extend_from_slice(b"</title>");

        let truncated = parse_http_banner(&oversized);
        assert_eq!(truncated.server_header.as_deref(), Some("Boa/0.94.14rc21"));
        assert_eq!(truncated.html_title, None);
        assert!(truncated.truncated);
    }

    #[test]
    fn extracts_tls_subject_cn_from_self_signed_certificate_handshake() {
        // Build minimal ASN.1 DER X.509 certificate with Issuer CN != Subject CN
        let make_name = |cn: &str| {
            let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
            let val = der_tlv(0x0c, cn.as_bytes());
            let mut atv = oid;
            atv.extend_from_slice(&val);
            let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
            der_tlv(0x30, &rdn)
        };

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2]))); // v3
        tbs_inner.extend_from_slice(&der_tlv(0x02, &[1])); // serial
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // sig alg
        tbs_inner.extend_from_slice(&make_name("SelfSigned-Issuer-CA")); // issuer
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs_inner.extend_from_slice(&make_name("hikvision-cam.local")); // subject CN
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // subjectPublicKeyInfo

        let tbs = der_tlv(0x30, &tbs_inner);
        let cert_der = der_tlv(0x30, &tbs);

        // Wrap in TLS Certificate handshake message (0x0b)
        let cert_len = cert_der.len();
        let list_len = 3 + cert_len;
        let mut hs_cert_body = Vec::new();
        hs_cert_body.extend_from_slice(&[
            ((list_len >> 16) & 0xff) as u8,
            ((list_len >> 8) & 0xff) as u8,
            (list_len & 0xff) as u8,
        ]);
        hs_cert_body.extend_from_slice(&[
            ((cert_len >> 16) & 0xff) as u8,
            ((cert_len >> 8) & 0xff) as u8,
            (cert_len & 0xff) as u8,
        ]);
        hs_cert_body.extend_from_slice(&cert_der);

        // Prepend a minimal ServerHello (0x02) + Certificate (0x0b) inside a TLS record (0x16)
        let mut hs = vec![0x02, 0x00, 0x00, 0x02, 0x03, 0x03];
        let body_len = hs_cert_body.len();
        hs.extend_from_slice(&[
            0x0b,
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ]);
        hs.extend_from_slice(&hs_cert_body);

        let mut tls_records = vec![0x16, 0x03, 0x03];
        tls_records.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_records.extend_from_slice(&hs);

        let cn = extract_tls_cert_cn_from_handshake(&tls_records);
        assert_eq!(cn.as_deref(), Some("hikvision-cam.local"));
    }

    #[test]
    fn probe_port_banner_blocks_public_ip_and_truncates_local_http_at_16kb() {
        crate::runtime::block_on(async {
            {
                let _gate = crate::guard::BLOCKED_COUNTER_TEST_GATE.lock().await;
                let before = crate::guard::blocked_external_attempts();
                let err = probe_port_banner(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    80,
                    DEFAULT_BANNER_TIMEOUT,
                )
                .await
                .expect_err("public IP must be blocked");
                assert_eq!(err, WholanError::PublicIpBlocked);
                assert_eq!(crate::guard::blocked_external_attempts(), before + 1);
            }

            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local mock HTTP banner server");
            let port = listener.local_addr().expect("addr").port();

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 512];
                    let _ = sock.read(&mut req_buf).await;
                    let mut resp = b"HTTP/1.0 200 OK\r\nServer: Lighttpd/1.4.67\r\n\r\n\
                                     <html><head><title>Camera UI</title></head><body>"
                        .to_vec();
                    resp.resize(24 * 1024, b'Z');
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                    let mut drain = [0u8; 64];
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        sock.read(&mut drain),
                    )
                    .await;
                }
            });

            let banner = probe_port_banner(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                DEFAULT_BANNER_TIMEOUT,
            )
            .await
            .expect("local banner probe succeeds");
            assert!(!banner.is_tls);
            assert_eq!(banner.server_header.as_deref(), Some("Lighttpd/1.4.67"));
            assert_eq!(banner.html_title.as_deref(), Some("Camera UI"));
        })
        .expect("runtime block_on");
    }

    #[test]
    fn parses_chunked_http_auth_realm_ssh_rtsp_and_tls_org_fallback() {
        let auth_chunked = b"HTTP/1.1 401 Unauthorized\r\n\
Transfer-Encoding: chunked\r\n\
WWW-Authenticate: Basic realm=\"TP-Link Archer AX55\"\r\n\r\n\
1a\r\n<html><body>Denied</body></html>\r\n0\r\n\r\n";
        let http = parse_http_banner(auth_chunked);
        assert_eq!(http.html_title.as_deref(), Some("TP-Link Archer AX55"));

        let ssh = parse_ssh_banner(b"SSH-2.0-dropbear_2022.83\r\n");
        assert_eq!(ssh.as_deref(), Some("SSH-2.0-dropbear_2022.83"));

        let (rtsp_srv, rtsp_realm) = parse_rtsp_banner(
            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision/Rtsp\r\n\
              WWW-Authenticate: Digest realm=\"DS-2CD2043G0\"\r\n\
              Public: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n",
        );
        assert_eq!(rtsp_srv.as_deref(), Some("RTSP Hikvision/Rtsp"));
        assert_eq!(rtsp_realm.as_deref(), Some("DS-2CD2043G0"));

        // Self-signed cert with generic CN=localhost should fall back to Subject O
        let make_subj = |cn: &str, org: &str| {
            let mut set_items = Vec::new();
            for (oid, val) in [([0x55, 0x04, 0x03], cn), ([0x55, 0x04, 0x0a], org)] {
                let mut atv = der_tlv(0x06, &oid);
                atv.extend_from_slice(&der_tlv(0x0c, val.as_bytes()));
                set_items.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &atv)));
            }
            der_tlv(0x30, &set_items)
        };
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_tlv(0x02, &[1])); // serial
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // sig
        tbs.extend_from_slice(&make_subj("CA", "CA")); // issuer
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs.extend_from_slice(&make_subj("localhost", "Ubiquiti Inc.")); // subject
        let cert_der = der_tlv(0x30, &der_tlv(0x30, &tbs));
        assert_eq!(
            extract_cn_from_x509_der(&cert_der).as_deref(),
            Some("Ubiquiti Inc.")
        );

        // Generic *.local CN should also fall back to Subject O
        let mut tbs_local = Vec::new();
        tbs_local.extend_from_slice(&der_tlv(0x02, &[1]));
        tbs_local.extend_from_slice(&der_tlv(0x30, &[]));
        tbs_local.extend_from_slice(&make_subj("CA", "CA"));
        tbs_local.extend_from_slice(&der_tlv(0x30, &[]));
        tbs_local.extend_from_slice(&make_subj("device.local", "Synology Inc."));
        let cert_local = der_tlv(0x30, &der_tlv(0x30, &tbs_local));
        assert_eq!(
            extract_cn_from_x509_der(&cert_local).as_deref(),
            Some("Synology Inc.")
        );

        // <meta name="generator"> fallback when <title> is absent
        let meta_html = b"HTTP/1.1 200 OK\r\nServer: lighttpd\r\n\r\n\
<html><head><meta name=\"generator\" content=\"OpenWrt LuCI\"></head></html>";
        let parsed_meta = parse_http_banner(meta_html);
        assert_eq!(parsed_meta.html_title.as_deref(), Some("OpenWrt LuCI"));
        assert!(HTTP_BANNER_PORTS.contains(&631));
        assert!(HTTP_BANNER_PORTS.contains(&5000));
        assert!(ALL_BANNER_PORTS.contains(&631));
        assert!(ALL_BANNER_PORTS.contains(&5000));
        assert!(ALL_BANNER_PORTS.contains(&445));
        assert!(ALL_BANNER_PORTS.contains(&8060));
    }

    #[test]
    fn parses_smb2_negotiate_dialect_and_rejects_malformed() {
        let req = build_smb2_negotiate_request();
        assert_eq!(&req[4..8], b"\xfeSMB");

        let mut resp = vec![0u8; 4 + 64 + 65];
        resp[4..8].copy_from_slice(b"\xfeSMB");
        resp[4 + 64 + 4..4 + 64 + 6].copy_from_slice(&0x0311u16.to_le_bytes());
        assert_eq!(
            parse_smb2_negotiate_response(&resp).as_deref(),
            Some("SMB 3.1.1")
        );

        assert!(parse_smb2_negotiate_response(&[]).is_none());
        assert!(parse_smb2_negotiate_response(&[0u8; 100]).is_none());
    }

    #[test]
    fn parses_roku_ecp_device_info_xml() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n\
<device-info>\
<vendor-name>Roku</vendor-name>\
<model-name>Roku Ultra</model-name>\
<friendly-device-name>Living Room Roku</friendly-device-name>\
</device-info>";
        let (friendly, server) = parse_roku_ecp_device_info(raw);
        assert_eq!(friendly.as_deref(), Some("Living Room Roku"));
        assert_eq!(server.as_deref(), Some("Roku Roku Ultra"));
    }
}
