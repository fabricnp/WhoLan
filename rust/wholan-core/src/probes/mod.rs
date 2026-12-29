use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::guard;
use crate::WholanError;

pub mod banner;
pub mod mdns;
pub mod netbios;
pub mod snmp;
pub mod ssdp;
pub mod sweep;
pub mod wsd;

/// Connects over a guarded TCP socket, sends `request`, and reads at most
/// `max_bytes` within `timeout`. Returns partial data if at least 1 byte was
/// received before the peer keeps the socket open past `timeout`.
pub(crate) async fn guarded_tcp_exchange(
    addr: SocketAddr,
    request: &[u8],
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, WholanError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = guard::guarded_tcp_connect(addr, timeout).await?;

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(WholanError::TimedOut);
    }

    match tokio::time::timeout(rem, stream.write_all(request)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return Err(WholanError::Io {
                detail: err.to_string(),
            });
        }
        Err(_) => return Err(WholanError::TimedOut),
    }

    let mut out = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 2048];
    let mut timed_out = false;

    while out.len() < max_bytes {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            timed_out = true;
            break;
        }
        match tokio::time::timeout(rem, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let take = (max_bytes - out.len()).min(n);
                out.extend_from_slice(&chunk[..take]);
            }
            Ok(Err(err)) => {
                if out.is_empty() {
                    return Err(WholanError::Io {
                        detail: err.to_string(),
                    });
                }
                break;
            }
            Err(_) => {
                timed_out = true;
                break;
            }
        }
    }

    if out.is_empty() && timed_out {
        return Err(WholanError::TimedOut);
    }

    Ok(out)
}

/// Finds the first byte offset of ASCII `needle` in `haystack` ignoring ASCII case.
pub(crate) fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}
