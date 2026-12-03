use crate::domain::NICInfo;
use crate::mux::{BoxedStream, OutboundDialer};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

pub struct BoundHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// Sends a single HTTP/1.1 GET request forced through `nic` (either IP_UNICAST_IF or Npcap virtual stack)
/// without following 3xx redirects so captive portal hijacks are captured accurately.
pub async fn bound_http_get_with_dialer(
    nic: &NICInfo,
    raw_url: &str,
    timeout: Duration,
    dialer: Option<&dyn OutboundDialer>,
) -> Result<BoundHttpResponse> {
    let parsed = Url::parse(raw_url)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL missing host: {raw_url}"))?;
    let port = parsed.port_or_known_default().unwrap_or(80);

    let mut stream: BoxedStream = if let Some(d) = dialer {
        d.connect_tcp(nic, host, port).await?
    } else {
        let local_ip = nic
            .parsed_ipv4()
            .ok_or_else(|| anyhow!("NIC {} has no IPv4", nic.alias))?;
        let target = tokio::net::lookup_host((host, port))
            .await?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| anyhow!("DNS returned no IPv4 for {host}:{port}"))?;
        Box::new(crate::mux::unicast::connect_tcp_bound(nic.if_index, local_ip, target, timeout).await?)
    };

    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }

    let host_hdr = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Microsoft NCSI\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let mut raw = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(timeout, stream.read(&mut buf)).await??;
        if n == 0 || raw.len() >= 64 * 1024 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }

    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((text.as_str(), ""));

    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    Ok(BoundHttpResponse {
        status,
        headers,
        body: body.to_string(),
    })
}

pub async fn bound_http_get(
    nic: &NICInfo,
    raw_url: &str,
    timeout: Duration,
) -> Result<BoundHttpResponse> {
    bound_http_get_with_dialer(nic, raw_url, timeout, None).await
}
