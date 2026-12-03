use crate::mux::pool::NICPool;
use crate::mux::{dial_with_retry, relay_bidirectional, OutboundDialer};
use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

pub async fn serve_http_proxy(
    listener: TcpListener,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let pool = Arc::clone(&pool);
        let dialer = Arc::clone(&dialer);
        tokio::spawn(async move {
            let _ = handle_http_conn(stream, pool, dialer).await;
        });
    }
}

async fn handle_http_conn(
    stream: tokio::net::TcpStream,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(anyhow!("malformed HTTP request line"));
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if !line.to_ascii_lowercase().starts_with("proxy-connection:") {
            headers.push(line);
        }
    }

    let mut client = reader.into_inner();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443)?;
        let (remote, nic) = match dial_with_retry(&pool, dialer.as_ref(), &host, port).await {
            Ok(v) => v,
            Err(e) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(e);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        pool.acquire_conn(nic.if_index);
        let res = relay_bidirectional(&pool, nic.if_index, client, remote).await;
        pool.release_conn(nic.if_index);
        return res;
    }

    // Plain HTTP absolute-URL proxy request
    let parsed = Url::parse(target)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in HTTP URL"))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);

    let (mut remote, nic) = match dial_with_retry(&pool, dialer.as_ref(), &host, port).await {
        Ok(v) => v,
        Err(e) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Err(e);
        }
    };

    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }

    let mut outbound_req = format!("{method} {path} {version}\r\n");
    for h in headers {
        outbound_req.push_str(&h);
    }
    outbound_req.push_str("\r\n");
    remote.write_all(outbound_req.as_bytes()).await?;

    pool.acquire_conn(nic.if_index);
    let res = relay_bidirectional(&pool, nic.if_index, client, remote).await;
    pool.release_conn(nic.if_index);
    res
}

fn split_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some((h, p)) = raw.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.trim_matches(['[', ']']).to_string(), port));
        }
    }
    Ok((raw.trim_matches(['[', ']']).to_string(), default_port))
}
