use crate::mux::pool::NICPool;
use crate::mux::{dial_with_retry, relay_bidirectional, OutboundDialer};
use anyhow::{anyhow, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

const SOCKS5_VER: u8 = 0x05;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

pub async fn serve_socks5(
    listener: TcpListener,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let pool = Arc::clone(&pool);
        let dialer = Arc::clone(&dialer);
        tokio::spawn(async move {
            let _ = handle_socks5_conn(stream, pool, dialer).await;
        });
    }
}

async fn handle_socks5_conn(
    mut client: TcpStream,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    // 1. Greeting
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VER {
        return Err(anyhow!("invalid socks version {}", hdr[0]));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;
    client.write_all(&[SOCKS5_VER, 0x00]).await?;

    // 2. Request
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VER {
        return Err(anyhow!("invalid socks request version"));
    }
    let (host, port) = read_socks5_addr(&mut client, req[3]).await?;

    match req[1] {
        CMD_CONNECT => handle_connect(client, pool, dialer, host, port).await,
        CMD_UDP_ASSOCIATE => handle_udp_associate(client, pool, dialer).await,
        _ => {
            let _ = write_socks5_reply(&mut client, 0x07, Ipv4Addr::UNSPECIFIED, 0).await;
            Ok(())
        }
    }
}

async fn handle_connect(
    mut client: TcpStream,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
    host: String,
    port: u16,
) -> Result<()> {
    let (remote, nic) =
        match dial_with_retry(&pool, dialer.as_ref(), &host, port).await {
            Ok(v) => v,
            Err(e) => {
                let _ = write_socks5_reply(&mut client, 0x05, Ipv4Addr::UNSPECIFIED, 0).await;
                return Err(e);
            }
        };

    write_socks5_reply(&mut client, 0x00, Ipv4Addr::UNSPECIFIED, 0).await?;
    pool.acquire_conn(nic.if_index);
    let res = relay_bidirectional(&pool, nic.if_index, client, remote).await;
    pool.release_conn(nic.if_index);
    res
}

async fn handle_udp_associate(
    mut ctrl: TcpStream,
    pool: Arc<NICPool>,
    dialer: Arc<dyn OutboundDialer>,
) -> Result<()> {
    let nic = match pool.select_nic("") {
        Ok(n) => n,
        Err(e) => {
            let _ = write_socks5_reply(&mut ctrl, 0x01, Ipv4Addr::UNSPECIFIED, 0).await;
            return Err(e);
        }
    };

    let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let outbound_udp = Arc::new(dialer.bind_udp(&nic)?);
    let local_addr = client_udp.local_addr()?;
    let bind_ip = match local_addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };

    write_socks5_reply(&mut ctrl, 0x00, bind_ip, local_addr.port()).await?;

    pool.acquire_conn(nic.if_index);
    let last_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let c_udp_in = Arc::clone(&client_udp);
    let o_udp_out = Arc::clone(&outbound_udp);
    let peer_in = Arc::clone(&last_peer);
    let pool_in = Arc::clone(&pool);
    let if_idx = nic.if_index;

    let task_c2o = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let (n, src) = match c_udp_in.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            {
                *peer_in.lock().await = Some(src);
            }
            if let Ok((dst_host, dst_port, payload)) = decode_socks5_udp_packet(&buf[..n]) {
                if let Ok(mut addrs) = tokio::net::lookup_host((dst_host.as_str(), dst_port)).await {
                    if let Some(target) = addrs.find(|a| a.is_ipv4()) {
                        if o_udp_out.send_to(payload, target).await.is_ok() {
                            pool_in.add_bytes(if_idx, 0, payload.len() as u64);
                        }
                    }
                }
            }
        }
    });

    let c_udp_out = Arc::clone(&client_udp);
    let o_udp_in = Arc::clone(&outbound_udp);
    let peer_out = Arc::clone(&last_peer);
    let pool_out = Arc::clone(&pool);

    let task_o2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let (n, src) = match o_udp_in.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let target = *peer_out.lock().await;
            if let Some(client_addr) = target {
                let pkt = encode_socks5_udp_packet(src, &buf[..n]);
                if c_udp_out.send_to(&pkt, client_addr).await.is_ok() {
                    pool_out.add_bytes(if_idx, n as u64, 0);
                }
            }
        }
    });

    // Keep relay alive until TCP control socket closes.
    let mut dummy = [0u8; 16];
    while let Ok(n) = ctrl.read(&mut dummy).await {
        if n == 0 {
            break;
        }
    }

    task_c2o.abort();
    task_o2c.abort();
    pool.release_conn(nic.if_index);
    Ok(())
}

async fn read_socks5_addr(r: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    let host = match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            r.read_exact(&mut dom).await?;
            String::from_utf8(dom)?
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => return Err(anyhow!("unsupported atyp {atyp}")),
    };
    let mut port_buf = [0u8; 2];
    r.read_exact(&mut port_buf).await?;
    Ok((host, u16::from_be_bytes(port_buf)))
}

async fn write_socks5_reply(
    w: &mut TcpStream,
    rep: u8,
    bind_ip: Ipv4Addr,
    bind_port: u16,
) -> Result<()> {
    let oct = bind_ip.octets();
    let p = bind_port.to_be_bytes();
    let reply = [
        SOCKS5_VER, rep, 0x00, ATYP_IPV4, oct[0], oct[1], oct[2], oct[3], p[0], p[1],
    ];
    w.write_all(&reply).await?;
    Ok(())
}

pub fn decode_socks5_udp_packet(pkt: &[u8]) -> Result<(String, u16, &[u8])> {
    if pkt.len() < 7 {
        return Err(anyhow!("udp packet too short"));
    }
    if pkt[2] != 0x00 {
        return Err(anyhow!("udp fragmentation unsupported"));
    }
    let mut off = 4;
    let host = match pkt[3] {
        ATYP_IPV4 => {
            if pkt.len() < off + 6 {
                return Err(anyhow!("truncated ipv4 udp header"));
            }
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            off += 4;
            ip.to_string()
        }
        ATYP_DOMAIN => {
            let dlen = pkt[off] as usize;
            off += 1;
            if pkt.len() < off + dlen + 2 {
                return Err(anyhow!("truncated domain udp header"));
            }
            let s = String::from_utf8_lossy(&pkt[off..off + dlen]).to_string();
            off += dlen;
            s
        }
        ATYP_IPV6 => {
            if pkt.len() < off + 18 {
                return Err(anyhow!("truncated ipv6 udp header"));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[off..off + 16]);
            off += 16;
            Ipv6Addr::from(b).to_string()
        }
        other => return Err(anyhow!("unsupported udp atyp {other}")),
    };
    let port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    off += 2;
    Ok((host, port, &pkt[off..]))
}

pub fn encode_socks5_udp_packet(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}
