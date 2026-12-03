use anyhow::{Context, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

pub const IP_UNICAST_IF: i32 = 31;
pub const IPV6_UNICAST_IF: i32 = 31;

/// IP_UNICAST_IF on Windows requires network byte order (Big-Endian / htonl).
#[inline]
pub fn encode_ipv4_unicast_if(if_index: u32) -> [u8; 4] {
    if_index.to_be_bytes()
}

/// IPV6_UNICAST_IF on Windows requires host byte order.
#[inline]
pub fn encode_ipv6_unicast_if(if_index: u32) -> [u8; 4] {
    if_index.to_ne_bytes()
}

#[cfg(windows)]
fn apply_unicast_if(sock: &Socket, if_index: u32, is_ipv6: bool) -> Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, SOCKET, SOCKET_ERROR,
    };

    if if_index == 0 {
        anyhow::bail!("invalid interface index 0");
    }

    let raw = sock.as_raw_socket() as SOCKET;
    let (level, optname, val) = if is_ipv6 {
        (IPPROTO_IPV6 as i32, IPV6_UNICAST_IF, encode_ipv6_unicast_if(if_index))
    } else {
        (IPPROTO_IP as i32, IP_UNICAST_IF, encode_ipv4_unicast_if(if_index))
    };

    let rc = unsafe { setsockopt(raw, level, optname, val.as_ptr(), val.len() as i32) };
    if rc == SOCKET_ERROR {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setsockopt UNICAST_IF failed (if_index={if_index}, v6={is_ipv6})"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_unicast_if(_sock: &Socket, _if_index: u32, _is_ipv6: bool) -> Result<()> {
    anyhow::bail!("IP_UNICAST_IF binding is only supported on Windows")
}

/// Opens a TCP connection bound to `local_ip` AND `if_index` (`IP_UNICAST_IF`).
pub async fn connect_tcp_bound(
    if_index: u32,
    local_ip: Ipv4Addr,
    target: SocketAddr,
    timeout: Duration,
) -> Result<TcpStream> {
    connect_tcp_tokio(if_index, local_ip, target, timeout).await
}

async fn connect_tcp_tokio(
    if_index: u32,
    local_ip: Ipv4Addr,
    target: SocketAddr,
    timeout: Duration,
) -> Result<TcpStream> {
    let is_v6 = target.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;

    let bind_addr = if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(local_ip), 0)
    };
    sock.bind(&SockAddr::from(bind_addr))
        .with_context(|| format!("bind local IP {bind_addr} failed"))?;
    apply_unicast_if(&sock, if_index, is_v6)?;

    #[cfg(windows)]
    let tokio_sock = unsafe {
        use std::os::windows::io::{FromRawSocket, IntoRawSocket};
        tokio::net::TcpSocket::from_raw_socket(sock.into_raw_socket())
    };
    #[cfg(not(windows))]
    let tokio_sock = unsafe {
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        tokio::net::TcpSocket::from_raw_fd(sock.into_raw_fd())
    };

    let stream = tokio::time::timeout(timeout, tokio_sock.connect(target))
        .await
        .context("TCP connect timeout")??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Opens an unconnected UDP socket bound to `local_ip:0` AND `if_index` (`IP_UNICAST_IF`).
pub fn bind_udp_bound(if_index: u32, local_ip: Ipv4Addr) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddr::new(IpAddr::V4(local_ip), 0);
    sock.bind(&SockAddr::from(bind_addr))
        .with_context(|| format!("bind UDP local IP {local_ip} failed"))?;
    apply_unicast_if(&sock, if_index, false)?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}
