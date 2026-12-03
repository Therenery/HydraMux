pub mod discover;
pub mod http_proxy;
pub mod pool;
pub mod socks5;
pub mod unicast;

use crate::domain::{MuxConfig, NICInfo};
use crate::npcap::{NpcapManager, NPCAP_VIRTUAL_IF_BASE};
use anyhow::{anyhow, Result};
use pool::NICPool;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

pub trait OutboundDialer: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        nic: &'a NICInfo,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedStream>> + Send + 'a>>;

    fn bind_udp(&self, nic: &NICInfo) -> Result<UdpSocket>;
}

pub struct WindowsDialer {
    pub timeout: Duration,
}

impl Default for WindowsDialer {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
        }
    }
}

impl OutboundDialer for WindowsDialer {
    fn connect_tcp<'a>(
        &'a self,
        nic: &'a NICInfo,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let local_ip = nic
                .parsed_ipv4()
                .ok_or_else(|| anyhow!("NIC {} has no IPv4", nic.alias))?;
            let target = tokio::net::lookup_host((host, port))
                .await?
                .find(|a| a.is_ipv4())
                .ok_or_else(|| anyhow!("DNS resolved no IPv4 for {host}:{port}"))?;
            let s = unicast::connect_tcp_bound(nic.if_index, local_ip, target, self.timeout).await?;
            Ok(Box::new(s) as BoxedStream)
        })
    }

    fn bind_udp(&self, nic: &NICInfo) -> Result<UdpSocket> {
        let local_ip = nic
            .parsed_ipv4()
            .ok_or_else(|| anyhow!("NIC {} has no IPv4", nic.alias))?;
        unicast::bind_udp_bound(nic.if_index, local_ip)
    }
}

pub struct CompositeDialer {
    pub win: WindowsDialer,
    pub npcap: Arc<NpcapManager>,
}

impl OutboundDialer for CompositeDialer {
    fn connect_tcp<'a>(
        &'a self,
        nic: &'a NICInfo,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            if nic.if_index >= NPCAP_VIRTUAL_IF_BASE && self.npcap.has_virtual_nic(nic.if_index) {
                let s = self.npcap.connect_tcp(nic.if_index, host, port).await?;
                return Ok(Box::new(s) as BoxedStream);
            }
            self.win.connect_tcp(nic, host, port).await
        })
    }

    fn bind_udp(&self, nic: &NICInfo) -> Result<UdpSocket> {
        self.win.bind_udp(nic)
    }
}

pub async fn dial_with_retry(
    pool: &NICPool,
    dialer: &dyn OutboundDialer,
    host: &str,
    port: u16,
) -> Result<(BoxedStream, NICInfo)> {
    let mut last_err = None;
    for _ in 0..2 {
        let nic = match pool.select_nic(host) {
            Ok(n) => n,
            Err(e) => return Err(last_err.unwrap_or(e)),
        };
        let start = Instant::now();
        match dialer.connect_tcp(&nic, host, port).await {
            Ok(stream) => {
                pool.record_success(nic.if_index, host, start.elapsed().as_millis() as i64);
                return Ok((stream, nic));
            }
            Err(e) => {
                pool.mark_domain_failed(nic.if_index, host);
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("dial failed")))
}

pub async fn relay_bidirectional(
    pool: &NICPool,
    if_index: u32,
    client: TcpStream,
    remote: BoxedStream,
) -> Result<()> {
    let (mut cr, mut cw) = client.into_split();
    let (mut rr, mut rw) = tokio::io::split(remote);

    let tx_task = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = rw.shutdown().await;
                break;
            }
            rw.write_all(&buf[..n]).await?;
            pool.add_bytes(if_index, 0, n as u64);
        }
        Ok::<(), std::io::Error>(())
    };

    let rx_task = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = rr.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                break;
            }
            cw.write_all(&buf[..n]).await?;
            pool.add_bytes(if_index, n as u64, 0);
        }
        Ok::<(), std::io::Error>(())
    };

    let _ = tokio::join!(tx_task, rx_task);
    Ok(())
}

pub struct Engine {
    pub pool: Arc<NICPool>,
    pub dialer: Arc<dyn OutboundDialer>,
    socks5_addr: String,
    http_addr: String,
}

pub struct RunningEngine {
    pub socks5_addr: SocketAddr,
    pub http_addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningEngine {
    pub fn stop(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

impl Engine {
    pub fn new(cfg: MuxConfig, dialer: Option<Arc<dyn OutboundDialer>>) -> Self {
        let pool = Arc::new(NICPool::new());
        pool.set_rules(cfg.rules);
        Self {
            pool,
            dialer: dialer.unwrap_or_else(|| Arc::new(WindowsDialer::default())),
            socks5_addr: cfg.socks5_addr,
            http_addr: cfg.http_addr,
        }
    }

    pub async fn start(&self) -> Result<RunningEngine> {
        let s_ln = TcpListener::bind(&self.socks5_addr).await?;
        let h_ln = TcpListener::bind(&self.http_addr).await?;
        let s_addr = s_ln.local_addr()?;
        let h_addr = h_ln.local_addr()?;

        let p1 = Arc::clone(&self.pool);
        let d1 = Arc::clone(&self.dialer);
        let t1 = tokio::spawn(async move {
            let _ = socks5::serve_socks5(s_ln, p1, d1).await;
        });

        let p2 = Arc::clone(&self.pool);
        let d2 = Arc::clone(&self.dialer);
        let t2 = tokio::spawn(async move {
            let _ = http_proxy::serve_http_proxy(h_ln, p2, d2).await;
        });

        Ok(RunningEngine {
            socks5_addr: s_addr,
            http_addr: h_addr,
            tasks: vec![t1, t2],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AuthState, NICType, RouteAction, RouteRule};
    use std::collections::HashSet;
    use std::sync::Mutex;

    struct MockDialer {
        fail_on: Mutex<HashSet<u32>>,
    }

    impl OutboundDialer for MockDialer {
        fn connect_tcp<'a>(
            &'a self,
            nic: &'a NICInfo,
            host: &'a str,
            port: u16,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedStream>> + Send + 'a>> {
            Box::pin(async move {
                if self.fail_on.lock().unwrap().contains(&nic.if_index) {
                    return Err(anyhow!("simulated failure on nic {}", nic.if_index));
                }
                let s = TcpStream::connect((host, port)).await?;
                Ok(Box::new(s) as BoxedStream)
            })
        }

        fn bind_udp(&self, _nic: &NICInfo) -> Result<UdpSocket> {
            let std_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
            std_sock.set_nonblocking(true)?;
            Ok(UdpSocket::from_std(std_sock)?)
        }
    }

    #[test]
    fn test_unicast_if_byte_order() {
        assert_eq!(unicast::encode_ipv4_unicast_if(0x01020304), [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(unicast::encode_ipv6_unicast_if(0x01020304), 0x01020304u32.to_ne_bytes());
    }

    #[test]
    fn test_scheduler_weights_blacklist_and_pin() {
        let pool = NICPool::new();
        pool.upsert(NICInfo {
            if_index: 10,
            name: "Eth".into(),
            alias: "Eth".into(),
            guid: None,
            nic_type: NICType::PhysicalEthernet,
            mac: "00-11".into(),
            ipv4: "10.0.0.10".into(),
            gateway: None,
            metric: 10,
            enabled: true,
            weight: 2,
            auth_state: AuthState::Online,
            account_id: None,
        });
        pool.upsert(NICInfo {
            if_index: 20,
            name: "WiFi".into(),
            alias: "WiFi".into(),
            guid: None,
            nic_type: NICType::Wifi,
            mac: "00-22".into(),
            ipv4: "10.0.0.20".into(),
            gateway: None,
            metric: 50,
            enabled: true,
            weight: 1,
            auth_state: AuthState::Online,
            account_id: None,
        });

        pool.acquire_conn(10);
        pool.acquire_conn(10);
        assert_eq!(pool.select_nic("example.com").unwrap().if_index, 20);

        pool.mark_domain_failed(20, "example.com");
        assert_eq!(pool.select_nic("example.com").unwrap().if_index, 10);

        pool.set_rules(vec![RouteRule {
            id: "campus".into(),
            pattern: ".edu.cn".into(),
            action: RouteAction::PinNic,
            target_index: 20,
        }]);
        assert_eq!(pool.select_nic("portal.tju.edu.cn").unwrap().if_index, 20);
    }

    #[tokio::test]
    async fn test_socks5_and_http_connect_end_to_end() {
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let mut fail_on = HashSet::new();
        fail_on.insert(11);
        let dialer = Arc::new(MockDialer {
            fail_on: Mutex::new(fail_on),
        });
        let eng = Engine::new(
            MuxConfig {
                socks5_addr: "127.0.0.1:0".into(),
                http_addr: "127.0.0.1:0".into(),
                rules: vec![],
            },
            Some(dialer),
        );
        eng.pool.upsert(NICInfo {
            if_index: 11,
            name: "Flaky".into(),
            alias: "Flaky".into(),
            guid: None,
            nic_type: NICType::Wifi,
            mac: "".into(),
            ipv4: "127.0.0.1".into(),
            gateway: None,
            metric: 50,
            enabled: true,
            weight: 3,
            auth_state: AuthState::Online,
            account_id: None,
        });
        eng.pool.upsert(NICInfo {
            if_index: 12,
            name: "Healthy".into(),
            alias: "Healthy".into(),
            guid: None,
            nic_type: NICType::PhysicalEthernet,
            mac: "".into(),
            ipv4: "127.0.0.1".into(),
            gateway: None,
            metric: 10,
            enabled: true,
            weight: 1,
            auth_state: AuthState::Online,
            account_id: None,
        });

        let running = eng.start().await.unwrap();

        // SOCKS5 CONNECT test (should fail over from 11 -> 12)
        let mut sc = TcpStream::connect(running.socks5_addr).await.unwrap();
        sc.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut auth_resp = [0u8; 2];
        sc.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x05, 0x00]);

        let port = echo_addr.port().to_be_bytes();
        sc.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]])
            .await
            .unwrap();
        let mut conn_resp = [0u8; 10];
        sc.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(conn_resp[1], 0x00);

        sc.write_all(b"hello-hydramux").await.unwrap();
        let mut out = [0u8; 14];
        sc.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello-hydramux");

        // HTTP CONNECT test
        let mut hc = TcpStream::connect(running.http_addr).await.unwrap();
        let connect_req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", echo_addr, echo_addr);
        hc.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hbuf = [0u8; 64];
        let n = hc.read(&mut hbuf).await.unwrap();
        assert!(std::str::from_utf8(&hbuf[..n]).unwrap().contains("200 Connection Established"));
        hc.write_all(b"http-tunnel-ok").await.unwrap();
        let mut hout = [0u8; 14];
        hc.read_exact(&mut hout).await.unwrap();
        assert_eq!(&hout, b"http-tunnel-ok");

        running.stop();
    }

    #[tokio::test]
    async fn test_socks5_udp_associate_relay() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, src)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], src).await;
            }
        });

        let eng = Engine::new(
            MuxConfig {
                socks5_addr: "127.0.0.1:0".into(),
                http_addr: "127.0.0.1:0".into(),
                rules: vec![],
            },
            Some(Arc::new(MockDialer {
                fail_on: Mutex::new(HashSet::new()),
            })),
        );
        eng.pool.upsert(NICInfo {
            if_index: 1,
            name: "Loop".into(),
            alias: "Loop".into(),
            guid: None,
            nic_type: NICType::PhysicalEthernet,
            mac: "".into(),
            ipv4: "127.0.0.1".into(),
            gateway: None,
            metric: 10,
            enabled: true,
            weight: 1,
            auth_state: AuthState::Online,
            account_id: None,
        });

        let running = eng.start().await.unwrap();
        let mut ctrl = TcpStream::connect(running.socks5_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut a = [0u8; 2];
        ctrl.read_exact(&mut a).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        ctrl.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], 0x00);

        let relay_port = u16::from_be_bytes([r[8], r[9]]);
        let relay_addr: SocketAddr = format!("{}.{}.{}.{}:{}", r[4], r[5], r[6], r[7], relay_port)
            .parse()
            .unwrap();

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = socks5::encode_socks5_udp_packet(echo_addr, b"ping-udp");
        client_udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut rbuf = [0u8; 1024];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let (_, _, payload) = socks5::decode_socks5_udp_packet(&rbuf[..n]).unwrap();
        assert_eq!(payload, b"ping-udp");

        running.stop();
    }
}
