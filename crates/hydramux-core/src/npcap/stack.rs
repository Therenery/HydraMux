use anyhow::{anyhow, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, tcp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;

type TxFn = Arc<dyn Fn(&[u8]) -> Result<()> + Send + Sync>;

struct ChannelRxToken(Vec<u8>);

impl RxToken for ChannelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken {
    tx: TxFn,
}

impl TxToken for ChannelTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        let _ = (self.tx)(&buf);
        res
    }
}

struct ChannelDevice {
    rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tx_fn: TxFn,
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken where Self: 'a;
    type TxToken<'a> = ChannelTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.lock().unwrap().pop_front()?;
        Some((
            ChannelRxToken(frame),
            ChannelTxToken {
                tx: Arc::clone(&self.tx_fn),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken {
            tx: Arc::clone(&self.tx_fn),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        // Reserve generous MTU/buffer headroom for RSC/LRO coalesced frames and force software TX checksums.
        caps.max_transmission_unit = 1500;
        let mut csum = ChecksumCapabilities::ignored();
        csum.ipv4 = Checksum::Tx;
        csum.tcp = Checksum::Tx;
        csum.udp = Checksum::Tx;
        csum.icmpv4 = Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}

struct PendingConnect {
    remote_ip: Ipv4Addr,
    remote_port: u16,
    reply: oneshot::Sender<Result<DuplexStream>>,
}

struct ActiveStream {
    handle: SocketHandle,
    bridge: DuplexStream,
    pending_read: Vec<u8>,
}

struct WakeSignal {
    lock: Mutex<bool>,
    cv: Condvar,
}

impl WakeSignal {
    fn new() -> Self {
        Self {
            lock: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn notify(&self) {
        *self.lock.lock().unwrap() = true;
        self.cv.notify_one();
    }

    fn wait_timeout(&self, dur: Duration) {
        let mut guard = self.lock.lock().unwrap();
        if !*guard {
            let (g, _) = self.cv.wait_timeout(guard, dur).unwrap();
            guard = g;
        }
        *guard = false;
    }
}

#[derive(Clone)]
pub struct VirtualStack {
    pub mac: [u8; 6],
    rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    dhcp_ip: Arc<Mutex<Option<Ipv4Addr>>>,
    connect_tx: tokio::sync::mpsc::UnboundedSender<PendingConnect>,
    wake: Arc<WakeSignal>,
    alive: Arc<AtomicBool>,
}

impl VirtualStack {
    pub fn start(mac: [u8; 6], tx_fn: TxFn) -> Self {
        let rx_queue = Arc::new(Mutex::new(VecDeque::with_capacity(512)));
        let dhcp_ip = Arc::new(Mutex::new(None));
        let alive = Arc::new(AtomicBool::new(true));
        let wake = Arc::new(WakeSignal::new());
        let (connect_tx, mut connect_rx) = tokio::sync::mpsc::unbounded_channel::<PendingConnect>();

        let rx_dev = Arc::clone(&rx_queue);
        let dhcp_ref = Arc::clone(&dhcp_ip);
        let alive_ref = Arc::clone(&alive);
        let wake_ref = Arc::clone(&wake);

        std::thread::spawn(move || {
            let mut dev = ChannelDevice {
                rx_queue: rx_dev,
                tx_fn,
            };
            let config = Config::new(EthernetAddress(mac).into());
            let mut iface = Interface::new(config, &mut dev, SmolInstant::now());
            let mut sockets = SocketSet::new(vec![]);

            let dhcp_handle = sockets.add(dhcpv4::Socket::new());
            let mut active_streams: Vec<ActiveStream> = Vec::new();
            let mut next_ephemeral_port: u16 = 40000;

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("smoltcp bridge runtime");

            while alive_ref.load(Ordering::Relaxed) {
                let now = SmolInstant::now();
                iface.poll(now, &mut dev, &mut sockets);

                let dhcp_sock = sockets.get_mut::<dhcpv4::Socket>(dhcp_handle);
                if let Some(event) = dhcp_sock.poll() {
                    match event {
                        dhcpv4::Event::Configured(cfg) => {
                            let v4 = Ipv4Addr::from(cfg.address.address().octets());
                            iface.update_ip_addrs(|addrs| {
                                addrs.clear();
                                let _ = addrs.push(IpCidr::Ipv4(cfg.address));
                            });
                            if let Some(router) = cfg.router {
                                let _ = iface.routes_mut().add_default_ipv4_route(router);
                            }
                            *dhcp_ref.lock().unwrap() = Some(v4);
                        }
                        dhcpv4::Event::Deconfigured => {
                            iface.update_ip_addrs(|addrs| addrs.clear());
                            iface.routes_mut().remove_default_ipv4_route();
                            *dhcp_ref.lock().unwrap() = None;
                        }
                    }
                }

                while let Ok(req) = connect_rx.try_recv() {
                    // 256KB RX/TX buffers per TCP socket for 100Mbps+ throughput per virtual NIC.
                    let rx_buf = tcp::SocketBuffer::new(vec![0; 256 * 1024]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0; 256 * 1024]);
                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                    sock.set_congestion_control(tcp::CongestionControl::Cubic);
                    let local_port = next_ephemeral_port;
                    next_ephemeral_port = if next_ephemeral_port >= 65000 { 40000 } else { next_ephemeral_port + 1 };

                    let remote = (
                        IpAddress::Ipv4(Ipv4Address::from(req.remote_ip.octets())),
                        req.remote_port,
                    );
                    match sock.connect(iface.context(), remote, local_port) {
                        Ok(_) => {
                            let handle = sockets.add(sock);
                            let (app_side, stack_side) = tokio::io::duplex(256 * 1024);
                            active_streams.push(ActiveStream {
                                handle,
                                bridge: stack_side,
                                pending_read: Vec::new(),
                            });
                            let _ = req.reply.send(Ok(app_side));
                        }
                        Err(e) => {
                            let _ = req.reply.send(Err(anyhow!("smoltcp connect error: {e:?}")));
                        }
                    }
                }

                rt.block_on(async {
                    let mut i = 0;
                    while i < active_streams.len() {
                        let st = &mut active_streams[i];
                        let sock = sockets.get_mut::<tcp::Socket>(st.handle);

                        if sock.can_recv() {
                            let _ = sock.recv(|data| {
                                st.pending_read.extend_from_slice(data);
                                (data.len(), ())
                            });
                        }
                        if !st.pending_read.is_empty() {
                            if st.bridge.write_all(&st.pending_read).await.is_ok() {
                                st.pending_read.clear();
                            } else {
                                sock.close();
                            }
                        }

                        if sock.can_send() {
                            let mut buf = [0u8; 32 * 1024];
                            if let Ok(Ok(n)) = tokio::time::timeout(
                                Duration::from_micros(20),
                                st.bridge.read(&mut buf),
                            )
                            .await
                            {
                                if n == 0 {
                                    sock.close();
                                } else {
                                    let _ = sock.send_slice(&buf[..n]);
                                }
                            }
                        }

                        if !sock.is_open() {
                            sockets.remove(st.handle);
                            active_streams.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }
                });

                // Event-driven wait up to smoltcp's recommended timer delay (woken immediately by RX or connect).
                let wait_dur = iface
                    .poll_delay(SmolInstant::now(), &sockets)
                    .map(|d| Duration::from_micros(d.total_micros().min(10_000)))
                    .unwrap_or(Duration::from_millis(5));
                wake_ref.wait_timeout(wait_dur);
            }
        });

        Self {
            mac,
            rx_queue,
            dhcp_ip,
            connect_tx,
            wake,
            alive,
        }
    }

    pub fn push_rx_frame(&self, frame: Vec<u8>) {
        let mut q = self.rx_queue.lock().unwrap();
        if q.len() < 1024 {
            q.push_back(frame);
        }
        drop(q);
        self.wake.notify();
    }

    pub fn assigned_ip(&self) -> Option<Ipv4Addr> {
        *self.dhcp_ip.lock().unwrap()
    }

    pub async fn wait_for_dhcp(&self, timeout: Duration) -> Result<Ipv4Addr> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(ip) = self.assigned_ip() {
                return Ok(ip);
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        Err(anyhow!("Npcap virtual NIC DHCP timeout"))
    }

    pub async fn connect_tcp(&self, remote_ip: Ipv4Addr, remote_port: u16) -> Result<DuplexStream> {
        let (tx, rx) = oneshot::channel();
        self.connect_tx
            .send(PendingConnect {
                remote_ip,
                remote_port,
                reply: tx,
            })
            .map_err(|_| anyhow!("virtual stack closed"))?;
        self.wake.notify();
        rx.await.map_err(|_| anyhow!("virtual stack dropped connect"))?
    }

    pub fn stop(&self) {
        self.alive.store(false, Ordering::Relaxed);
        self.wake.notify();
    }
}
