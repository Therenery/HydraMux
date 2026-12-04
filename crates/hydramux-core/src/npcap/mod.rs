pub mod ffi;
pub mod stack;

use crate::domain::{AuthState, FissionStepEvent, NICInfo, NICType};
use crate::hyperv::{format_mac_colon, generate_spoofed_mac};
use crate::mux::OutboundDialer;
use crate::portal::account_pool::AccountPool;
use crate::portal::srun::SRunAuthenticator;
use anyhow::{anyhow, Result};
use ffi::PcapHandle;
use stack::VirtualStack;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::DuplexStream;

pub const NPCAP_VIRTUAL_IF_BASE: u32 = 9000;

pub struct NpcapManager {
    inner: RwLock<NpcapInner>,
}

struct NpcapInner {
    running: Arc<AtomicBool>,
    stacks_by_if: HashMap<u32, VirtualStack>,
    stacks_by_mac: HashMap<[u8; 6], VirtualStack>,
}

impl Default for NpcapManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NpcapManager {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(NpcapInner {
                running: Arc::new(AtomicBool::new(false)),
                stacks_by_if: HashMap::new(),
                stacks_by_mac: HashMap::new(),
            }),
        }
    }

    pub fn is_available() -> bool {
        ffi::is_npcap_installed()
    }

    pub fn has_virtual_nic(&self, if_index: u32) -> bool {
        self.inner.read().unwrap().stacks_by_if.contains_key(&if_index)
    }

    pub async fn connect_tcp(&self, if_index: u32, host: &str, port: u16) -> Result<DuplexStream> {
        let stack = self
            .inner
            .read()
            .unwrap()
            .stacks_by_if
            .get(&if_index)
            .cloned()
            .ok_or_else(|| anyhow!("virtual NIC {if_index} not found"))?;

        let target_ip = tokio::net::lookup_host((host, port))
            .await?
            .find_map(|sa| match sa.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .ok_or_else(|| anyhow!("DNS returned no IPv4 for {host}:{port}"))?;

        stack.connect_tcp(target_ip, port).await
    }

    pub fn rollback_all(&self) {
        let mut g = self.inner.write().unwrap();
        g.running.store(false, Ordering::Relaxed);
        for (_, st) in g.stacks_by_if.drain() {
            st.stop();
        }
        g.stacks_by_mac.clear();
    }

    pub async fn fission_progressive<F>(
        self: &Arc<Self>,
        adapter_guid_or_desc: &str,
        host_mac_str: Option<&str>,
        wifi_proxy_mode: bool,
        count: usize,
        allow_unlock: bool,
        dialer: &dyn OutboundDialer,
        auth: &SRunAuthenticator,
        accounts: &AccountPool,
        mut on_progress: F,
    ) -> Result<Vec<NICInfo>>
    where
        F: FnMut(FissionStepEvent),
    {
        let devs = ffi::list_npcap_devices()?;
        let matched = devs
            .into_iter()
            .find(|(name, desc)| {
                name.contains(adapter_guid_or_desc) || desc.contains(adapter_guid_or_desc)
            })
            .ok_or_else(|| {
                anyhow!("未在 Npcap 设备列表中找到适配器 {adapter_guid_or_desc:?}")
            })?;

        let pcap = Arc::new(PcapHandle::open_with_promisc(&matched.0, !wifi_proxy_mode)?);
        let running = Arc::new(AtomicBool::new(true));
        let rx_total = Arc::new(AtomicUsize::new(0));
        let rx_dhcp = Arc::new(AtomicUsize::new(0));
        let tx_total = Arc::new(AtomicUsize::new(0));
        let first_dhcp_diag: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        {
            let mut g = self.inner.write().unwrap();
            g.running.store(false, Ordering::Relaxed);
            for (_, st) in g.stacks_by_if.drain() {
                st.stop();
            }
            g.stacks_by_mac.clear();
            g.running = Arc::clone(&running);
        }

        let host_mac = if wifi_proxy_mode {
            Some(parse_mac_colon(host_mac_str.unwrap_or(""))?)
        } else {
            None
        };

        // Start Layer-2 RX demultiplexer thread
        let mgr_rx = Arc::clone(self);
        let pcap_rx = Arc::clone(&pcap);
        let run_rx = Arc::clone(&running);
        let rx_total_t = Arc::clone(&rx_total);
        let rx_dhcp_t = Arc::clone(&rx_dhcp);
        std::thread::spawn(move || {
            while run_rx.load(Ordering::Relaxed) {
                if let Some(mut frame) = pcap_rx.next_frame() {
                    if frame.len() < 14 {
                        continue;
                    }
                    rx_total_t.fetch_add(1, Ordering::Relaxed);
                    let mut dst_mac = [0u8; 6];
                    dst_mac.copy_from_slice(&frame[0..6]);
                    let is_bcast = dst_mac == [0xFF; 6] || (dst_mac[0] & 0x01) == 1;

                    let g = mgr_rx.inner.read().unwrap();
                    if let Some(hmac) = host_mac {
                        if dst_mac == hmac || is_bcast {
                            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
                            if ethertype == 0x0800 && frame.len() >= 34 {
                                let ihl = ((frame[14] & 0x0f) as usize) * 4;
                                let udp_off = 14 + ihl;
                                let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
                                let is_dhcp_reply = ihl >= 20
                                    && frame.len() >= udp_off + 8
                                    && frame[23] == 17
                                    && u16::from_be_bytes([frame[udp_off], frame[udp_off + 1]]) == 67
                                    && u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]) == 68;
                                if is_dhcp_reply {
                                    rx_dhcp_t.fetch_add(1, Ordering::Relaxed);
                                }
                                let mut matched_ip = false;
                                if !is_dhcp_reply {
                                    for (vmac, st) in &g.stacks_by_mac {
                                        if st.assigned_ip() == Some(dst_ip) {
                                            let mut f = frame.clone();
                                            f[0..6].copy_from_slice(vmac);
                                            st.push_rx_frame(f);
                                            matched_ip = true;
                                            break;
                                        }
                                    }
                                }
                                if is_dhcp_reply || (!matched_ip && (is_bcast || dst_ip == Ipv4Addr::BROADCAST)) {
                                    let chaddr_off = udp_off + 8 + 28;
                                    for (vmac, st) in &g.stacks_by_mac {
                                        let mut f = frame.clone();
                                        f[0..6].copy_from_slice(vmac);
                                        if is_dhcp_reply && f.len() >= chaddr_off + 6 && &f[chaddr_off..chaddr_off + 6] == &hmac {
                                            f[chaddr_off..chaddr_off + 6].copy_from_slice(vmac);
                                            f[udp_off + 6] = 0;
                                            f[udp_off + 7] = 0;
                                        }
                                        st.push_rx_frame(f);
                                    }
                                }
                            } else if ethertype == 0x0806 && frame.len() >= 42 {
                                let tpa = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
                                for (vmac, st) in &g.stacks_by_mac {
                                    if st.assigned_ip() == Some(tpa) {
                                        frame[0..6].copy_from_slice(vmac);
                                        frame[32..38].copy_from_slice(vmac);
                                        st.push_rx_frame(frame);
                                        break;
                                    }
                                }
                            }
                        }
                    } else if is_bcast {
                        for st in g.stacks_by_if.values() {
                            st.push_rx_frame(frame.clone());
                        }
                    } else if let Some(st) = g.stacks_by_mac.get(&dst_mac) {
                        st.push_rx_frame(frame);
                    }
                }
            }
        });

        let limit = if allow_unlock && count > 4 { count } else { 4 };
        let actual_count = count.min(limit);
        let mut created = Vec::new();

        for i in 1..=actual_count {
            let mac_hex = generate_spoofed_mac();
            let mac_bytes = parse_mac_hex(&mac_hex)?;
            let mac_colon = format_mac_colon(&mac_hex);
            let vnic_name = format!("Npcap-V{i}");
            let if_index = NPCAP_VIRTUAL_IF_BASE + i as u32;

            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name.clone(),
                mac: mac_colon.clone(),
                ipv4: None,
                status: "creating".into(),
                message: "通过 Npcap + smoltcp 构造用户态虚拟网卡并分配单播 MAC".into(),
            });

            let pcap_tx = Arc::clone(&pcap);
            let tx_total_t = Arc::clone(&tx_total);
            let diag_tx = Arc::clone(&first_dhcp_diag);
            let stack = VirtualStack::start(
                mac_bytes,
                Arc::new(move |frame| {
                    tx_total_t.fetch_add(1, Ordering::Relaxed);
                    if let Some(hmac) = host_mac {
                        let (out, diag) = patch_wifi_proxy_tx_frame(frame, hmac, mac_bytes);
                        if let Some(d) = diag {
                            let mut g = diag_tx.lock().unwrap();
                            if g.is_none() {
                                tracing::info!("Wi-Fi Proxy-MAC first DHCP frame: {d}");
                                *g = Some(d);
                            }
                        }
                        return pcap_tx.send_frame(&out);
                    }
                    pcap_tx.send_frame(frame)
                }),
            );
            let active_macs: Vec<[u8; 6]> = {
                let mut g = self.inner.write().unwrap();
                g.stacks_by_if.insert(if_index, stack.clone());
                g.stacks_by_mac.insert(mac_bytes, stack.clone());
                if let Some(hmac) = host_mac {
                    vec![hmac]
                } else {
                    g.stacks_by_mac.keys().copied().collect()
                }
            };
            // Dynamically update BPF filter so only traffic for our virtual MACs + broadcast reaches userspace.
            let _ = pcap.set_bpf_filter(&active_macs);

            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name.clone(),
                mac: mac_colon.clone(),
                ipv4: None,
                status: "dhcp".into(),
                message: "发送二层 DHCP 请求等待校园网分配独立 IP".into(),
            });

            let ip: Ipv4Addr = match stack.wait_for_dhcp(Duration::from_secs(15)).await {
                Ok(ip) => ip,
                Err(_) => {
                    self.remove_stack(if_index, mac_bytes);
                    let tx_cnt = tx_total.load(Ordering::Relaxed);
                    let rx_cnt = rx_total.load(Ordering::Relaxed);
                    let dhcp_cnt = rx_dhcp.load(Ordering::Relaxed);
                    let diag_str = first_dhcp_diag
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| "未捕获到首帧 DHCP".into());
                    let msg = if wifi_proxy_mode && dhcp_cnt == 0 {
                        format!(
                            "Wi-Fi AP/AC 未返回 DHCPOFFER（TX={tx_cnt}, RX={rx_cnt}, DHCP回包=0；首帧={diag_str}）。校园网无线接入点可能禁止单无线关联分配多 IP；可改用有线网口裂变，或直接将 WLAN 与手机 USB/有线网卡叠加聚合。"
                        )
                    } else {
                        format!(
                            "DHCP 超时或被交换机端口安全拦截（TX={tx_cnt}, RX={rx_cnt}, DHCP回包={dhcp_cnt}；首帧={diag_str}），已自动销毁该虚拟实例"
                        )
                    };
                    on_progress(FissionStepEvent {
                        step: i,
                        vnic: vnic_name,
                        mac: mac_colon,
                        ipv4: None,
                        status: "rolled_back".into(),
                        message: msg,
                    });
                    break;
                }
            };

            let mut nic = NICInfo {
                if_index,
                name: vnic_name.clone(),
                alias: vnic_name.clone(),
                guid: None,
                nic_type: NICType::HyperVFission,
                mac: mac_colon.clone(),
                ipv4: ip.to_string(),
                gateway: None,
                metric: 500,
                enabled: true,
                weight: 1,
                auth_state: AuthState::Online,
                account_id: None,
            };

            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name.clone(),
                mac: mac_colon.clone(),
                ipv4: Some(nic.ipv4.clone()),
                status: "auth".into(),
                message: "执行虚拟网卡独立门户探测与认证".into(),
            });

            let probe = auth.probe_with_dialer(&nic, Some(dialer)).await;
            if probe.state == AuthState::PortalRequired {
                match accounts.allocate_for_nic(if_index) {
                    Ok(cred) => {
                        if let Err(e) = auth.login_with_dialer(&nic, &cred, Some(&probe), Some(dialer)).await {
                            accounts.release_nic(if_index);
                            self.remove_stack(if_index, mac_bytes);
                            on_progress(FissionStepEvent {
                                step: i,
                                vnic: vnic_name,
                                mac: mac_colon,
                                ipv4: Some(nic.ipv4),
                                status: "rolled_back".into(),
                                message: format!("门户认证失败，已回滚：{e}"),
                            });
                            break;
                        }
                        nic.account_id = Some(cred.id);
                    }
                    Err(e) => {
                        self.remove_stack(if_index, mac_bytes);
                        on_progress(FissionStepEvent {
                            step: i,
                            vnic: vnic_name,
                            mac: mac_colon,
                            ipv4: Some(nic.ipv4),
                            status: "rolled_back".into(),
                            message: format!("账号在线槽位已满，已回滚：{e}"),
                        });
                        break;
                    }
                }
            }

            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name,
                mac: mac_colon,
                ipv4: Some(nic.ipv4.clone()),
                status: "online".into(),
                message: "虚拟 MAC/IP 已就绪并纳入聚合池（无需 Hyper-V）".into(),
            });
            created.push(nic);
        }

        Ok(created)
    }

    fn remove_stack(&self, if_index: u32, mac: [u8; 6]) {
        let mut g = self.inner.write().unwrap();
        if let Some(st) = g.stacks_by_if.remove(&if_index) {
            st.stop();
        }
        g.stacks_by_mac.remove(&mac);
    }
}

fn parse_mac_hex(mac12: &str) -> Result<[u8; 6]> {
    let bytes = hex::decode(mac12)?;
    if bytes.len() != 6 {
        return Err(anyhow!("invalid MAC length"));
    }
    let mut out = [0u8; 6];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_mac_colon(mac: &str) -> Result<[u8; 6]> {
    let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    parse_mac_hex(&clean)
}

fn fmt_mac_bytes(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn build_raw_dhcp_discover_with_opt61(
    host_mac: [u8; 6],
    xid: u32,
    opt61_payload: &[u8],
) -> Vec<u8> {
    let mut opts = vec![
        0x63, 0x82, 0x53, 0x63, // Magic cookie
        53, 1, 1,               // DHCPDISCOVER
        61, opt61_payload.len() as u8,
    ];
    opts.extend_from_slice(opt61_payload);
    opts.extend_from_slice(&[
        55, 4, 1, 3, 6, 15,     // Parameter Request List
        255,                    // End
    ]);
    while opts.len() < 64 {
        opts.push(0);
    }
    let bootp_total = 236 + opts.len();
    let udp_len = (8 + bootp_total) as u16;
    let ip_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + ip_len as usize];

    // Ethernet
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&host_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    // IPv4
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[30..34].copy_from_slice(&[255, 255, 255, 255]);
    let ip_csum = compute_ipv4_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP (checksum explicitly 0x0000 per RFC 768)
    frame[34..36].copy_from_slice(&68u16.to_be_bytes());
    frame[36..38].copy_from_slice(&67u16.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame[40] = 0;
    frame[41] = 0;

    // BOOTP (flags = 0x0000 unicast, chaddr = host_mac)
    frame[42] = 1; // BOOTREQUEST
    frame[43] = 1; // Ethernet
    frame[44] = 6;
    frame[46..50].copy_from_slice(&xid.to_be_bytes());
    frame[52..54].copy_from_slice(&0x0000u16.to_be_bytes());
    frame[70..76].copy_from_slice(&host_mac);
    frame[42 + 236..42 + 236 + opts.len()].copy_from_slice(&opts);
    frame
}

fn parse_dhcp_offer_info(frame: &[u8]) -> Option<(u32, Ipv4Addr, Option<u8>, String)> {
    if frame.len() < 42 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    let udp_off = 14 + ihl;
    let bootp_off = udp_off + 8;
    if ihl < 20 || frame.len() < bootp_off + 240 || frame[23] != 17 {
        return None;
    }
    let sport = u16::from_be_bytes([frame[udp_off], frame[udp_off + 1]]);
    let dport = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    if sport != 67 || dport != 68 || frame[bootp_off] != 2 {
        return None;
    }
    let xid = u32::from_be_bytes([
        frame[bootp_off + 4],
        frame[bootp_off + 5],
        frame[bootp_off + 6],
        frame[bootp_off + 7],
    ]);
    let yiaddr = Ipv4Addr::new(
        frame[bootp_off + 16],
        frame[bootp_off + 17],
        frame[bootp_off + 18],
        frame[bootp_off + 19],
    );
    let mut msg_type = None;
    let opts_start = bootp_off + 240;
    if frame[opts_start - 4..opts_start] == [0x63, 0x82, 0x53, 0x63] {
        let mut pos = opts_start;
        while pos < frame.len() {
            let code = frame[pos];
            if code == 0 {
                pos += 1;
                continue;
            }
            if code == 255 {
                break;
            }
            if pos + 1 >= frame.len() {
                break;
            }
            let len = frame[pos + 1] as usize;
            if code == 53 && len >= 1 && pos + 2 < frame.len() {
                msg_type = Some(frame[pos + 2]);
            }
            pos += 2 + len;
        }
    }
    Some((xid, yiaddr, msg_type, fmt_mac_bytes(&frame[0..6])))
}

pub fn run_wifi_dhcp_diag(adapter_guid_or_desc: &str, host_mac_str: &str, host_ip: &str) -> Result<()> {
    let devs = ffi::list_npcap_devices()?;
    let matched = devs
        .into_iter()
        .find(|(name, desc)| name.contains(adapter_guid_or_desc) || desc.contains(adapter_guid_or_desc))
        .ok_or_else(|| anyhow!("未在 Npcap 设备列表中找到适配器 {adapter_guid_or_desc:?}"))?;

    let host_mac = parse_mac_colon(host_mac_str)?;
    let pcap = Arc::new(PcapHandle::open_with_promisc(&matched.0, false)?);
    pcap.set_bpf_filter_expr("udp port 67 or udp port 68")?;

    println!("=== Wi-Fi DHCP A/B/C Control Diagnostic ===");
    println!("Adapter : {} ({})", matched.1, matched.0);
    println!("Host MAC: {} | Host IP: {}", fmt_mac_bytes(&host_mac), host_ip);
    println!("BPF     : udp port 67 or udp port 68");

    let stop_rx = Arc::new(AtomicBool::new(false));
    let (rx_tx, rx_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    {
        let pcap_rx = Arc::clone(&pcap);
        let stop_flag = Arc::clone(&stop_rx);
        std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                if let Some(pkt) = pcap_rx.next_frame() {
                    if rx_tx.send(pkt).is_err() {
                        break;
                    }
                }
            }
        });
    }

    let vmac_hex = generate_spoofed_mac();
    let vmac = parse_mac_hex(&vmac_hex)?;
    let opt61_a = vec![1, host_mac[0], host_mac[1], host_mac[2], host_mac[3], host_mac[4], host_mac[5]];
    let opt61_b = vec![1, vmac[0], vmac[1], vmac[2], vmac[3], vmac[4], vmac[5]];
    // RFC 4361 Client-ID: 0xFF + 4-byte IAID + DUID-LLT/LL (type=3, hw=1, vmac)
    let opt61_c = vec![
        0xFF, 0x48, 0x59, 0x44, 0x03, // IAID
        0x00, 0x03, 0x00, 0x01,       // DUID-LL Ethernet
        vmac[0], vmac[1], vmac[2], vmac[3], vmac[4], vmac[5],
    ];

    let stages: [(&str, Vec<u8>, u32); 3] = [
        ("Stage A (Host Clone: flags=0x0000, udp.csum=0x0000, chaddr=HostMAC, opt61=0x01+HostMAC)", opt61_a, 0x4859_4401),
        ("Stage B (Option 61 MAC Fission: flags=0x0000, udp.csum=0x0000, chaddr=HostMAC, opt61=0x01+RandomVMAC)", opt61_b, 0x4859_4402),
        ("Stage C (Option 61 RFC4361 IAID+DUID: flags=0x0000, udp.csum=0x0000, chaddr=HostMAC, opt61=0xFF+IAID+DUID)", opt61_c, 0x4859_4403),
    ];

    for (label, opt61_payload, xid) in stages {
        while rx_rx.try_recv().is_ok() {}
        println!("\n--- {label} ---");
        println!("  opt61={} xid=0x{xid:08X}", hex::encode(&opt61_payload));
        let frame = build_raw_dhcp_discover_with_opt61(host_mac, xid, &opt61_payload);
        let start = std::time::Instant::now();
        let mut next_tx = Duration::ZERO;
        let mut tx_cnt = 0usize;
        let mut rx_udp_dhcp = 0usize;
        let mut matched_offer: Option<(Ipv4Addr, Option<u8>, String)> = None;

        while start.elapsed() < Duration::from_secs(6) {
            if start.elapsed() >= next_tx && tx_cnt < 2 {
                pcap.send_frame(&frame)?;
                tx_cnt += 1;
                next_tx += Duration::from_secs(2);
            }
            if let Ok(pkt) = rx_rx.recv_timeout(Duration::from_millis(100)) {
                rx_udp_dhcp += 1;
                if let Some((rx_xid, yiaddr, msg_type, eth_dst)) = parse_dhcp_offer_info(&pkt) {
                    println!(
                        "  [RX BOOTREPLY] xid=0x{rx_xid:08X} msg_type={msg_type:?} yiaddr={yiaddr} eth.dst={eth_dst}"
                    );
                    if rx_xid == xid {
                        matched_offer = Some((yiaddr, msg_type, eth_dst));
                        break;
                    }
                }
            }
        }

        match matched_offer {
            Some((yiaddr, msg_type, eth_dst)) => {
                let distinct = yiaddr.to_string() != host_ip;
                println!(
                    "  RESULT: RECEIVED (msg_type={msg_type:?}, yiaddr={yiaddr}, eth.dst={eth_dst}, distinct_from_host={distinct}, tx={tx_cnt}, rx_dhcp_pkts={rx_udp_dhcp})"
                );
            }
            None => {
                println!(
                    "  RESULT: NO MATCHING DHCPOFFER (tx={tx_cnt}, rx_dhcp_pkts={rx_udp_dhcp})"
                );
            }
        }
    }

    stop_rx.store(true, Ordering::Relaxed);
    Ok(())
}

pub(crate) fn compute_ipv4_checksum(ip_hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (idx, chunk) in ip_hdr.chunks(2).enumerate() {
        if idx == 5 {
            continue;
        }
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn compute_udp_checksum(ip_hdr: &[u8], udp_seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([ip_hdr[12], ip_hdr[13]]) as u32;
    sum += u16::from_be_bytes([ip_hdr[14], ip_hdr[15]]) as u32;
    sum += u16::from_be_bytes([ip_hdr[16], ip_hdr[17]]) as u32;
    sum += u16::from_be_bytes([ip_hdr[18], ip_hdr[19]]) as u32;
    sum += 17u32;
    sum += (udp_seg.len() as u16) as u32;

    for (idx, chunk) in udp_seg.chunks(2).enumerate() {
        if idx == 3 {
            continue;
        }
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xFFFF
    } else {
        res
    }
}

pub(crate) fn has_dhcp_option_61(frame: &[u8]) -> bool {
    if frame.len() < 34 {
        return false;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    let opts_start = 14 + ihl + 8 + 240;
    if frame.len() <= opts_start || frame[opts_start - 4..opts_start] != [0x63, 0x82, 0x53, 0x63] {
        return false;
    }
    let mut pos = opts_start;
    while pos < frame.len() {
        let code = frame[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        if code == 61 {
            return true;
        }
        if pos + 1 >= frame.len() {
            break;
        }
        let len = frame[pos + 1] as usize;
        pos += 2 + len;
    }
    false
}

pub(crate) fn patch_wifi_proxy_tx_frame(
    frame: &[u8],
    host_mac: [u8; 6],
    client_mac: [u8; 6],
) -> (Vec<u8>, Option<String>) {
    let mut out = frame.to_vec();
    if out.len() < 14 {
        return (out, None);
    }
    out[6..12].copy_from_slice(&host_mac);
    let ethertype = u16::from_be_bytes([out[12], out[13]]);
    if ethertype == 0x0806 && out.len() >= 42 {
        out[22..28].copy_from_slice(&host_mac);
        return (out, None);
    }
    if ethertype != 0x0800 || out.len() < 34 || out[23] != 17 {
        return (out, None);
    }
    let ihl = ((out[14] & 0x0f) as usize) * 4;
    let udp_off = 14 + ihl;
    let bootp_off = udp_off + 8;
    if ihl < 20 || out.len() < bootp_off + 34 {
        return (out, None);
    }
    let sport = u16::from_be_bytes([out[udp_off], out[udp_off + 1]]);
    let dport = u16::from_be_bytes([out[udp_off + 2], out[udp_off + 3]]);
    if sport != 68 || dport != 67 {
        return (out, None);
    }

    // Keep BOOTP flags = 0x0000 (unicast) and align chaddr with host_mac
    // (campus Wi-Fi AP/AC drops broadcast-flagged DHCP replies but delivers unicast to host_mac).
    out[bootp_off + 10] &= 0x7F;
    out[bootp_off + 28..bootp_off + 34].copy_from_slice(&host_mac);

    // Inject DHCP Option 61 (Client-ID = 0x01 + client_mac) before 0xFF End option if absent
    let opts_start = bootp_off + 240;
    if !has_dhcp_option_61(&out)
        && out.len() > opts_start
        && out[opts_start - 4..opts_start] == [0x63, 0x82, 0x53, 0x63]
    {
        let mut pos = opts_start;
        let mut end_pos = None;
        while pos < out.len() {
            let code = out[pos];
            if code == 0 {
                pos += 1;
                continue;
            }
            if code == 255 {
                end_pos = Some(pos);
                break;
            }
            if pos + 1 >= out.len() {
                break;
            }
            let len = out[pos + 1] as usize;
            pos += 2 + len;
        }
        if let Some(ep) = end_pos {
            let opt61 = [
                61u8,
                7,
                1,
                client_mac[0],
                client_mac[1],
                client_mac[2],
                client_mac[3],
                client_mac[4],
                client_mac[5],
            ];
            out.splice(ep..ep, opt61);
            let old_ip_len = u16::from_be_bytes([out[16], out[17]]);
            let new_ip_len = old_ip_len.saturating_add(opt61.len() as u16);
            out[16..18].copy_from_slice(&new_ip_len.to_be_bytes());
            let old_udp_len = u16::from_be_bytes([out[udp_off + 4], out[udp_off + 5]]);
            let new_udp_len = old_udp_len.saturating_add(opt61.len() as u16);
            out[udp_off + 4..udp_off + 6].copy_from_slice(&new_udp_len.to_be_bytes());
        }
    }

    // Recompute IPv4 header checksum and UDP checksum
    let ip_csum = compute_ipv4_checksum(&out[14..14 + ihl]);
    out[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let udp_len = u16::from_be_bytes([out[udp_off + 4], out[udp_off + 5]]) as usize;
    let udp_end = (udp_off + udp_len).min(out.len());
    let udp_csum = compute_udp_checksum(&out[14..14 + ihl], &out[udp_off..udp_end]);
    out[udp_off + 6..udp_off + 8].copy_from_slice(&udp_csum.to_be_bytes());

    let flags = u16::from_be_bytes([out[bootp_off + 10], out[bootp_off + 11]]);
    let opt61_ok = has_dhcp_option_61(&out);
    let diag = format!(
        "eth.src={} ip.csum=0x{:04X} udp.csum=0x{:04X} bootp.flags=0x{:04X} chaddr={} opt61={}",
        fmt_mac_bytes(&out[6..12]),
        ip_csum,
        udp_csum,
        flags,
        fmt_mac_bytes(&out[bootp_off + 28..bootp_off + 34]),
        opt61_ok
    );
    (out, Some(diag))
}

#[cfg(test)]
mod tests {
    use super::ffi::build_bpf_expression;
    use super::{compute_ipv4_checksum, compute_udp_checksum, has_dhcp_option_61, patch_wifi_proxy_tx_frame};

    #[test]
    fn test_dynamic_bpf_filter_expression() {
        let expr = build_bpf_expression(&[[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]]);
        assert_eq!(expr, "ether dst 02:11:22:33:44:55 or ether broadcast");
    }

    #[test]
    fn test_patch_wifi_proxy_dhcp_checksum_and_option61() {
        let host_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let client_mac = [0x0E, 0xAD, 0x4E, 0xE9, 0x21, 0x56];
        // Build minimal Ethernet(14) + IPv4(20) + UDP(8) + BOOTP(240) + DHCP options(53=1, 255) = 286 bytes
        let udp_len: u16 = 8 + 240 + 4;
        let ip_len: u16 = 20 + udp_len;
        let mut frame = vec![0u8; 14 + ip_len as usize];
        frame[0..6].copy_from_slice(&[0xFF; 6]);
        frame[6..12].copy_from_slice(&client_mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[30..34].copy_from_slice(&[255, 255, 255, 255]);
        frame[34..36].copy_from_slice(&68u16.to_be_bytes());
        frame[36..38].copy_from_slice(&67u16.to_be_bytes());
        frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
        frame[42] = 1; // BOOTREQUEST
        frame[43] = 1; // Ethernet
        frame[44] = 6;
        frame[70..76].copy_from_slice(&client_mac);
        frame[278..282].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        frame[282..285].copy_from_slice(&[53, 1, 1]);
        frame[285] = 255;

        let (patched, diag) = patch_wifi_proxy_tx_frame(&frame, host_mac, client_mac);
        assert!(diag.is_some());
        assert_eq!(&patched[6..12], &host_mac);
        assert_eq!(&patched[70..76], &host_mac);
        assert_eq!(patched[52] & 0x80, 0);
        assert!(has_dhcp_option_61(&patched));

        let expected_ip_len = ip_len + 9;
        let expected_udp_len = udp_len + 9;
        assert_eq!(u16::from_be_bytes([patched[16], patched[17]]), expected_ip_len);
        assert_eq!(u16::from_be_bytes([patched[38], patched[39]]), expected_udp_len);
        assert_eq!(
            u16::from_be_bytes([patched[24], patched[25]]),
            compute_ipv4_checksum(&patched[14..34])
        );
        let udp_csum = u16::from_be_bytes([patched[40], patched[41]]);
        assert_ne!(udp_csum, 0);
        assert_eq!(udp_csum, compute_udp_checksum(&patched[14..34], &patched[34..]));
    }
}
