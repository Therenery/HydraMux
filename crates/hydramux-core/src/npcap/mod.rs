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
use std::sync::{Arc, RwLock};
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
                                let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
                                let is_dhcp_reply = frame.len() >= 42
                                    && frame[23] == 17
                                    && u16::from_be_bytes([frame[34], frame[35]]) == 67
                                    && u16::from_be_bytes([frame[36], frame[37]]) == 68;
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
                                    for (vmac, st) in &g.stacks_by_mac {
                                        let mut f = frame.clone();
                                        f[0..6].copy_from_slice(vmac);
                                        if is_dhcp_reply && f.len() >= 76 && &f[70..76] == &hmac {
                                            f[70..76].copy_from_slice(vmac);
                                            f[40] = 0;
                                            f[41] = 0;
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
            let stack = VirtualStack::start(
                mac_bytes,
                Arc::new(move |frame| {
                    tx_total_t.fetch_add(1, Ordering::Relaxed);
                    if let Some(hmac) = host_mac {
                        let mut out = frame.to_vec();
                        if out.len() >= 14 {
                            out[6..12].copy_from_slice(&hmac);
                            let ethertype = u16::from_be_bytes([out[12], out[13]]);
                            if ethertype == 0x0806 && out.len() >= 42 {
                                out[22..28].copy_from_slice(&hmac);
                            } else if ethertype == 0x0800 && out.len() >= 42 + 12 && out[23] == 17 {
                                // UDP DHCP client (sport=68, dport=67): set BOOTP BROADCAST flag + chaddr=host_mac
                                // so AP/AC DHCP Snooping (eth.src == chaddr) passes while Option 61 Client-ID remains vmac.
                                let sport = u16::from_be_bytes([out[34], out[35]]);
                                let dport = u16::from_be_bytes([out[36], out[37]]);
                                if sport == 68 && dport == 67 && out.len() >= 76 {
                                    out[52] |= 0x80;
                                    out[70..76].copy_from_slice(&hmac);
                                    out[40] = 0;
                                    out[41] = 0;
                                }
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
                    let msg = if wifi_proxy_mode && dhcp_cnt == 0 {
                        format!(
                            "Wi-Fi AP/AC 拦截了 Proxy-MAC DHCP 请求（TX={tx_cnt}, RX={rx_cnt}, DHCP回包=0）。校园网无线接入点通常校验 802.11 关联 MAC 与 DHCP chaddr 一致，单张 WLAN 无法直接裂变；请改用有线网口裂变，或直接将 WLAN 与手机 USB/有线网卡叠加聚合。"
                        )
                    } else {
                        format!(
                            "DHCP 超时或被交换机端口安全拦截（TX={tx_cnt}, RX={rx_cnt}, DHCP回包={dhcp_cnt}），已自动销毁该虚拟实例"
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

#[cfg(test)]
mod tests {
    use super::ffi::build_bpf_expression;

    #[test]
    fn test_dynamic_bpf_filter_expression() {
        let expr = build_bpf_expression(&[[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]]);
        assert_eq!(expr, "ether dst 02:11:22:33:44:55 or ether broadcast");
    }
}
