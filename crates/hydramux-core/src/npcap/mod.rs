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
use std::sync::atomic::{AtomicBool, Ordering};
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

        let pcap = Arc::new(PcapHandle::open(&matched.0)?);
        let running = Arc::new(AtomicBool::new(true));

        {
            let mut g = self.inner.write().unwrap();
            g.running.store(false, Ordering::Relaxed);
            for (_, st) in g.stacks_by_if.drain() {
                st.stop();
            }
            g.stacks_by_mac.clear();
            g.running = Arc::clone(&running);
        }

        // Start Layer-2 RX demultiplexer thread
        let mgr_rx = Arc::clone(self);
        let pcap_rx = Arc::clone(&pcap);
        let run_rx = Arc::clone(&running);
        std::thread::spawn(move || {
            while run_rx.load(Ordering::Relaxed) {
                if let Some(frame) = pcap_rx.next_frame() {
                    if frame.len() < 14 {
                        continue;
                    }
                    let mut dst_mac = [0u8; 6];
                    dst_mac.copy_from_slice(&frame[0..6]);
                    let is_bcast = dst_mac == [0xFF; 6] || (dst_mac[0] & 0x01) == 1;

                    let g = mgr_rx.inner.read().unwrap();
                    if is_bcast {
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
            let stack = VirtualStack::start(mac_bytes, Arc::new(move |frame| pcap_tx.send_frame(frame)));
            let active_macs: Vec<[u8; 6]> = {
                let mut g = self.inner.write().unwrap();
                g.stacks_by_if.insert(if_index, stack.clone());
                g.stacks_by_mac.insert(mac_bytes, stack.clone());
                g.stacks_by_mac.keys().copied().collect()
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
                    on_progress(FissionStepEvent {
                        step: i,
                        vnic: vnic_name,
                        mac: mac_colon,
                        ipv4: None,
                        status: "rolled_back".into(),
                        message: "DHCP 超时或被交换机端口安全拦截，已自动销毁该虚拟实例".into(),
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

#[cfg(test)]
mod tests {
    use super::ffi::build_bpf_expression;

    #[test]
    fn test_dynamic_bpf_filter_expression() {
        let expr = build_bpf_expression(&[[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]]);
        assert_eq!(expr, "ether dst 02:11:22:33:44:55 or ether broadcast");
    }
}
