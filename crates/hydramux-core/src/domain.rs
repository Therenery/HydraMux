use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NICType {
    PhysicalEthernet,
    #[serde(rename = "hyperv_fission")]
    HyperVFission,
    Wifi,
    UsbTethering,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthState {
    Unknown,
    Online,
    PortalRequired,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NICInfo {
    pub if_index: u32,
    pub name: String,
    pub alias: String,
    #[serde(default)]
    pub guid: Option<String>,
    #[serde(rename = "type")]
    pub nic_type: NICType,
    pub mac: String,
    pub ipv4: String,
    pub gateway: Option<String>,
    pub metric: u32,
    pub enabled: bool,
    pub weight: u32,
    pub auth_state: AuthState,
    #[serde(default)]
    pub account_id: Option<String>,
}

impl NICInfo {
    pub fn parsed_ipv4(&self) -> Option<Ipv4Addr> {
        self.ipv4.parse::<Ipv4Addr>().ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NICStatsSnapshot {
    pub if_index: u32,
    pub active_conns: i64,
    pub total_conns: u64,
    pub failed_conns: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub latency_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Mux,
    PinNic,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRule {
    pub id: String,
    pub pattern: String,
    pub action: RouteAction,
    #[serde(default)]
    pub target_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuxConfig {
    pub socks5_addr: String,
    pub http_addr: String,
    #[serde(default)]
    pub rules: Vec<RouteRule>,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            socks5_addr: "127.0.0.1:10800".to_string(),
            http_addr: "127.0.0.1:10801".to_string(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub if_index: u32,
    pub state: AuthState,
    pub redirect_url: Option<String>,
    pub gateway_host: Option<String>,
    pub ac_id: Option<String>,
    pub detected_ip: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortalCredential {
    pub id: String,
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub max_slots: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HyperVFissionRequest {
    pub physical_adapter_name: String,
    pub switch_name: String,
    pub count: usize,
    pub allow_unlock: bool,
    pub slave_metric: u32,
    pub primary_metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FissionStepEvent {
    pub step: usize,
    pub vnic: String,
    pub mac: String,
    pub ipv4: Option<String>,
    pub status: String,
    pub message: String,
}
