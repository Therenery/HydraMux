use crate::domain::{AuthState, FissionStepEvent, HyperVFissionRequest, NICInfo, NICType};
use crate::mux::discover::discover_ipv4_nics;
use crate::portal::account_pool::AccountPool;
use crate::portal::srun::SRunAuthenticator;
use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LOCAL_UNICAST_PREFIXES: [u8; 4] = [0x02, 0x06, 0x0A, 0x0E];

pub fn generate_spoofed_mac() -> String {
    let mut raw = [0u8; 6];
    for b in &mut raw {
        *b = fastrand::u8(..);
    }
    raw[0] = LOCAL_UNICAST_PREFIXES[(raw[0] as usize) % LOCAL_UNICAST_PREFIXES.len()];
    if raw[0] == 0x00 && raw[1] == 0x15 && raw[2] == 0x5D {
        raw[0] = 0x02;
    }
    format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]
    )
}

pub fn format_mac_colon(mac12: &str) -> String {
    if mac12.len() != 12 {
        return mac12.to_string();
    }
    format!(
        "{}:{}:{}:{}:{}:{}",
        &mac12[0..2],
        &mac12[2..4],
        &mac12[4..6],
        &mac12[6..8],
        &mac12[8..10],
        &mac12[10..12]
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FissionSnapshot {
    pub physical_adapter_name: String,
    pub original_metric: u32,
    pub switch_name: String,
    pub created_vnics: Vec<String>,
    pub created_at_unix: u64,
}

pub fn save_snapshot(path: &Path, snap: &FissionSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(snap)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn load_snapshot(path: &Path) -> Result<FissionSnapshot> {
    let raw = std::fs::read(path)?;
    Ok(serde_json::from_slice(&raw)?)
}

pub fn clear_snapshot(path: &Path) -> Result<()> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn safe_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9 _\-\.\(\)\u{4e00}-\u{9fff}]+$").unwrap())
}

fn sanitize_ps(s: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || !safe_ident_re().is_match(t) {
        return Err(anyhow!("unsafe PowerShell identifier: {s:?}"));
    }
    Ok(t.replace('\'', "''"))
}

fn run_ps(script: &str) -> Result<String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("powershell failed: {}", stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn check_environment() -> (bool, String) {
    let script = r#"
$hasVmms = Test-Path "$env:SystemRoot\System32\vmms.exe"
$cmd = Get-Command New-VMSwitch -ErrorAction SilentlyContinue
if ($hasVmms -and $cmd) { Write-Output "READY"; exit 0 }
$caption = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
Write-Output ("NOT_READY|" + $caption + "|vmms=" + $hasVmms + "|cmd=" + [bool]$cmd)
"#;
    match run_ps(script) {
        Ok(out) if out.contains("READY") => (true, "Hyper-V 平台与虚拟交换机能力已就绪".into()),
        Ok(out) => {
            if out.contains("Home") || out.contains("家庭版") {
                (
                    false,
                    "检测到当前为 Windows 家庭版，系统默认未安装 Hyper-V 管理组件（vmms / New-VMSwitch）；需先通过 DISM 安装 Hyper-V 功能包并重启电脑，或直接使用「有线 + Wi-Fi + 手机 USB」多卡聚合。".into(),
                )
            } else {
                (
                    false,
                    format!("未检测到 Hyper-V 虚拟交换机组件 ({out})，请在「启用或关闭 Windows 功能」中勾选完整 Hyper-V（含 Hyper-V 管理工具与平台）并重启。"),
                )
            }
        }
        Err(e) => (false, format!("检测 Hyper-V 失败：{e}")),
    }
}

pub fn create_external_switch(adapter_name: &str, switch_name: &str) -> Result<()> {
    let adapter = sanitize_ps(adapter_name)?;
    let sw = sanitize_ps(switch_name)?;
    let script = format!(
        r#"
$existing = Get-VMSwitch -Name '{sw}' -ErrorAction SilentlyContinue
if (-not $existing) {{
  New-VMSwitch -Name '{sw}' -NetAdapterName '{adapter}' -AllowManagementOS $true -ErrorAction Stop | Out-Null
}}
$alias = "vEthernet ({sw})"
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -InterfaceMetric 10 -ErrorAction SilentlyContinue
"#
    );
    run_ps(&script)?;
    Ok(())
}

pub fn add_fission_vnic(switch_name: &str, vnic_name: &str, mac: &str, metric: u32) -> Result<()> {
    let sw = sanitize_ps(switch_name)?;
    let vn = sanitize_ps(vnic_name)?;
    let clean_mac = sanitize_ps(&mac.replace([':', '-'], ""))?;
    let m = if metric == 0 { 500 } else { metric };
    let script = format!(
        r#"
Add-VMNetworkAdapter -ManagementOS -Name '{vn}' -SwitchName '{sw}' -ErrorAction Stop
Set-VMNetworkAdapter -ManagementOS -Name '{vn}' -StaticMacAddress '{clean_mac}' -ErrorAction Stop
$alias = "vEthernet ({vn})"
for ($i = 0; $i -lt 10; $i++) {{
  if (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue) {{ break }}
  Start-Sleep -Milliseconds 300
}}
Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -InterfaceMetric {m} -ErrorAction SilentlyContinue
"#
    );
    run_ps(&script)?;
    Ok(())
}

pub fn remove_fission_vnic(vnic_name: &str) -> Result<()> {
    let vn = sanitize_ps(vnic_name)?;
    let script = format!(
        "Remove-VMNetworkAdapter -ManagementOS -Name '{vn}' -Confirm:$false -ErrorAction SilentlyContinue"
    );
    let _ = run_ps(&script);
    Ok(())
}

pub fn rollback_all(snapshot_path: &Path) -> Result<()> {
    let snap = load_snapshot(snapshot_path)?;
    for vnic in &snap.created_vnics {
        let _ = remove_fission_vnic(vnic);
    }
    if !snap.switch_name.is_empty() {
        if let Ok(sw) = sanitize_ps(&snap.switch_name) {
            let _ = run_ps(&format!(
                "Remove-VMSwitch -Name '{sw}' -Force -ErrorAction SilentlyContinue"
            ));
        }
    }
    if !snap.physical_adapter_name.is_empty() && snap.original_metric > 0 {
        if let Ok(ad) = sanitize_ps(&snap.physical_adapter_name) {
            let _ = run_ps(&format!(
                "Set-NetIPInterface -InterfaceAlias '{ad}' -AddressFamily IPv4 -InterfaceMetric {} -ErrorAction SilentlyContinue",
                snap.original_metric
            ));
        }
    }
    clear_snapshot(snapshot_path)
}

pub trait HyperVBackend {
    fn create_external_switch(&self, adapter_name: &str, switch_name: &str) -> Result<()>;
    fn add_fission_vnic(&self, switch_name: &str, vnic_name: &str, mac: &str, metric: u32) -> Result<()>;
    fn remove_fission_vnic(&self, vnic_name: &str) -> Result<()>;
}

pub struct LocalHyperV;

impl HyperVBackend for LocalHyperV {
    fn create_external_switch(&self, adapter_name: &str, switch_name: &str) -> Result<()> {
        create_external_switch(adapter_name, switch_name)
    }
    fn add_fission_vnic(&self, switch_name: &str, vnic_name: &str, mac: &str, metric: u32) -> Result<()> {
        add_fission_vnic(switch_name, vnic_name, mac, metric)
    }
    fn remove_fission_vnic(&self, vnic_name: &str) -> Result<()> {
        remove_fission_vnic(vnic_name)
    }
}

impl HyperVBackend for crate::privilege::PipeClient {
    fn create_external_switch(&self, adapter_name: &str, switch_name: &str) -> Result<()> {
        self.call(&crate::privilege::RpcRequest {
            method: "hyperv.create_switch".into(),
            adapter_name: adapter_name.into(),
            switch_name: switch_name.into(),
            ..Default::default()
        })?;
        Ok(())
    }
    fn add_fission_vnic(&self, switch_name: &str, vnic_name: &str, mac: &str, metric: u32) -> Result<()> {
        self.call(&crate::privilege::RpcRequest {
            method: "hyperv.add_vnic".into(),
            switch_name: switch_name.into(),
            vnic_name: vnic_name.into(),
            mac_address: mac.into(),
            metric,
            ..Default::default()
        })?;
        Ok(())
    }
    fn remove_fission_vnic(&self, vnic_name: &str) -> Result<()> {
        self.call(&crate::privilege::RpcRequest {
            method: "hyperv.remove_vnic".into(),
            vnic_name: vnic_name.into(),
            ..Default::default()
        })?;
        Ok(())
    }
}

pub async fn fission_progressive<B, F>(
    backend: &B,
    req: &HyperVFissionRequest,
    snapshot_path: &Path,
    auth: &SRunAuthenticator,
    accounts: &AccountPool,
    mut on_progress: F,
) -> Result<Vec<NICInfo>>
where
    B: HyperVBackend,
    F: FnMut(FissionStepEvent),
{
    let limit = if req.allow_unlock && req.count > 4 { req.count } else { 4 };
    let count = req.count.min(limit);
    let switch_name = if req.switch_name.is_empty() {
        "HydraMux-Ext".to_string()
    } else {
        req.switch_name.clone()
    };
    let slave_metric = if req.slave_metric == 0 { 500 } else { req.slave_metric };

    let mut snap = FissionSnapshot {
        physical_adapter_name: req.physical_adapter_name.clone(),
        original_metric: req.primary_metric,
        switch_name: switch_name.clone(),
        created_vnics: Vec::new(),
        created_at_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    save_snapshot(snapshot_path, &snap)?;

    backend.create_external_switch(&req.physical_adapter_name, &switch_name)?;

    let mut created = Vec::new();
    for i in 1..=count {
        let vnic_name = format!("HydraMux-{i}");
        let mac = generate_spoofed_mac();
        let mac_colon = format_mac_colon(&mac);

        on_progress(FissionStepEvent {
            step: i,
            vnic: vnic_name.clone(),
            mac: mac_colon.clone(),
            ipv4: None,
            status: "creating".into(),
            message: "创建虚拟网卡并写入本地单播 MAC".into(),
        });

        if let Err(e) = backend.add_fission_vnic(&switch_name, &vnic_name, &mac, slave_metric) {
            let _ = backend.remove_fission_vnic(&vnic_name);
            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name,
                mac: mac_colon,
                ipv4: None,
                status: "rolled_back".into(),
                message: format!("创建失败，已回滚：{e}"),
            });
            break;
        }

        on_progress(FissionStepEvent {
            step: i,
            vnic: vnic_name.clone(),
            mac: mac_colon.clone(),
            ipv4: None,
            status: "dhcp".into(),
            message: "等待 DHCP 分配 IPv4".into(),
        });

        let alias = format!("vEthernet ({vnic_name})");
        let mut nic = match wait_for_vnic_ipv4(&alias, Duration::from_secs(15)).await {
            Ok(n) => n,
            Err(_) => {
                let _ = backend.remove_fission_vnic(&vnic_name);
                on_progress(FissionStepEvent {
                    step: i,
                    vnic: vnic_name,
                    mac: mac_colon,
                    ipv4: None,
                    status: "rolled_back".into(),
                    message: "DHCP 超时或被交换机端口安全拦截，已自动回滚".into(),
                });
                break;
            }
        };
        nic.nic_type = NICType::HyperVFission;
        nic.metric = slave_metric;
        nic.enabled = true;
        nic.weight = 1;

        on_progress(FissionStepEvent {
            step: i,
            vnic: vnic_name.clone(),
            mac: mac_colon.clone(),
            ipv4: Some(nic.ipv4.clone()),
            status: "auth".into(),
            message: "执行绑卡门户探测与认证".into(),
        });

        let probe = auth.probe(&nic).await;
        if probe.state == AuthState::PortalRequired {
            match accounts.allocate_for_nic(nic.if_index) {
                Ok(cred) => {
                    if let Err(e) = auth.login(&nic, &cred, Some(&probe)).await {
                        accounts.release_nic(nic.if_index);
                        let _ = backend.remove_fission_vnic(&vnic_name);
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
                    let _ = backend.remove_fission_vnic(&vnic_name);
                    on_progress(FissionStepEvent {
                        step: i,
                        vnic: vnic_name,
                        mac: mac_colon,
                        ipv4: Some(nic.ipv4),
                        status: "rolled_back".into(),
                        message: format!("账号在线槽位已满，已回滚以防互踢：{e}"),
                    });
                    break;
                }
            }
        }

        let verify = auth.probe(&nic).await;
        if verify.state != AuthState::Online {
            accounts.release_nic(nic.if_index);
            let _ = backend.remove_fission_vnic(&vnic_name);
            on_progress(FissionStepEvent {
                step: i,
                vnic: vnic_name,
                mac: mac_colon,
                ipv4: Some(nic.ipv4),
                status: "rolled_back".into(),
                message: "外网连通性校验未通过，已回滚该网卡".into(),
            });
            break;
        }

        nic.auth_state = AuthState::Online;
        snap.created_vnics.push(vnic_name.clone());
        let _ = save_snapshot(snapshot_path, &snap);
        on_progress(FissionStepEvent {
            step: i,
            vnic: vnic_name,
            mac: mac_colon,
            ipv4: Some(nic.ipv4.clone()),
            status: "online".into(),
            message: "虚拟网卡已就绪并加入聚合池".into(),
        });
        created.push(nic);
    }

    Ok(created)
}

async fn wait_for_vnic_ipv4(alias: &str, timeout: Duration) -> Result<NICInfo> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for nic in discover_ipv4_nics() {
            if nic.alias == alias {
                return Ok(nic);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(anyhow!("DHCP timeout for {alias}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_spoofed_mac() {
        for _ in 0..50 {
            let mac = generate_spoofed_mac();
            assert_eq!(mac.len(), 12);
            assert!(["02", "06", "0A", "0E"].contains(&&mac[..2]));
            assert!(!mac.starts_with("00155D"));
        }
    }

    #[test]
    fn test_snapshot_roundtrip() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = dir.path().join("fission_snapshot.json");
        let snap = FissionSnapshot {
            physical_adapter_name: "以太网".into(),
            original_metric: 10,
            switch_name: "HydraMux-Ext".into(),
            created_vnics: vec!["HydraMux-1".into(), "HydraMux-2".into()],
            created_at_unix: 123456,
        };
        save_snapshot(&path, &snap).unwrap();
        let loaded = load_snapshot(&path).unwrap();
        assert_eq!(loaded.created_vnics.len(), 2);
        clear_snapshot(&path).unwrap();
        assert!(!path.exists());
    }
}
