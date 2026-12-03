use crate::mux::discover::discover_ipv4_nics;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptOptions {
    pub socks5_port: u16,
    pub route_direct: bool,
    #[serde(default)]
    pub portal_gateway_ip: String,
    pub health_interval: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashScripts {
    pub js_override: String,
    pub yaml_snippet: String,
}

pub fn generate_js_override(opts: &ScriptOptions) -> String {
    let port = if opts.socks5_port == 0 { 10800 } else { opts.socks5_port };
    let interval = if (15..=30).contains(&opts.health_interval) {
        opts.health_interval
    } else {
        20
    };

    let portal_rule = if !opts.portal_gateway_ip.trim().is_empty() {
        format!("    \"IP-CIDR,{}/32,DIRECT,no-resolve\",\n", opts.portal_gateway_ip.trim())
    } else {
        String::new()
    };

    let direct_block = if opts.route_direct {
        format!(
            r#"
  // 将普通 DIRECT 流量经由 HydraMux 聚合出口，同时排除本程序、私有网段与校园网认证网关以防回环
  const bypassRules = [
    "PROCESS-NAME,hydramux-app.exe,DIRECT",
    "PROCESS-NAME,hydramux-helper.exe,DIRECT",
    "PROCESS-NAME,hydramux-cli.exe,DIRECT",
{portal_rule}    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"
  ];
  const rewritten = (config.rules || []).map((r) =>
    r.endsWith(",DIRECT") ? r.replace(/,DIRECT$/, ",HydraMux-Fallback") : r
  );
  config.rules = [...bypassRules, ...rewritten];"#
        )
    } else {
        String::new()
    };

    format!(
        r#"// HydraMux 自动生成的 Clash Verge Rev / Mihomo Party 全局扩展脚本
function main(config) {{
  config.proxies = config.proxies || [];
  config["proxy-groups"] = config["proxy-groups"] || [];

  const muxNode = {{
    name: "HydraMux",
    type: "socks5",
    server: "127.0.0.1",
    port: {port},
    udp: true
  }};

  // 为外部代理节点注入 dialer-proxy，使其底层流量经由 HydraMux 多网卡聚合出口
  config.proxies = config.proxies
    .filter((p) => p && p.name !== "HydraMux")
    .map((p) => ({{ ...p, "dialer-proxy": "HydraMux-Fallback" }}));
  config.proxies.push(muxNode);

  const fallbackGroup = {{
    name: "HydraMux-Fallback",
    type: "fallback",
    proxies: ["HydraMux", "DIRECT"],
    url: "http://www.gstatic.com/generate_204",
    interval: {interval}
  }};

  config["proxy-groups"] = config["proxy-groups"].filter((g) => g && g.name !== "HydraMux-Fallback");
  config["proxy-groups"].unshift(fallbackGroup);
{direct_block}
  return config;
}}
"#
    )
}

pub fn generate_yaml_snippet(opts: &ScriptOptions) -> String {
    let port = if opts.socks5_port == 0 { 10800 } else { opts.socks5_port };
    let interval = if (15..=30).contains(&opts.health_interval) {
        opts.health_interval
    } else {
        20
    };
    format!(
        r#"proxies:
  - name: HydraMux
    type: socks5
    server: 127.0.0.1
    port: {port}
    udp: true
  # 在原有代理节点下添加:
  # dialer-proxy: HydraMux-Fallback

proxy-groups:
  - name: HydraMux-Fallback
    type: fallback
    proxies:
      - HydraMux
      - DIRECT
    url: http://www.gstatic.com/generate_204
    interval: {interval}
"#
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictReport {
    pub processes: Vec<String>,
    pub tun_interfaces: Vec<String>,
    pub has_clash: bool,
    pub has_conflict: bool,
}

pub fn detect_conflicts() -> ConflictReport {
    let mut rep = ConflictReport::default();
    let targets = ["mihomo", "clash-verge", "clash", "flclash", "v2rayn", "uu", "leishen"];

    let mut cmd = Command::new("tasklist");
    cmd.args(["/FO", "CSV", "/NH"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    if let Ok(out) = cmd.output() {
        let lower = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        let mut seen = HashSet::new();
        for line in lower.lines() {
            if let Some(first) = line.split(',').next() {
                let proc_name = first.trim_matches(['"', ' ', '\r', '\n']);
                for kw in targets {
                    if proc_name.contains(kw) && seen.insert(proc_name.to_string()) {
                        rep.processes.push(proc_name.to_string());
                        if proc_name.contains("clash") || proc_name.contains("mihomo") {
                            rep.has_clash = true;
                        }
                    }
                }
            }
        }
    }

    for nic in discover_ipv4_nics() {
        let ln = nic.alias.to_ascii_lowercase();
        if ln.contains("mihomo")
            || ln.contains("clash")
            || ln.contains("meta")
            || ln.contains("wintun")
            || ln.contains("utun")
        {
            rep.tun_interfaces.push(nic.alias);
        }
    }

    rep.has_conflict = !rep.processes.is_empty() || !rep.tun_interfaces.is_empty();
    rep
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ProxySnapshot {
    proxy_enable: u32,
    proxy_server: String,
    proxy_override: String,
}

pub struct SystemProxyManager {
    snapshot_path: PathBuf,
}

impl SystemProxyManager {
    pub fn new(snapshot_path: PathBuf) -> Self {
        Self { snapshot_path }
    }

    #[cfg(windows)]
    pub fn backup_and_enable(&self, proxy_addr: &str, bypass: &str) -> anyhow::Result<()> {
        use windows_sys::Win32::System::Registry::*;

        let subkey = wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc != 0 {
            return Err(anyhow::anyhow!("RegOpenKeyExW failed: {rc}"));
        }

        if !self.snapshot_path.exists() {
            let snap = ProxySnapshot {
                proxy_enable: reg_read_dword(hkey, "ProxyEnable").unwrap_or(0),
                proxy_server: reg_read_sz(hkey, "ProxyServer").unwrap_or_default(),
                proxy_override: reg_read_sz(hkey, "ProxyOverride").unwrap_or_default(),
            };
            if let Some(p) = self.snapshot_path.parent() {
                std::fs::create_dir_all(p)?;
            }
            let tmp = self.snapshot_path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&snap)?)?;
            std::fs::rename(tmp, &self.snapshot_path)?;
        }

        let bypass_val = if bypass.is_empty() {
            "localhost;127.*;10.*;172.16.*;192.168.*;<local>"
        } else {
            bypass
        };

        reg_write_dword(hkey, "ProxyEnable", 1)?;
        reg_write_sz(hkey, "ProxyServer", proxy_addr)?;
        reg_write_sz(hkey, "ProxyOverride", bypass_val)?;
        unsafe { RegCloseKey(hkey) };
        Ok(())
    }

    #[cfg(windows)]
    pub fn restore(&self) -> anyhow::Result<()> {
        use windows_sys::Win32::System::Registry::*;

        if !self.snapshot_path.exists() {
            return Ok(());
        }
        let snap: ProxySnapshot = serde_json::from_slice(&std::fs::read(&self.snapshot_path)?)?;
        let subkey = wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc != 0 {
            return Err(anyhow::anyhow!("RegOpenKeyExW restore failed: {rc}"));
        }

        let _ = reg_write_dword(hkey, "ProxyEnable", snap.proxy_enable);
        let _ = reg_write_sz(hkey, "ProxyServer", &snap.proxy_server);
        let _ = reg_write_sz(hkey, "ProxyOverride", &snap.proxy_override);
        unsafe { RegCloseKey(hkey) };
        let _ = std::fs::remove_file(&self.snapshot_path);
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn backup_and_enable(&self, _proxy_addr: &str, _bypass: &str) -> anyhow::Result<()> {
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn restore(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn reg_read_dword(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::RegQueryValueExW;
    let wname = wide_null(name);
    let mut val = 0u32;
    let mut sz = 4u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut val as *mut u32 as *mut u8,
            &mut sz,
        )
    };
    if rc == 0 { Some(val) } else { None }
}

#[cfg(windows)]
fn reg_read_sz(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::RegQueryValueExW;
    let wname = wide_null(name);
    let mut buf = vec![0u16; 512];
    let mut sz = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut u8,
            &mut sz,
        )
    };
    if rc != 0 {
        return None;
    }
    let words = (sz as usize) / 2;
    let slice = &buf[..words.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

#[cfg(windows)]
fn reg_write_dword(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
    val: u32,
) -> anyhow::Result<()> {
    use windows_sys::Win32::System::Registry::{RegSetValueExW, REG_DWORD};
    let wname = wide_null(name);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_DWORD,
            &val as *const u32 as *const u8,
            4,
        )
    };
    if rc != 0 {
        return Err(anyhow::anyhow!("RegSetValueExW dword {name} failed: {rc}"));
    }
    Ok(())
}

#[cfg(windows)]
fn reg_write_sz(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
    val: &str,
) -> anyhow::Result<()> {
    use windows_sys::Win32::System::Registry::{RegSetValueExW, REG_SZ};
    let wname = wide_null(name);
    let wval = wide_null(val);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_SZ,
            wval.as_ptr() as *const u8,
            (wval.len() * 2) as u32,
        )
    };
    if rc != 0 {
        return Err(anyhow::anyhow!("RegSetValueExW sz {name} failed: {rc}"));
    }
    Ok(())
}

pub fn default_snapshot_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("data")
        .join("proxy_snapshot.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_js_override() {
        let js = generate_js_override(&ScriptOptions {
            socks5_port: 10800,
            route_direct: true,
            portal_gateway_ip: "172.16.1.1".into(),
            health_interval: 20,
        });
        assert!(js.contains(r#"name: "HydraMux""#));
        assert!(js.contains("port: 10800"));
        assert!(js.contains(r#""dialer-proxy": "HydraMux-Fallback""#));
        assert!(js.contains("IP-CIDR,172.16.1.1/32,DIRECT,no-resolve"));
    }
}
