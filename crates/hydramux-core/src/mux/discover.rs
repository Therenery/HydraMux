use crate::domain::{AuthState, NICInfo, NICType};

#[cfg(windows)]
pub fn discover_ipv4_nics() -> Vec<NICInfo> {
    use std::ffi::CStr;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];

    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW {
        buf.resize(size as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
    }
    if rc != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        unsafe {
            let a = &*cur;
            // OperStatus == 1 (IfOperStatusUp), skip loopback (IfType == 24)
            if a.OperStatus == 1 && a.IfType != 24 {
                let if_index = a.Anonymous1.Anonymous.IfIndex;
                let alias = utf16_ptr_to_string(a.FriendlyName);
                let desc = utf16_ptr_to_string(a.Description);
                let name = if !a.AdapterName.is_null() {
                    CStr::from_ptr(a.AdapterName as *const i8)
                        .to_string_lossy()
                        .to_string()
                } else {
                    alias.clone()
                };

                let mac_len = (a.PhysicalAddressLength as usize).min(8);
                let mac = a.PhysicalAddress[..mac_len]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join("-");

                let mut ipv4 = None;
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = &*u;
                    let sa = ua.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                        if !ip.is_link_local() && !ip.is_loopback() {
                            ipv4 = Some(ip);
                            break;
                        }
                    }
                    u = ua.Next;
                }

                let mut gateway = None;
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    let ga = &*g;
                    let sa = ga.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        gateway = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr)).to_string());
                        break;
                    }
                    g = ga.Next;
                }

                if let Some(ip) = ipv4 {
                    let nic_type = classify_nic(&alias, &desc, a.IfType);
                    let is_virtual_tunnel = is_non_uplink_adapter(&alias, &desc);
                    out.push(NICInfo {
                        if_index,
                        name: alias.clone(),
                        alias: if alias.is_empty() { name.clone() } else { alias.clone() },
                        guid: Some(name),
                        nic_type,
                        mac,
                        ipv4: ip.to_string(),
                        gateway,
                        metric: a.Ipv4Metric,
                        enabled: !is_virtual_tunnel,
                        weight: 1,
                        auth_state: AuthState::Online,
                        account_id: None,
                    });
                }
            }
            cur = a.Next;
        }
    }
    out
}

#[cfg(windows)]
unsafe fn utf16_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
fn is_non_uplink_adapter(alias: &str, desc: &str) -> bool {
    let c = format!("{alias} {desc}").to_ascii_lowercase();
    c.contains("vmware")
        || c.contains("vmnet")
        || c.contains("virtualbox")
        || c.contains("tailscale")
        || c.contains("zerotier")
        || c.contains("wireguard")
        || c.contains("wintun")
        || c.contains("clash")
        || c.contains("mihomo")
        || c.contains("utun")
}

#[cfg(windows)]
fn classify_nic(alias: &str, desc: &str, if_type: u32) -> NICType {
    let combined = format!("{alias} {desc}").to_ascii_lowercase();
    if combined.contains("vethernet") || combined.contains("hyper-v") {
        NICType::HyperVFission
    } else if if_type == 71 || combined.contains("wi-fi") || combined.contains("wireless") || combined.contains("wlan") {
        NICType::Wifi
    } else if combined.contains("rndis") || combined.contains("ncm") || combined.contains("android") || combined.contains("iphone") {
        NICType::UsbTethering
    } else if if_type == 6 {
        NICType::PhysicalEthernet
    } else {
        NICType::Unknown
    }
}

#[cfg(not(windows))]
pub fn discover_ipv4_nics() -> Vec<NICInfo> {
    Vec::new()
}
