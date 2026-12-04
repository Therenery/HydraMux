use anyhow::{anyhow, Result};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uchar, c_void};
use std::path::Path;
use std::sync::Mutex;

#[repr(C)]
pub struct PcapPkthdr {
    pub ts_sec: i32,
    pub ts_usec: i32,
    pub caplen: u32,
    pub len: u32,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *mut c_void,
}

type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type FnCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
type FnSetInt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnActivate = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnCompile = unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type FnSetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FnFreeCode = unsafe extern "C" fn(*mut BpfProgram);
type FnNextEx = unsafe extern "C" fn(*mut c_void, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
type FnSendPacket = unsafe extern "C" fn(*mut c_void, *const c_uchar, c_int) -> c_int;
type FnClose = unsafe extern "C" fn(*mut c_void);

pub struct WpcapLib {
    find_all_devs: FnFindAllDevs,
    free_all_devs: FnFreeAllDevs,
    create: FnCreate,
    set_snaplen: FnSetInt,
    set_promisc: FnSetInt,
    set_immediate_mode: FnSetInt,
    set_buffer_size: FnSetInt,
    set_timeout: FnSetInt,
    activate: FnActivate,
    compile: FnCompile,
    setfilter: FnSetFilter,
    freecode: FnFreeCode,
    next_ex: FnNextEx,
    send_packet: FnSendPacket,
    close: FnClose,
}

#[cfg(windows)]
impl WpcapLib {
    pub fn load() -> Result<Self> {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let dll_path = r"C:\Windows\System32\Npcap\wpcap.dll";
        let sys_path = r"C:\Windows\System32\drivers\npcap.sys";
        if !Path::new(dll_path).exists() || !Path::new(sys_path).exists() {
            return Err(anyhow!(
                "未检测到 Npcap 驱动（wpcap.dll 或 npcap.sys 缺失），请前往 https://npcap.com 安装后重试"
            ));
        }

        let path: Vec<u16> = dll_path.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if h.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(anyhow!("加载 wpcap.dll 失败: {err}"));
        }

        unsafe {
            let sym = |name: &[u8]| -> Result<*const c_void> {
                let p = GetProcAddress(h, name.as_ptr());
                p.map(|f| f as *const c_void)
                    .ok_or_else(|| anyhow!("wpcap.dll missing symbol {:?}", CStr::from_bytes_with_nul(name)))
            };

            Ok(Self {
                find_all_devs: std::mem::transmute(sym(b"pcap_findalldevs\0")?),
                free_all_devs: std::mem::transmute(sym(b"pcap_freealldevs\0")?),
                create: std::mem::transmute(sym(b"pcap_create\0")?),
                set_snaplen: std::mem::transmute(sym(b"pcap_set_snaplen\0")?),
                set_promisc: std::mem::transmute(sym(b"pcap_set_promisc\0")?),
                set_immediate_mode: std::mem::transmute(sym(b"pcap_set_immediate_mode\0")?),
                set_buffer_size: std::mem::transmute(sym(b"pcap_set_buffer_size\0")?),
                set_timeout: std::mem::transmute(sym(b"pcap_set_timeout\0")?),
                activate: std::mem::transmute(sym(b"pcap_activate\0")?),
                compile: std::mem::transmute(sym(b"pcap_compile\0")?),
                setfilter: std::mem::transmute(sym(b"pcap_setfilter\0")?),
                freecode: std::mem::transmute(sym(b"pcap_freecode\0")?),
                next_ex: std::mem::transmute(sym(b"pcap_next_ex\0")?),
                send_packet: std::mem::transmute(sym(b"pcap_sendpacket\0")?),
                close: std::mem::transmute(sym(b"pcap_close\0")?),
            })
        }
    }
}

#[cfg(not(windows))]
impl WpcapLib {
    pub fn load() -> Result<Self> {
        Err(anyhow!("Npcap is only supported on Windows"))
    }
}

pub fn is_npcap_installed() -> bool {
    Path::new(r"C:\Windows\System32\Npcap\wpcap.dll").exists()
        && Path::new(r"C:\Windows\System32\drivers\npcap.sys").exists()
        && WpcapLib::load().is_ok()
}

pub fn list_npcap_devices() -> Result<Vec<(String, String)>> {
    let lib = WpcapLib::load()?;
    let mut alldevs: *mut PcapIf = std::ptr::null_mut();
    let mut errbuf = [0 as c_char; 256];
    let rc = unsafe { (lib.find_all_devs)(&mut alldevs, errbuf.as_mut_ptr()) };
    if rc != 0 {
        let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().to_string();
        return Err(anyhow!("pcap_findalldevs failed: {msg}"));
    }

    let mut out = Vec::new();
    let mut cur = alldevs;
    while !cur.is_null() {
        unsafe {
            let dev = &*cur;
            let name = if dev.name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(dev.name).to_string_lossy().to_string()
            };
            let desc = if dev.description.is_null() {
                String::new()
            } else {
                CStr::from_ptr(dev.description).to_string_lossy().to_string()
            };
            out.push((name, desc));
            cur = dev.next;
        }
    }
    unsafe { (lib.free_all_devs)(alldevs) };
    Ok(out)
}

pub struct PcapHandle {
    lib: WpcapLib,
    handle: *mut c_void,
    tx_lock: Mutex<()>,
}

unsafe impl Send for PcapHandle {}
unsafe impl Sync for PcapHandle {}

impl PcapHandle {
    /// Opens an Npcap handle with snaplen=65535, configurable promiscuous mode, immediate_mode=true, buffer_size=8MB.
    pub fn open(device_name: &str) -> Result<Self> {
        Self::open_with_promisc(device_name, true)
    }

    pub fn open_with_promisc(device_name: &str, promisc: bool) -> Result<Self> {
        let lib = WpcapLib::load()?;
        let c_dev = CString::new(device_name)?;
        let mut errbuf = [0 as c_char; 256];
        let handle = unsafe { (lib.create)(c_dev.as_ptr(), errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().to_string();
            return Err(anyhow!("pcap_create({device_name}) failed: {msg}"));
        }

        unsafe {
            (lib.set_snaplen)(handle, 65535);
            (lib.set_promisc)(handle, if promisc { 1 } else { 0 });
            (lib.set_immediate_mode)(handle, 1);
            (lib.set_buffer_size)(handle, 8 * 1024 * 1024); // 8MB kernel ring buffer
            (lib.set_timeout)(handle, 1);
            let act_rc = (lib.activate)(handle);
            if act_rc < 0 {
                (lib.close)(handle);
                return Err(anyhow!("pcap_activate failed (rc={act_rc})"));
            }
        }

        Ok(Self {
            lib,
            handle,
            tx_lock: Mutex::new(()),
        })
    }

    /// Compiles and applies a dynamic BPF filter for the active virtual MAC list + broadcast.
    pub fn set_bpf_filter(&self, macs: &[[u8; 6]]) -> Result<()> {
        let expr = build_bpf_expression(macs);
        self.set_bpf_filter_expr(&expr)
    }

    pub fn set_bpf_filter_expr(&self, expr: &str) -> Result<()> {
        let c_expr = CString::new(expr)?;
        let mut prog = BpfProgram {
            bf_len: 0,
            bf_insns: std::ptr::null_mut(),
        };
        let _g = self.tx_lock.lock().unwrap();
        unsafe {
            if (self.lib.compile)(self.handle, &mut prog, c_expr.as_ptr(), 1, 0xFFFF_FFFF) < 0 {
                return Err(anyhow!("pcap_compile failed for BPF filter: {expr}"));
            }
            let rc = (self.lib.setfilter)(self.handle, &mut prog);
            (self.lib.freecode)(&mut prog);
            if rc < 0 {
                return Err(anyhow!("pcap_setfilter failed"));
            }
        }
        Ok(())
    }

    pub fn send_frame(&self, frame: &[u8]) -> Result<()> {
        let _g = self.tx_lock.lock().unwrap();
        let rc = unsafe { (self.lib.send_packet)(self.handle, frame.as_ptr(), frame.len() as c_int) };
        if rc != 0 {
            return Err(anyhow!("pcap_sendpacket failed (rc={rc})"));
        }
        Ok(())
    }

    pub fn next_frame(&self) -> Option<Vec<u8>> {
        let mut hdr: *mut PcapPkthdr = std::ptr::null_mut();
        let mut data: *const c_uchar = std::ptr::null();
        let rc = unsafe { (self.lib.next_ex)(self.handle, &mut hdr, &mut data) };
        if rc == 1 && !hdr.is_null() && !data.is_null() {
            let caplen = unsafe { (*hdr).caplen as usize };
            if caplen > 1514 {
                tracing::warn!(
                    "received oversized Ethernet frame ({caplen} bytes, possible RSC/LRO offload)"
                );
            }
            let slice = unsafe { std::slice::from_raw_parts(data, caplen) };
            return Some(slice.to_vec());
        }
        None
    }
}

impl Drop for PcapHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.lib.close)(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}

pub fn build_bpf_expression(macs: &[[u8; 6]]) -> String {
    let mut parts: Vec<String> = macs
        .iter()
        .map(|m| {
            format!(
                "ether dst {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        })
        .collect();
    parts.push("ether broadcast".to_string());
    parts.join(" or ")
}
