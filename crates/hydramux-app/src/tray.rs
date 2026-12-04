use std::path::PathBuf;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, SetLastError, HWND, LPARAM, POINT, WIN32_ERROR, WPARAM};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_SETVERSION, NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, GetSystemMetrics, IsWindowVisible,
    LoadIconW, LoadImageW, PostQuitMessage, SendMessageW, SetForegroundWindow, ShowWindow,
    TrackPopupMenu, HICON, ICON_BIG, ICON_SMALL, IDI_APPLICATION, IMAGE_ICON, LR_LOADFROMFILE,
    MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, SM_CXICON, SM_CXSMICON,
    SW_HIDE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WM_SETICON, WM_USER,
};

pub const WM_TRAYICON: u32 = WM_USER + 1;
pub const WM_INIT_TRAY: u32 = WM_USER + 2;
pub const CMD_TOGGLE_VISIBILITY: u32 = 1001;
pub const CMD_TOGGLE_MUX: u32 = 1002;
pub const CMD_EXIT: u32 = 1003;
pub const CMD_NIC_BASE: u32 = 2000;

static APP_ICO: &[u8] = include_bytes!("../../../assets/app.ico");
static TRAY_ICO: &[u8] = include_bytes!("../../../assets/tray.ico");

pub struct TrayMenuState {
    pub running: bool,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub nics: Vec<(u32, String, String, bool)>, // (if_index, alias, ipv4, enabled)
}

pub enum TrayAction {
    ToggleVisibility,
    ToggleMux,
    ToggleNic(u32),
    Exit,
}

fn format_rate(bps: u64) -> String {
    let mbps = (bps * 8) as f64 / 1_000_000.0;
    if mbps >= 1.0 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{} KB/s", bps / 1024)
    }
}

fn ensure_icon_file(name: &str, bytes: &[u8]) -> Option<PathBuf> {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("data");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(name);
    let _ = std::fs::write(&path, bytes);
    Some(path)
}

unsafe fn load_hicon_file(path: &PathBuf, size: i32) -> Option<HICON> {
    let wpath: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let h = LoadImageW(
        None,
        PCWSTR(wpath.as_ptr()),
        IMAGE_ICON,
        size,
        size,
        LR_LOADFROMFILE,
    )
    .ok()?;
    Some(HICON(h.0))
}

pub unsafe fn apply_window_icon(hwnd: HWND) {
    let Some(path) = ensure_icon_file("app.ico", APP_ICO) else {
        return;
    };
    let big_sz = GetSystemMetrics(SM_CXICON).max(32);
    let sm_sz = GetSystemMetrics(SM_CXSMICON).max(16);
    if let Some(big) = load_hicon_file(&path, big_sz) {
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            WPARAM(ICON_BIG as usize),
            LPARAM(big.0 as isize),
        );
    }
    if let Some(small) = load_hicon_file(&path, sm_sz) {
        let _ = SendMessageW(
            hwnd,
            WM_SETICON,
            WPARAM(ICON_SMALL as usize),
            LPARAM(small.0 as isize),
        );
    }
}

pub unsafe fn add_tray_icon(hwnd: HWND) {
    let sm_sz = GetSystemMetrics(SM_CXSMICON).max(16);
    let loaded = ensure_icon_file("tray.ico", TRAY_ICO).and_then(|p| load_hicon_file(&p, sm_sz));
    let hicon = loaded
        .or_else(|| LoadIconW(None, IDI_APPLICATION).ok())
        .unwrap_or_default();

    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
        uCallbackMessage: WM_TRAYICON,
        hIcon: hicon,
        ..Default::default()
    };
    nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;

    let tip: Vec<u16> = "HydraMux - 多线网络聚合".encode_utf16().collect();
    let n = tip.len().min(nid.szTip.len() - 1);
    nid.szTip[..n].copy_from_slice(&tip[..n]);

    SetLastError(WIN32_ERROR(0));
    let ok = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
    let err = GetLastError();
    if ok {
        let _ = Shell_NotifyIconW(NIM_SETVERSION, &nid);
    }

    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))) {
        let _ = std::fs::write(
            dir.join("tray.log"),
            format!("cbSize={} hicon={:?} nim_add={ok} err={err:?}\n", nid.cbSize, hicon.0),
        );
    }
}

pub unsafe fn remove_tray_icon(hwnd: HWND) {
    let nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    };
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn show_tray_menu(hwnd: HWND, st: &TrayMenuState) -> Option<TrayAction> {
    let hmenu = CreatePopupMenu().ok()?;
    let visible = IsWindowVisible(hwnd).as_bool();

    let status_text = if st.running {
        format!(
            "聚合运行中 · ↓ {}  ↑ {}",
            format_rate(st.rx_bps),
            format_rate(st.tx_bps)
        )
    } else {
        "HydraMux · 未启动聚合".to_string()
    };
    let w_status = to_wide(&status_text);
    let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, PCWSTR(w_status.as_ptr()));

    let mux_label = if st.running { "停止多网卡聚合" } else { "启动多网卡聚合" };
    let w_mux = to_wide(mux_label);
    let _ = AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_MUX as usize, PCWSTR(w_mux.as_ptr()));

    if !st.nics.is_empty() {
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
        for (i, (_idx, alias, ipv4, enabled)) in st.nics.iter().take(10).enumerate() {
            let label = format!("{alias} ({ipv4})");
            let w_nic = to_wide(&label);
            let flag = MF_STRING | if *enabled { MF_CHECKED } else { MF_UNCHECKED };
            let _ = AppendMenuW(hmenu, flag, (CMD_NIC_BASE as usize) + i, PCWSTR(w_nic.as_ptr()));
        }
    }

    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let vis_label = if visible { "隐藏主窗口" } else { "显示 HydraMux 主界面" };
    let w_vis = to_wide(vis_label);
    let w_exit = to_wide("退出 HydraMux");
    let _ = AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_VISIBILITY as usize, PCWSTR(w_vis.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, CMD_EXIT as usize, PCWSTR(w_exit.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        hmenu,
        TPM_RETURNCMD | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(hmenu);
    if !cmd.as_bool() {
        return None;
    }
    let id = cmd.0 as u32;
    match id {
        CMD_TOGGLE_VISIBILITY => Some(TrayAction::ToggleVisibility),
        CMD_TOGGLE_MUX => Some(TrayAction::ToggleMux),
        CMD_EXIT => Some(TrayAction::Exit),
        n if n >= CMD_NIC_BASE => {
            let idx = (n - CMD_NIC_BASE) as usize;
            st.nics.get(idx).map(|(if_idx, _, _, _)| TrayAction::ToggleNic(*if_idx))
        }
        _ => None,
    }
}

pub unsafe fn toggle_window_visibility(hwnd: HWND) {
    if IsWindowVisible(hwnd).as_bool() {
        hide_window(hwnd);
    } else {
        show_window(hwnd);
    }
}

pub unsafe fn show_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_SHOW);
    let _ = SetForegroundWindow(hwnd);
}

pub unsafe fn hide_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_HIDE);
}

pub unsafe fn quit_app(hwnd: HWND) {
    remove_tray_icon(hwnd);
    PostQuitMessage(0);
}
