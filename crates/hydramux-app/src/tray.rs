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
    MF_SEPARATOR, MF_STRING, SM_CXICON, SM_CXSMICON, SW_HIDE, SW_SHOW, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RETURNCMD, WM_SETICON, WM_USER,
};

pub const WM_TRAYICON: u32 = WM_USER + 1;
pub const WM_INIT_TRAY: u32 = WM_USER + 2;
pub const CMD_TOGGLE_VISIBILITY: u32 = 1001;
pub const CMD_TOGGLE_MUX: u32 = 1002;
pub const CMD_EXIT: u32 = 1003;

static APP_ICO: &[u8] = include_bytes!("../../../assets/app.ico");
static TRAY_ICO: &[u8] = include_bytes!("../../../assets/tray.ico");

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

pub unsafe fn show_tray_menu(hwnd: HWND, mux_running: bool) -> Option<u32> {
    let hmenu = CreatePopupMenu().ok()?;
    let visible = IsWindowVisible(hwnd).as_bool();

    let vis_label = if visible { "隐藏主窗口" } else { "显示 HydraMux 主界面" };
    let mux_label = if mux_running { "停止多网卡聚合" } else { "启动多网卡聚合" };

    let w_vis: Vec<u16> = vis_label.encode_utf16().chain(std::iter::once(0)).collect();
    let w_mux: Vec<u16> = mux_label.encode_utf16().chain(std::iter::once(0)).collect();
    let w_exit: Vec<u16> = "退出 HydraMux".encode_utf16().chain(std::iter::once(0)).collect();

    let _ = AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_VISIBILITY as usize, PCWSTR(w_vis.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_MUX as usize, PCWSTR(w_mux.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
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
    if cmd.as_bool() {
        Some(cmd.0 as u32)
    } else {
        None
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
