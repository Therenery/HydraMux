use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIIF_INFO, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, GetSystemMetrics, LoadIconW,
    LoadImageW, SendMessageW, SetForegroundWindow, ShowWindow, TrackPopupMenu, HICON, ICON_BIG,
    ICON_SMALL, IDI_APPLICATION, IMAGE_ICON, LR_LOADFROMFILE, MF_SEPARATOR, MF_STRING, SM_CXICON,
    SM_CXSMICON, SW_HIDE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WM_SETICON,
    WM_USER,
};

pub const WM_TRAYICON: u32 = WM_USER + 1;
pub const CMD_SHOW: u32 = 1001;
pub const CMD_HIDE: u32 = 1002;
pub const CMD_EXIT: u32 = 1003;

static APP_ICO: &[u8] = include_bytes!("../../../assets/app.ico");
static TRAY_ICO: &[u8] = include_bytes!("../../../assets/tray.ico");
static NOTIFIED_TRAY: AtomicBool = AtomicBool::new(false);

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
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAYICON,
        hIcon: hicon,
        ..Default::default()
    };
    let tip: Vec<u16> = "HydraMux - 多线网络聚合".encode_utf16().collect();
    let n = tip.len().min(nid.szTip.len() - 1);
    nid.szTip[..n].copy_from_slice(&tip[..n]);
    let ok = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))) {
        let _ = std::fs::write(
            dir.join("tray.log"),
            format!("sm_sz={sm_sz} loaded_ico={} hicon={:?} nim_add={ok}\n", loaded.is_some(), hicon.0),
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

pub unsafe fn show_tray_menu(hwnd: HWND) -> Option<u32> {
    let hmenu = CreatePopupMenu().ok()?;
    let w_show: Vec<u16> = "显示 HydraMux 主界面".encode_utf16().chain(std::iter::once(0)).collect();
    let w_hide: Vec<u16> = "隐藏到系统托盘".encode_utf16().chain(std::iter::once(0)).collect();
    let w_exit: Vec<u16> = "退出 HydraMux".encode_utf16().chain(std::iter::once(0)).collect();

    let _ = AppendMenuW(hmenu, MF_STRING, CMD_SHOW as usize, PCWSTR(w_show.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, CMD_HIDE as usize, PCWSTR(w_hide.as_ptr()));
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

pub unsafe fn show_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_SHOW);
    let _ = SetForegroundWindow(hwnd);
}

pub unsafe fn hide_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_HIDE);
    if !NOTIFIED_TRAY.swap(true, Ordering::Relaxed) {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_INFO,
            dwInfoFlags: NIIF_INFO,
            ..Default::default()
        };
        let title: Vec<u16> = "HydraMux 已最小化到托盘".encode_utf16().collect();
        let body: Vec<u16> = "点击系统托盘图标可恢复主界面，右键可退出。".encode_utf16().collect();
        let tn = title.len().min(nid.szInfoTitle.len() - 1);
        nid.szInfoTitle[..tn].copy_from_slice(&title[..tn]);
        let bn = body.len().min(nid.szInfo.len() - 1);
        nid.szInfo[..bn].copy_from_slice(&body[..bn]);
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}
