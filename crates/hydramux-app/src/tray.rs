use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, POINT};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, DestroyMenu, GetCursorPos,
    LookupIconIdFromDirectoryEx, SendMessageW, SetForegroundWindow, ShowWindow, TrackPopupMenu,
    HICON, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR, MF_SEPARATOR, MF_STRING, SW_HIDE, SW_SHOW,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, WM_SETICON, WM_USER,
};

pub const WM_TRAYICON: u32 = WM_USER + 1;
pub const CMD_SHOW: u32 = 1001;
pub const CMD_HIDE: u32 = 1002;
pub const CMD_EXIT: u32 = 1003;

static APP_ICO: &[u8] = include_bytes!("../../../assets/app.ico");
static TRAY_ICO: &[u8] = include_bytes!("../../../assets/tray.ico");

unsafe fn load_hicon_from_ico(ico_bytes: &[u8], desired_size: i32) -> Option<HICON> {
    let offset = LookupIconIdFromDirectoryEx(ico_bytes.as_ptr(), true, desired_size, desired_size, LR_DEFAULTCOLOR);
    if offset <= 0 || (offset as usize) >= ico_bytes.len() {
        return None;
    }
    CreateIconFromResourceEx(
        &ico_bytes[offset as usize..],
        true,
        0x00030000,
        desired_size,
        desired_size,
        LR_DEFAULTCOLOR,
    )
    .ok()
}

pub unsafe fn apply_window_icon(hwnd: HWND) {
    if let Some(big) = load_hicon_from_ico(APP_ICO, 48) {
        let _ = SendMessageW(hwnd, WM_SETICON, windows::Win32::Foundation::WPARAM(ICON_BIG as usize), windows::Win32::Foundation::LPARAM(big.0 as isize));
    }
    if let Some(small) = load_hicon_from_ico(APP_ICO, 16) {
        let _ = SendMessageW(hwnd, WM_SETICON, windows::Win32::Foundation::WPARAM(ICON_SMALL as usize), windows::Win32::Foundation::LPARAM(small.0 as isize));
    }
}

pub unsafe fn add_tray_icon(hwnd: HWND) {
    let hicon = load_hicon_from_ico(TRAY_ICO, 32).unwrap_or_default();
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
    let _ = Shell_NotifyIconW(NIM_ADD, &nid);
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
}
