use std::path::PathBuf;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, LoadImageW, PostMessageW, PostQuitMessage, SendMessageW,
    SetForegroundWindow, ShowWindow, HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_LOADFROMFILE,
    SM_CXICON, SM_CXSMICON, SW_HIDE, SW_SHOW, WM_SETICON, WM_USER,
};

pub const WM_TRAY_SHOW: u32 = WM_USER + 10;
pub const WM_TRAY_HIDE: u32 = WM_USER + 11;
pub const WM_TRAY_EXIT: u32 = WM_USER + 12;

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

pub fn create_tray(hwnd: HWND) -> Option<TrayIcon> {
    let icon_path = ensure_icon_file("tray.ico", TRAY_ICO)?;
    let icon = Icon::from_path(&icon_path, Some((32, 32))).ok()?;

    let item_show = MenuItem::with_id("show", "显示 HydraMux 主界面", true, None);
    let item_hide = MenuItem::with_id("hide", "隐藏到系统托盘", true, None);
    let item_exit = MenuItem::with_id("exit", "退出 HydraMux", true, None);

    let menu = Menu::new();
    let _ = menu.append(&item_show);
    let _ = menu.append(&item_hide);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_exit);

    let hwnd_raw = hwnd.0 as isize;
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        let h = HWND(hwnd_raw as *mut _);
        match ev {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => unsafe {
                let _ = PostMessageW(h, WM_TRAY_SHOW, WPARAM(0), LPARAM(0));
            },
            _ => {}
        }
    }));

    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        let h = HWND(hwnd_raw as *mut _);
        unsafe {
            match ev.id().0.as_str() {
                "show" => {
                    let _ = PostMessageW(h, WM_TRAY_SHOW, WPARAM(0), LPARAM(0));
                }
                "hide" => {
                    let _ = PostMessageW(h, WM_TRAY_HIDE, WPARAM(0), LPARAM(0));
                }
                "exit" => {
                    let _ = PostMessageW(h, WM_TRAY_EXIT, WPARAM(0), LPARAM(0));
                }
                _ => {}
            }
        }
    }));

    let built_res = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("HydraMux - 多线网络聚合")
        .with_icon(icon)
        .build();

    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))) {
        let msg = match &built_res {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("err={e:?}"),
        };
        let _ = std::fs::write(dir.join("tray.log"), format!("tray-icon res={msg}\n"));
    }
    built_res.ok()
}

pub unsafe fn show_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_SHOW);
    let _ = SetForegroundWindow(hwnd);
}

pub unsafe fn hide_window(hwnd: HWND) {
    let _ = ShowWindow(hwnd, SW_HIDE);
}

pub unsafe fn quit_app() {
    PostQuitMessage(0);
}
