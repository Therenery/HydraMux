#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod tray;

use hydramux_core::clash::{
    default_snapshot_path, detect_conflicts, generate_js_override, generate_yaml_snippet,
    ClashScripts, ConflictReport, ScriptOptions, SystemProxyManager,
};
use hydramux_core::domain::{
    FissionStepEvent, HyperVFissionRequest, MuxConfig, NICInfo, PortalCredential,
};
use hydramux_core::hyperv;
use hydramux_core::mux::discover::discover_ipv4_nics;
use hydramux_core::mux::{CompositeDialer, Engine, RunningEngine, WindowsDialer};
use hydramux_core::npcap::NpcapManager;
use hydramux_core::portal::account_pool::AccountPool;
use hydramux_core::portal::dpapi;
use hydramux_core::portal::srun::SRunAuthenticator;
use hydramux_core::privilege::{PipeClient, RpcRequest};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use webview2_com::Microsoft::Web::WebView2::Win32::{
    CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2Controller, ICoreWebView2Environment,
};
use webview2_com::{
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{GetStockObject, BLACK_BRUSH, HBRUSH};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, FindWindowW, GetClientRect, GetMessageW,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowPos,
    ShowWindow, TranslateMessage, CW_USEDEFAULT, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_OK,
    MB_YESNO, MSG, SWP_NOMOVE, SWP_NOZORDER, SW_SHOW, WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_RBUTTONUP, WM_SIZE, WNDCLASSW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

#[derive(RustEmbed)]
#[folder = "../../frontend/dist"]
struct FrontendAssets;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetrySnapshot {
    running: bool,
    fissioning: bool,
    mode: String,
    total_rx_bps: u64,
    total_tx_bps: u64,
    total_active_conn: i64,
    nics: Vec<NICTelemetryRow>,
    conflicts: ConflictReport,
    fission_logs: Vec<FissionStepEvent>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NICTelemetryRow {
    #[serde(flatten)]
    info: NICInfo,
    active_conns: i64,
    rx_bps: u64,
    tx_bps: u64,
    latency_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct AppSettings {
    mode: String,
    route_direct: bool,
    portal_gateway_ip: String,
    fission_count: usize,
    allow_unlock: bool,
    selected_adapter: String,
}

struct AppState {
    engine: Arc<Engine>,
    npcap: Arc<NpcapManager>,
    accounts: AccountPool,
    auth: SRunAuthenticator,
    proxy_mgr: SystemProxyManager,
    pipe: PipeClient,
    cred_path: PathBuf,
    snap_path: PathBuf,
    settings_path: PathBuf,
    fissioning: std::sync::atomic::AtomicBool,
    runtime: Mutex<RuntimeState>,
}

struct RuntimeState {
    running_engine: Option<RunningEngine>,
    mode: String,
    prev_rx: HashMap<u32, u64>,
    prev_tx: HashMap<u32, u64>,
    last_rx_bps: u64,
    last_tx_bps: u64,
    last_sample: Instant,
    last_nic_sync: Instant,
    last_conflict_check: Instant,
    cached_conflicts: ConflictReport,
    fission_logs: Vec<FissionStepEvent>,
}

impl AppState {
    fn new() -> Self {
        let base = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("data");
        let _ = std::fs::create_dir_all(&base);

        let npcap = Arc::new(NpcapManager::new());
        let dialer = Arc::new(CompositeDialer {
            win: WindowsDialer::default(),
            npcap: Arc::clone(&npcap),
        });
        let engine = Arc::new(Engine::new(MuxConfig::default(), Some(dialer)));
        for nic in discover_ipv4_nics() {
            engine.pool.upsert(nic);
        }

        let accounts = AccountPool::new();
        let cred_path = base.join("credentials.dpapi");
        if let Ok(creds) = dpapi::load_encrypted_credentials(&cred_path) {
            if !creds.is_empty() {
                accounts.set_accounts(creds);
            }
        }
        let settings_path = base.join("settings.json");
        let saved_mode = std::fs::read(&settings_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AppSettings>(&b).ok())
            .map(|s| s.mode)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "clash".into());

        Self {
            engine,
            npcap,
            accounts,
            auth: SRunAuthenticator::default(),
            proxy_mgr: SystemProxyManager::new(default_snapshot_path()),
            pipe: PipeClient::default(),
            cred_path,
            snap_path: base.join("fission_snapshot.json"),
            settings_path,
            fissioning: std::sync::atomic::AtomicBool::new(false),
            runtime: Mutex::new(RuntimeState {
                running_engine: None,
                mode: saved_mode,
                prev_rx: HashMap::new(),
                prev_tx: HashMap::new(),
                last_rx_bps: 0,
                last_tx_bps: 0,
                last_sample: Instant::now(),
                last_nic_sync: Instant::now(),
                last_conflict_check: Instant::now() - std::time::Duration::from_secs(30),
                cached_conflicts: ConflictReport::default(),
                fission_logs: Vec::new(),
            }),
        }
    }
}

thread_local! {
    static WEBVIEW_CTRL: RefCell<Option<ICoreWebView2Controller>> = const { RefCell::new(None) };
}

static TRAY_STATE: std::sync::OnceLock<(Arc<AppState>, Arc<tokio::runtime::Runtime>)> =
    std::sync::OnceLock::new();

fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

fn prompt_admin_relaunch() -> bool {
    let msg: Vec<u16> = "HydraMux 需要管理员权限以启用 Npcap 二层网卡裂变与多卡底层调度。\n\n是否立即以管理员身份重新启动？"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let title: Vec<u16> = "HydraMux 权限提示".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let res = MessageBoxW(
            None,
            PCWSTR(msg.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONINFORMATION,
        );
        if res == IDYES {
            if let Ok(exe) = std::env::current_exe() {
                let wexe: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
                let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
                let _ = ShellExecuteW(
                    None,
                    PCWSTR(verb.as_ptr()),
                    PCWSTR(wexe.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_SHOW,
                );
            }
            return true;
        }
    }
    false
}

fn show_error_box(hwnd: HWND, msg: &str) {
    let wmsg: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let wtitle: Vec<u16> = "HydraMux WebView2 错误".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(hwnd, PCWSTR(wmsg.as_ptr()), PCWSTR(wtitle.as_ptr()), MB_OK | MB_ICONERROR);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_SIZE => {
            let mut rect = RECT::default();
            let _ = GetClientRect(hwnd, &mut rect);
            WEBVIEW_CTRL.with(|c| {
                if let Some(ctrl) = c.borrow().as_ref() {
                    let _ = ctrl.SetBounds(rect);
                }
            });
            LRESULT(0)
        }
        tray::WM_INIT_TRAY => {
            tray::add_tray_icon(hwnd);
            LRESULT(0)
        }
        tray::WM_TRAYICON => {
            let ev = (lparam.0 & 0xFFFF) as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                tray::show_window(hwnd);
            } else if ev == WM_RBUTTONUP {
                let menu_state = if let Some((st, _)) = TRAY_STATE.get() {
                    let rt_lock = st.runtime.lock().unwrap();
                    let stats = st.engine.pool.snapshot_stats();
                    let mut nics = Vec::new();
                    for s in stats {
                        if let Some(info) = st.engine.pool.get(s.if_index) {
                            nics.push((info.if_index, info.alias, info.ipv4, info.enabled));
                        }
                    }
                    tray::TrayMenuState {
                        running: rt_lock.running_engine.is_some(),
                        rx_bps: rt_lock.last_rx_bps,
                        tx_bps: rt_lock.last_tx_bps,
                        nics,
                    }
                } else {
                    tray::TrayMenuState {
                        running: false,
                        rx_bps: 0,
                        tx_bps: 0,
                        nics: Vec::new(),
                    }
                };
                if let Some(action) = tray::show_tray_menu(hwnd, &menu_state) {
                    match action {
                        tray::TrayAction::ToggleVisibility => tray::toggle_window_visibility(hwnd),
                        tray::TrayAction::ToggleMux => {
                            if let Some((st, rt)) = TRAY_STATE.get() {
                                let running = st.runtime.lock().unwrap().running_engine.is_some();
                                if running {
                                    let mut lock = st.runtime.lock().unwrap();
                                    if let Some(re) = lock.running_engine.take() {
                                        re.stop();
                                    }
                                    if lock.mode == "standalone" {
                                        let _ = st.proxy_mgr.restore();
                                    }
                                } else {
                                    let st_cl = Arc::clone(st);
                                    rt.spawn(async move {
                                        if let Ok(re) = st_cl.engine.start().await {
                                            st_cl.runtime.lock().unwrap().running_engine = Some(re);
                                        }
                                    });
                                }
                            }
                        }
                        tray::TrayAction::ToggleNic(if_idx) => {
                            if let Some((st, _)) = TRAY_STATE.get() {
                                if let Some(mut nic) = st.engine.pool.get(if_idx) {
                                    nic.enabled = !nic.enabled;
                                    st.engine.pool.upsert(nic);
                                }
                            }
                        }
                        tray::TrayAction::Exit => tray::quit_app(hwnd),
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            tray::hide_window(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            tray::remove_tray_icon(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() -> anyhow::Result<()> {
    unsafe {
        if let Ok(existing) = FindWindowW(w!("HydraMuxWindowClass"), PCWSTR::null()) {
            if !existing.0.is_null() {
                let _ = ShowWindow(existing, SW_SHOW);
                let _ = SetForegroundWindow(existing);
                return Ok(());
            }
        }
    }
    if !is_elevated() && prompt_admin_relaunch() {
        return Ok(());
    }
    let state = Arc::new(AppState::new());
    let rt = Arc::new(tokio::runtime::Runtime::new()?);
    let _ = TRAY_STATE.set((Arc::clone(&state), Arc::clone(&rt)));

    let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
    let srv_state = Arc::clone(&state);
    let rt_bg = Arc::clone(&rt);
    std::thread::spawn(move || {
        rt_bg.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local port");
            let port = listener.local_addr().unwrap().port();
            let _ = port_tx.send(port);

            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let st = Arc::clone(&srv_state);
                    tokio::spawn(async move {
                        let _ = handle_http(stream, st).await;
                    });
                }
            }
        });
    });

    let port = port_rx.recv()?;
    let url = format!("http://127.0.0.1:{port}");

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let hinstance = GetModuleHandleW(None)?;
        let class_name = w!("HydraMuxWindowClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            w!("HydraMux - 多线网络聚合与虚拟接口编排助手"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1260,
            840,
            None,
            None,
            hinstance,
            None,
        )?;
        let dpi = GetDpiForWindow(hwnd).max(96) as i32;
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            1260 * dpi / 96,
            840 * dpi / 96,
            SWP_NOMOVE | SWP_NOZORDER,
        );
        tray::apply_window_icon(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = PostMessageW(hwnd, tray::WM_INIT_TRAY, WPARAM(0), LPARAM(0));

        let url_wide: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let url_rc = Rc::new(url_wide);

        let env_handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
            move |res, env: Option<ICoreWebView2Environment>| {
                if let Err(e) = &res {
                    show_error_box(hwnd, &format!("WebView2 环境初始化失败: {e:?}"));
                }
                res?;
                let env = env.expect("webview2 environment");
                let url_inner = Rc::clone(&url_rc);
                let ctrl_handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
                    move |res, ctrl: Option<ICoreWebView2Controller>| {
                        if let Err(e) = &res {
                            show_error_box(hwnd, &format!("WebView2 控制器创建失败: {e:?}"));
                        }
                        res?;
                        if let Some(ctrl) = ctrl {
                            let mut rect = RECT::default();
                            let _ = GetClientRect(hwnd, &mut rect);
                            let _ = ctrl.SetBounds(rect);
                            let _ = ctrl.SetIsVisible(true);
                            if let Ok(wv) = ctrl.CoreWebView2() {
                                if let Err(e) = wv.Navigate(PCWSTR(url_inner.as_ptr())) {
                                    show_error_box(hwnd, &format!("WebView2 导航失败: {e:?}"));
                                }
                            }
                            WEBVIEW_CTRL.with(|c| {
                                *c.borrow_mut() = Some(ctrl);
                            });
                        }
                        Ok(())
                    },
                ));
                if let Err(e) = env.CreateCoreWebView2Controller(hwnd, &ctrl_handler) {
                    show_error_box(hwnd, &format!("CreateCoreWebView2Controller 失败: {e:?}"));
                }
                Ok(())
            },
        ));

        let wv_dir = PathBuf::from(r"F:\__AI__\tmp\HydraMuxWebView2");
        let _ = std::fs::create_dir_all(&wv_dir);
        let user_data: Vec<u16> = wv_dir
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let env_call = CreateCoreWebView2EnvironmentWithOptions(
            PCWSTR::null(),
            PCWSTR(user_data.as_ptr()),
            None,
            &env_handler,
        );
        if let Err(e) = env_call {
            show_error_box(hwnd, &format!("WebView2 启动失败: {e:?}"));
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    cleanup_and_exit(&state);
}

fn ensure_helper_elevated() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let helper = dir.join("hydramux-helper.exe");
            if helper.exists() {
                let _ = std::process::Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        &format!("Start-Process -FilePath '{}' -Verb RunAs -WindowStyle Hidden", helper.to_string_lossy()),
                    ])
                    .spawn();
            }
        }
    }
}

fn cleanup_and_exit(state: &Arc<AppState>) -> ! {
    let mut rt = state.runtime.lock().unwrap();
    if let Some(re) = rt.running_engine.take() {
        re.stop();
    }
    if rt.mode == "standalone" {
        let _ = state.proxy_mgr.restore();
    }
    std::process::exit(0);
}

async fn handle_http(stream: TcpStream, st: Arc<AppState>) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or("/").to_string();

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_len.min(1024 * 1024)];
    if !body.is_empty() {
        reader.read_exact(&mut body).await?;
    }
    let mut stream = reader.into_inner();

    let (status, content_type, resp_body) = route_request(&st, &method, &path, &body).await;
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&resp_body).await?;
    Ok(())
}

#[derive(Deserialize)]
struct StartMuxReq {
    mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NICConfigReq {
    if_index: u32,
    enabled: bool,
    weight: u32,
}

#[derive(Serialize)]
struct HyperVCheckResp {
    supported: bool,
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FissionReq {
    adapter_name: String,
    count: usize,
    allow_unlock: bool,
}

async fn route_request(
    st: &Arc<AppState>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (&'static str, String, Vec<u8>) {
    match (method, path) {
        ("GET", "/api/telemetry") => {
            let snap = build_telemetry(st);
            json_ok(&snap)
        }
        ("POST", "/api/nics/refresh") => {
            sync_physical_nics(st);
            let snap = build_telemetry(st);
            json_ok(&snap)
        }
        ("POST", "/api/mux/start") => {
            let req: StartMuxReq = serde_json::from_slice(body).unwrap_or(StartMuxReq { mode: None });
            let mode = req.mode.unwrap_or_else(|| "clash".into());
            if st.runtime.lock().unwrap().running_engine.is_some() {
                return ("200 OK", "application/json".into(), b"{}".to_vec());
            }
            if mode == "standalone" {
                let rep = detect_conflicts();
                if rep.has_conflict {
                    return (
                        "409 Conflict",
                        "text/plain; charset=utf-8".into(),
                        format!("检测到冲突代理或 TUN 接口 {:?}，请改用 Clash 联动模式", rep.processes).into_bytes(),
                    );
                }
                if let Err(e) = st.proxy_mgr.backup_and_enable("127.0.0.1:10801", "") {
                    return ("500 Internal Server Error", "text/plain".into(), e.to_string().into_bytes());
                }
            }
            match st.engine.start().await {
                Ok(re) => {
                    let mut rt = st.runtime.lock().unwrap();
                    rt.running_engine = Some(re);
                    rt.mode = mode;
                    ("200 OK", "application/json".into(), b"{}".to_vec())
                }
                Err(e) => ("500 Internal Server Error", "text/plain".into(), e.to_string().into_bytes()),
            }
        }
        ("POST", "/api/mux/stop") => {
            let mut rt = st.runtime.lock().unwrap();
            if let Some(re) = rt.running_engine.take() {
                re.stop();
            }
            if rt.mode == "standalone" {
                let _ = st.proxy_mgr.restore();
            }
            ("200 OK", "application/json".into(), b"{}".to_vec())
        }
        ("POST", "/api/app/quit") => {
            let st_quit = Arc::clone(st);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(120));
                cleanup_and_exit(&st_quit);
            });
            ("200 OK", "application/json".into(), b"{}".to_vec())
        }
        ("POST", "/api/nic/config") => {
            if let Ok(req) = serde_json::from_slice::<NICConfigReq>(body) {
                if let Some(mut nic) = st.engine.pool.get(req.if_index) {
                    nic.enabled = req.enabled;
                    nic.weight = req.weight.max(1);
                    st.engine.pool.upsert(nic);
                }
            }
            ("200 OK", "application/json".into(), b"{}".to_vec())
        }
        ("GET", "/api/hyperv/check") => {
            if NpcapManager::is_available() {
                json_ok(&HyperVCheckResp {
                    supported: true,
                    message: "Npcap + smoltcp 无 Hyper-V 裂变引擎已就绪（无需重启，全版本 Windows 通用）".into(),
                })
            } else {
                let (hv_ok, hv_msg) = hyperv::check_environment();
                if hv_ok {
                    json_ok(&HyperVCheckResp {
                        supported: true,
                        message: hv_msg,
                    })
                } else {
                    json_ok(&HyperVCheckResp {
                        supported: false,
                        message: "未检测到 Npcap 驱动（推荐安装 https://npcap.com ，装完即用无需重启，无需开 Hyper-V）".into(),
                    })
                }
            }
        }
        ("POST", "/api/hyperv/fission") => match serde_json::from_slice::<FissionReq>(body) {
            Ok(req) => {
                use std::sync::atomic::Ordering;
                if st
                    .fissioning
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    return ("409 Conflict", "text/plain; charset=utf-8".into(), "虚拟网卡裂变正在进行中，请勿重复点击".as_bytes().to_vec());
                }
                struct FissionGuard<'a>(&'a std::sync::atomic::AtomicBool);
                impl Drop for FissionGuard<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _guard = FissionGuard(&st.fissioning);

                st.runtime.lock().unwrap().fission_logs.clear();
                if NpcapManager::is_available() {
                    for s in st.engine.pool.snapshot_stats() {
                        if s.if_index >= hydramux_core::npcap::NPCAP_VIRTUAL_IF_BASE {
                            st.engine.pool.remove(s.if_index);
                        }
                    }
                    let matched = discover_ipv4_nics().into_iter().find(|n| {
                        n.name == req.adapter_name
                            || n.alias == req.adapter_name
                            || n.guid.as_deref() == Some(req.adapter_name.as_str())
                    });
                    let Some(matched) = matched else {
                        return (
                            "400 Bad Request",
                            "text/plain; charset=utf-8".into(),
                            format!(
                                "未找到已连接的物理网卡「{}」，请先点击「刷新网卡」后重新选择",
                                req.adapter_name
                            )
                            .into_bytes(),
                        );
                    };
                    let target_key = matched
                        .guid
                        .clone()
                        .unwrap_or_else(|| req.adapter_name.clone());
                    let is_wifi = matched.nic_type == hydramux_core::domain::NICType::Wifi;
                    let host_mac = Some(matched.mac.clone());

                    let res = st
                        .npcap
                        .fission_progressive(
                            &target_key,
                            host_mac.as_deref(),
                            is_wifi,
                            req.count,
                            req.allow_unlock,
                            st.engine.dialer.as_ref(),
                            &st.auth,
                            &st.accounts,
                            |ev| {
                                st.runtime.lock().unwrap().fission_logs.push(ev);
                            },
                        )
                        .await;
                    return match res {
                        Ok(created) => {
                            for nic in &created {
                                st.engine.pool.upsert(nic.clone());
                            }
                            json_ok(&created)
                        }
                        Err(e) => ("500 Internal Server Error", "text/plain; charset=utf-8".into(), e.to_string().into_bytes()),
                    };
                }

                let hv_req = HyperVFissionRequest {
                    physical_adapter_name: req.adapter_name,
                    switch_name: "HydraMux-Ext".into(),
                    count: req.count,
                    allow_unlock: req.allow_unlock,
                    slave_metric: 500,
                    primary_metric: 10,
                };
                if st.pipe.call(&RpcRequest { method: "ping".into(), ..Default::default() }).is_err() {
                    ensure_helper_elevated();
                    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                }
                let res = if st.pipe.call(&RpcRequest { method: "ping".into(), ..Default::default() }).is_ok() {
                    hyperv::fission_progressive(&st.pipe, &hv_req, &st.snap_path, &st.auth, &st.accounts, |ev| {
                        st.runtime.lock().unwrap().fission_logs.push(ev);
                    })
                    .await
                } else {
                    hyperv::fission_progressive(&hyperv::LocalHyperV, &hv_req, &st.snap_path, &st.auth, &st.accounts, |ev| {
                        st.runtime.lock().unwrap().fission_logs.push(ev);
                    })
                    .await
                };
                match res {
                    Ok(created) => {
                        for nic in &created {
                            st.engine.pool.upsert(nic.clone());
                        }
                        json_ok(&created)
                    }
                    Err(e) => ("500 Internal Server Error", "text/plain; charset=utf-8".into(), e.to_string().into_bytes()),
                }
            }
            Err(e) => ("400 Bad Request", "text/plain".into(), e.to_string().into_bytes()),
        },
        ("POST", "/api/hyperv/rollback") => {
            st.npcap.rollback_all();
            for i in 1..=16u32 {
                st.engine.pool.remove(hydramux_core::npcap::NPCAP_VIRTUAL_IF_BASE + i);
            }
            let snap = st.snap_path.to_string_lossy().to_string();
            let pipe_res = st.pipe.call(&RpcRequest {
                method: "hyperv.rollback".into(),
                snapshot: snap,
                ..Default::default()
            });
            if pipe_res.is_err() {
                let _ = hyperv::rollback_all(&st.snap_path);
            }
            for nic in discover_ipv4_nics() {
                st.engine.pool.upsert(nic);
            }
            ("200 OK", "application/json".into(), b"{}".to_vec())
        }
        ("GET", "/api/accounts") => {
            let creds = dpapi::load_encrypted_credentials(&st.cred_path).unwrap_or_default();
            json_ok(&creds)
        }
        ("POST", "/api/accounts") => match serde_json::from_slice::<Vec<PortalCredential>>(body) {
            Ok(creds) => match dpapi::save_encrypted_credentials(&st.cred_path, &creds) {
                Ok(_) => {
                    st.accounts.set_accounts(creds);
                    ("200 OK", "application/json".into(), b"{}".to_vec())
                }
                Err(e) => ("500 Internal Server Error", "text/plain".into(), e.to_string().into_bytes()),
            },
            Err(e) => ("400 Bad Request", "text/plain".into(), e.to_string().into_bytes()),
        },
        ("GET", "/api/settings") => {
            let s = std::fs::read(&st.settings_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<AppSettings>(&b).ok())
                .unwrap_or(AppSettings {
                    mode: "clash".into(),
                    route_direct: true,
                    portal_gateway_ip: String::new(),
                    fission_count: 2,
                    allow_unlock: false,
                    selected_adapter: String::new(),
                });
            json_ok(&s)
        }
        ("POST", "/api/settings") => match serde_json::from_slice::<AppSettings>(body) {
            Ok(s) => {
                let _ = std::fs::write(&st.settings_path, serde_json::to_vec_pretty(&s).unwrap_or_default());
                ("200 OK", "application/json".into(), b"{}".to_vec())
            }
            Err(e) => ("400 Bad Request", "text/plain".into(), e.to_string().into_bytes()),
        },
        ("POST", "/api/clash/scripts") => {
            let opts: ScriptOptions = serde_json::from_slice(body).unwrap_or(ScriptOptions {
                socks5_port: 10800,
                route_direct: true,
                portal_gateway_ip: String::new(),
                health_interval: 20,
            });
            json_ok(&ClashScripts {
                js_override: generate_js_override(&opts),
                yaml_snippet: generate_yaml_snippet(&opts),
            })
        }
        _ => {
            let asset_path = path.trim_start_matches('/');
            let target = if asset_path.is_empty() { "index.html" } else { asset_path };
            match FrontendAssets::get(target).or_else(|| FrontendAssets::get("index.html")) {
                Some(file) => {
                    let mime = mime_guess::from_path(target).first_or_octet_stream();
                    ("200 OK", mime.as_ref().to_string(), file.data.into_owned())
                }
                None => ("404 Not Found", "text/plain".into(), b"not found".to_vec()),
            }
        }
    }
}

fn json_ok<T: Serialize>(val: &T) -> (&'static str, String, Vec<u8>) {
    (
        "200 OK",
        "application/json".into(),
        serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn sync_physical_nics(st: &AppState) {
    let fresh = discover_ipv4_nics();
    let mut fresh_ids = std::collections::HashSet::new();
    for mut nic in fresh {
        fresh_ids.insert(nic.if_index);
        if let Some(existing) = st.engine.pool.get(nic.if_index) {
            nic.enabled = existing.enabled;
            nic.weight = existing.weight;
            nic.auth_state = existing.auth_state;
        }
        st.engine.pool.upsert(nic);
    }
    for s in st.engine.pool.snapshot_stats() {
        if s.if_index < hydramux_core::npcap::NPCAP_VIRTUAL_IF_BASE && !fresh_ids.contains(&s.if_index) {
            st.engine.pool.remove(s.if_index);
        }
    }
}

fn build_telemetry(st: &AppState) -> TelemetrySnapshot {
    let should_sync = {
        let mut rt = st.runtime.lock().unwrap();
        if rt.last_nic_sync.elapsed().as_secs() >= 3 {
            rt.last_nic_sync = Instant::now();
            true
        } else {
            false
        }
    };
    if should_sync {
        sync_physical_nics(st);
    }

    let stats = st.engine.pool.snapshot_stats();
    let mut rt = st.runtime.lock().unwrap();
    let dt = rt.last_sample.elapsed().as_secs_f64().max(0.2);
    rt.last_sample = Instant::now();

    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut total_conn = 0i64;
    let mut rows = Vec::with_capacity(stats.len());

    for s in stats {
        if let Some(info) = st.engine.pool.get(s.if_index) {
            let prev_r = *rt.prev_rx.get(&s.if_index).unwrap_or(&s.rx_bytes);
            let prev_t = *rt.prev_tx.get(&s.if_index).unwrap_or(&s.tx_bytes);
            let rx_bps = ((s.rx_bytes.saturating_sub(prev_r)) as f64 / dt) as u64;
            let tx_bps = ((s.tx_bytes.saturating_sub(prev_t)) as f64 / dt) as u64;
            rt.prev_rx.insert(s.if_index, s.rx_bytes);
            rt.prev_tx.insert(s.if_index, s.tx_bytes);

            total_rx += rx_bps;
            total_tx += tx_bps;
            total_conn += s.active_conns;

            rows.push(NICTelemetryRow {
                info,
                active_conns: s.active_conns,
                rx_bps,
                tx_bps,
                latency_ms: s.latency_ms,
            });
        }
    }

    rt.last_rx_bps = total_rx;
    rt.last_tx_bps = total_tx;

    if rt.last_conflict_check.elapsed().as_secs() >= 10 {
        rt.cached_conflicts = detect_conflicts();
        rt.last_conflict_check = Instant::now();
    }
    let conflicts = rt.cached_conflicts.clone();

    TelemetrySnapshot {
        running: rt.running_engine.is_some(),
        fissioning: st.fissioning.load(std::sync::atomic::Ordering::Relaxed),
        mode: rt.mode.clone(),
        total_rx_bps: total_rx,
        total_tx_bps: total_tx,
        total_active_conn: total_conn,
        nics: rows,
        conflicts,
        fission_logs: rt.fission_logs.clone(),
    }
}
