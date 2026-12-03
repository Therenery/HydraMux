use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};

pub const PIPE_NAME: &str = r"\\.\pipe\hydramux-helper";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RpcRequest {
    pub method: String,
    #[serde(default)]
    pub adapter_name: String,
    #[serde(default)]
    pub switch_name: String,
    #[serde(default)]
    pub vnic_name: String,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default)]
    pub metric: u32,
    #[serde(default)]
    pub snapshot: String,
    #[serde(default)]
    pub proxy_addr: String,
    #[serde(default)]
    pub proxy_bypass: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RpcResponse {
    pub ok: bool,
    #[serde(default)]
    pub supported: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub error: String,
}

pub struct PipeClient {
    pipe_path: String,
}

impl Default for PipeClient {
    fn default() -> Self {
        Self::new(PIPE_NAME)
    }
}

impl PipeClient {
    pub fn new(pipe_path: &str) -> Self {
        Self {
            pipe_path: pipe_path.to_string(),
        }
    }

    pub fn call(&self, req: &RpcRequest) -> Result<RpcResponse> {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe_path)
            .with_context(|| format!("连接提权 Helper 管道失败 ({})", self.pipe_path))?;

        let mut payload = serde_json::to_vec(req)?;
        payload.push(b'\n');
        f.write_all(&payload)?;
        f.flush()?;

        let mut reader = BufReader::new(f);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let resp: RpcResponse = serde_json::from_str(line.trim())?;
        if !resp.ok && !resp.error.is_empty() {
            return Err(anyhow!("{}", resp.error));
        }
        Ok(resp)
    }
}

#[cfg(windows)]
pub fn listen_named_pipe<F>(pipe_path: &str, handler: F) -> Result<()>
where
    F: Fn(RpcRequest) -> RpcResponse + Send + Sync + 'static,
{
    use std::os::windows::io::FromRawHandle;
    use std::sync::Arc;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn ConnectNamedPipe(
            h_named_pipe: windows_sys::Win32::Foundation::HANDLE,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    let wpath: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let handler = Arc::new(handler);

    loop {
        let h = unsafe {
            CreateNamedPipeW(
                wpath.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                std::ptr::null(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }

        let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
        if connected == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                unsafe { CloseHandle(h) };
                continue;
            }
        }

        let h_cb = Arc::clone(&handler);
        let mut file = unsafe { std::fs::File::from_raw_handle(h as _) };
        std::thread::spawn(move || {
            let mut reader = BufReader::new(file.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
                    Ok(req) => h_cb(req),
                    Err(e) => RpcResponse {
                        ok: false,
                        error: e.to_string(),
                        ..Default::default()
                    },
                };
                if let Ok(mut b) = serde_json::to_vec(&resp) {
                    b.push(b'\n');
                    let _ = file.write_all(&b);
                    let _ = file.flush();
                }
                line.clear();
            }
        });
    }
}
