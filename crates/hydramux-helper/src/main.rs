use hydramux_core::clash::{default_snapshot_path, SystemProxyManager};
use hydramux_core::hyperv;
use hydramux_core::privilege::{RpcRequest, RpcResponse, PIPE_NAME};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let proxy_mgr = SystemProxyManager::new(default_snapshot_path());
    println!("HydraMux elevated helper listening on {PIPE_NAME}");

    #[cfg(windows)]
    hydramux_core::privilege::listen_named_pipe(PIPE_NAME, move |req: RpcRequest| {
        match req.method.as_str() {
            "ping" => RpcResponse {
                ok: true,
                message: "pong".into(),
                ..Default::default()
            },
            "hyperv.check" => {
                let (supported, message) = hyperv::check_environment();
                RpcResponse {
                    ok: true,
                    supported,
                    message,
                    ..Default::default()
                }
            }
            "hyperv.create_switch" => match hyperv::create_external_switch(&req.adapter_name, &req.switch_name) {
                Ok(_) => RpcResponse { ok: true, ..Default::default() },
                Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
            },
            "hyperv.add_vnic" => {
                match hyperv::add_fission_vnic(&req.switch_name, &req.vnic_name, &req.mac_address, req.metric) {
                    Ok(_) => RpcResponse { ok: true, ..Default::default() },
                    Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
                }
            }
            "hyperv.remove_vnic" => match hyperv::remove_fission_vnic(&req.vnic_name) {
                Ok(_) => RpcResponse { ok: true, ..Default::default() },
                Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
            },
            "hyperv.rollback" => match hyperv::rollback_all(Path::new(&req.snapshot)) {
                Ok(_) => RpcResponse { ok: true, ..Default::default() },
                Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
            },
            "proxy.enable" => match proxy_mgr.backup_and_enable(&req.proxy_addr, &req.proxy_bypass) {
                Ok(_) => RpcResponse { ok: true, ..Default::default() },
                Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
            },
            "proxy.restore" => match proxy_mgr.restore() {
                Ok(_) => RpcResponse { ok: true, ..Default::default() },
                Err(e) => RpcResponse { ok: false, error: e.to_string(), ..Default::default() },
            },
            other => RpcResponse {
                ok: false,
                error: format!("unknown method: {other}"),
                ..Default::default()
            },
        }
    })?;

    Ok(())
}
