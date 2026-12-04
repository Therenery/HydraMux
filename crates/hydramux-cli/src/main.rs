use anyhow::Result;
use clap::Parser;
use hydramux_core::domain::{MuxConfig, NICType};
use hydramux_core::mux::discover::discover_ipv4_nics;
use hydramux_core::mux::{CompositeDialer, Engine, WindowsDialer};
use hydramux_core::npcap::NpcapManager;
use hydramux_core::portal::account_pool::AccountPool;
use hydramux_core::portal::srun::SRunAuthenticator;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Parser)]
#[command(name = "hydramux-cli", about = "HydraMux multi-NIC aggregation CLI")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:10800")]
    socks: String,
    #[arg(long, default_value = "127.0.0.1:10801")]
    http: String,
    /// Comma-separated ifIndex:weight pairs (e.g. 12:2,15:1)
    #[arg(long, default_value = "")]
    nics: String,
    /// List discovered IPv4 NICs and exit
    #[arg(long)]
    list: bool,
    /// Run minimal Npcap + smoltcp verification (1 random virtual MAC -> DHCP -> HTTP probe)
    #[arg(long)]
    npcap_test: bool,
    /// Run Wi-Fi DHCP A/B control diagnostic (Stage A: host clone, Stage B: Option 61 fission)
    #[arg(long)]
    wifi_dhcp_diag: bool,
    /// Optional wired Ethernet adapter name/GUID for --npcap-test
    #[arg(long, default_value = "")]
    adapter: String,
    /// Optional host:port for concurrent SOCKS5 CONNECT benchmark
    #[arg(long, default_value = "")]
    bench: String,
    #[arg(short = 'c', default_value_t = 8)]
    concurrency: usize,
    #[arg(short = 'n', default_value_t = 32)]
    requests: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let mut weights: HashMap<u32, u32> = HashMap::new();
    let filter = !args.nics.trim().is_empty();
    if filter {
        for part in args.nics.split(',') {
            let mut kv = part.trim().split(':');
            if let Some(idx_s) = kv.next() {
                let idx: u32 = idx_s.parse()?;
                let w: u32 = kv.next().and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
                weights.insert(idx, w);
            }
        }
    }

    let mut nics = discover_ipv4_nics();
    if filter {
        nics.retain(|n| weights.contains_key(&n.if_index));
        for n in &mut nics {
            n.weight = *weights.get(&n.if_index).unwrap_or(&1);
        }
    }

    println!("=== HydraMux Discovered IPv4 NICs ===");
    for n in &nics {
        println!(
            "  [ifIndex={:<3}] {:<28} IP={:<15} MAC={:<17} Metric={:<4} Weight={} Enabled={}",
            n.if_index, n.alias, n.ipv4, n.mac, n.metric, n.weight, n.enabled
        );
    }
    if args.list {
        return Ok(());
    }
    if args.npcap_test {
        return run_npcap_test(&nics, &args.adapter).await;
    }
    if args.wifi_dhcp_diag {
        return run_wifi_dhcp_diag(&nics, &args.adapter);
    }
    if nics.is_empty() {
        anyhow::bail!("no eligible IPv4 network interfaces found");
    }

    let engine = Arc::new(Engine::new(
        MuxConfig {
            socks5_addr: args.socks.clone(),
            http_addr: args.http.clone(),
            rules: Vec::new(),
        },
        None,
    ));
    for n in nics {
        engine.pool.upsert(n);
    }

    let running = engine.start().await?;
    println!(
        "Listening: SOCKS5={}  HTTP={}",
        running.socks5_addr, running.http_addr
    );

    if !args.bench.trim().is_empty() {
        run_bench(running.socks5_addr, &args.bench, args.concurrency, args.requests).await;
        for s in engine.pool.snapshot_stats() {
            println!(
                "  [ifIndex={:<3}] Total={:<5} Fail={:<3} Rx={}B Tx={}B RTT={}ms",
                s.if_index, s.total_conns, s.failed_conns, s.rx_bytes, s.tx_bytes, s.latency_ms
            );
        }
        running.stop();
        return Ok(());
    }

    let eng_stats = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        loop {
            interval.tick().await;
            for s in eng_stats.pool.snapshot_stats() {
                println!(
                    "  [ifIndex={:<3}] Active={:<3} Total={:<5} Fail={:<3} Rx={}B Tx={}B",
                    s.if_index, s.active_conns, s.total_conns, s.failed_conns, s.rx_bytes, s.tx_bytes
                );
            }
        }
    });

    tokio::signal::ctrl_c().await?;
    running.stop();
    Ok(())
}

async fn run_bench(socks_addr: std::net::SocketAddr, target: &str, conc: usize, total: usize) {
    let (host, port_s) = target.rsplit_once(':').unwrap_or((target, "80"));
    let port: u16 = port_s.parse().unwrap_or(80);
    let host = host.to_string();

    let start = Instant::now();
    let per_worker = total.div_ceil(conc.max(1));
    let mut handles = Vec::new();
    for _ in 0..conc {
        let h = host.clone();
        handles.push(tokio::spawn(async move {
            let mut ok = 0usize;
            for _ in 0..per_worker {
                if let Ok(mut s) = TcpStream::connect(socks_addr).await {
                    if s.write_all(&[0x05, 0x01, 0x00]).await.is_ok() {
                        let mut a = [0u8; 2];
                        if s.read_exact(&mut a).await.is_ok() {
                            let mut req = vec![0x05, 0x01, 0x00, 0x03, h.len() as u8];
                            req.extend_from_slice(h.as_bytes());
                            req.extend_from_slice(&port.to_be_bytes());
                            if s.write_all(&req).await.is_ok() {
                                let mut r = [0u8; 10];
                                if s.read_exact(&mut r).await.is_ok() && r[1] == 0x00 {
                                    ok += 1;
                                }
                            }
                        }
                    }
                }
            }
            ok
        }));
    }
    let mut total_ok = 0;
    for h in handles {
        total_ok += h.await.unwrap_or(0);
    }
    println!(
        "Benchmark complete: {total_ok}/{total} SOCKS5 connects succeeded in {:?}",
        start.elapsed()
    );
}

async fn run_npcap_test(nics: &[hydramux_core::domain::NICInfo], adapter_arg: &str) -> Result<()> {
    hydramux_core::npcap::ffi::WpcapLib::load()?;

    let wired = nics
        .iter()
        .find(|n| {
            n.nic_type == NICType::PhysicalEthernet
                && (adapter_arg.is_empty()
                    || n.alias.contains(adapter_arg)
                    || n.name.contains(adapter_arg))
        })
        .ok_or_else(|| anyhow::anyhow!("未找到可用的有线以太网物理口（Npcap 裂变仅限有线网卡）"))?;

    let target_key = wired.guid.clone().unwrap_or_else(|| wired.name.clone());
    println!(
        "=== Npcap + smoltcp Minimal Verification ===\nSelected wired NIC: {} (ifIndex={}, guid={})",
        wired.alias, wired.if_index, target_key
    );

    let npcap = Arc::new(NpcapManager::new());
    let dialer = CompositeDialer {
        win: WindowsDialer::default(),
        npcap: Arc::clone(&npcap),
    };
    let auth = SRunAuthenticator::default();
    let accounts = AccountPool::new();

    let created = npcap
        .fission_progressive(
            &target_key,
            Some(&wired.mac),
            false,
            1,
            false,
            &dialer,
            &auth,
            &accounts,
            |ev| {
                println!("  [step {} | {} | {}] {}", ev.step, ev.vnic, ev.mac, ev.message);
            },
        )
        .await?;

    if let Some(vnic) = created.first() {
        let probe = auth.probe_with_dialer(vnic, Some(&dialer)).await;
        println!(
            "HTTP Probe over {} ({}): state={:?} gw={:?} ac_id={:?} msg={}",
            vnic.alias, vnic.ipv4, probe.state, probe.gateway_host, probe.ac_id, probe.message
        );
    }
    npcap.rollback_all();
    Ok(())
}

fn run_wifi_dhcp_diag(nics: &[hydramux_core::domain::NICInfo], adapter_arg: &str) -> Result<()> {
    hydramux_core::npcap::ffi::WpcapLib::load()?;
    let wifi = nics
        .iter()
        .find(|n| {
            n.nic_type == NICType::Wifi
                && (adapter_arg.is_empty()
                    || n.alias.contains(adapter_arg)
                    || n.name.contains(adapter_arg))
        })
        .ok_or_else(|| anyhow::anyhow!("未找到可用的 Wi-Fi 无线网卡"))?;

    let target_key = wifi.guid.clone().unwrap_or_else(|| wifi.name.clone());
    hydramux_core::npcap::run_wifi_dhcp_diag(&target_key, &wifi.mac, &wifi.ipv4)
}
