use crate::domain::{AuthState, NICInfo, NICStatsSnapshot, RouteAction, RouteRule};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const BLACKLIST_TTL: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct NICCounters {
    pub active_conns: AtomicI64,
    pub total_conns: AtomicU64,
    pub failed_conns: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub latency_ms: AtomicI64,
}

struct NICEntry {
    info: NICInfo,
    counters: Arc<NICCounters>,
}

#[derive(Hash, PartialEq, Eq)]
struct BlacklistKey {
    if_index: u32,
    host: String,
}

/// Thread-safe registry of active NICs, atomic traffic counters, routing rules, and domain blacklists.
pub struct NICPool {
    inner: RwLock<PoolInner>,
    cursor: AtomicUsize,
}

struct PoolInner {
    entries: HashMap<u32, NICEntry>,
    order: Vec<u32>,
    rules: Vec<RouteRule>,
    blacklist: HashMap<BlacklistKey, Instant>,
}

impl Default for NICPool {
    fn default() -> Self {
        Self::new()
    }
}

impl NICPool {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(PoolInner {
                entries: HashMap::new(),
                order: Vec::new(),
                rules: Vec::new(),
                blacklist: HashMap::new(),
            }),
            cursor: AtomicUsize::new(0),
        }
    }

    pub fn upsert(&self, mut nic: NICInfo) {
        if nic.weight == 0 {
            nic.weight = 1;
        }
        let mut g = self.inner.write().unwrap();
        if let Some(entry) = g.entries.get_mut(&nic.if_index) {
            entry.info = nic;
            return;
        }
        let idx = nic.if_index;
        g.entries.insert(
            idx,
            NICEntry {
                info: nic,
                counters: Arc::new(NICCounters::default()),
            },
        );
        g.order.push(idx);
    }

    pub fn remove(&self, if_index: u32) {
        let mut g = self.inner.write().unwrap();
        g.entries.remove(&if_index);
        g.order.retain(|&x| x != if_index);
    }

    pub fn get(&self, if_index: u32) -> Option<NICInfo> {
        let g = self.inner.read().unwrap();
        g.entries.get(&if_index).map(|e| e.info.clone())
    }

    pub fn set_rules(&self, rules: Vec<RouteRule>) {
        let mut g = self.inner.write().unwrap();
        g.rules = rules;
    }

    pub fn match_rule(&self, target_host: &str) -> Option<RouteRule> {
        let g = self.inner.read().unwrap();
        let host = target_host.trim().to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();

        for rule in &g.rules {
            let pat = rule.pattern.trim().to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            if let Some((net_str, prefix_str)) = pat.split_once('/') {
                if let (Ok(net_ip), Ok(prefix), Some(target_ip)) =
                    (net_str.parse::<IpAddr>(), prefix_str.parse::<u32>(), ip)
                {
                    if ip_in_cidr(target_ip, net_ip, prefix) {
                        return Some(rule.clone());
                    }
                }
                continue;
            }
            if host == pat
                || (pat.starts_with('.') && host.ends_with(&pat))
                || host.ends_with(&format!(".{pat}"))
            {
                return Some(rule.clone());
            }
        }
        None
    }

    /// Selects an outbound NIC using Weighted Least-Connection + latency tie-breaker.
    pub fn select_nic(&self, target_host: &str) -> Result<NICInfo> {
        if let Some(rule) = self.match_rule(target_host) {
            if rule.action == RouteAction::PinNic && rule.target_index > 0 {
                if let Some(nic) = self.get(rule.target_index) {
                    if nic.enabled && nic.auth_state == AuthState::Online {
                        return Ok(nic);
                    }
                }
            }
        }

        let g = self.inner.read().unwrap();
        let now = Instant::now();
        let host_lower = target_host.trim().to_ascii_lowercase();

        let mut candidates: Vec<(&NICInfo, &NICCounters)> = Vec::new();
        let mut fallback: Vec<(&NICInfo, &NICCounters)> = Vec::new();

        for idx in &g.order {
            if let Some(e) = g.entries.get(idx) {
                if !e.info.enabled || e.info.auth_state != AuthState::Online || e.info.parsed_ipv4().is_none() {
                    continue;
                }
                fallback.push((&e.info, &e.counters));
                let blocked = !host_lower.is_empty()
                    && g.blacklist
                        .get(&BlacklistKey {
                            if_index: *idx,
                            host: host_lower.clone(),
                        })
                        .is_some_and(|exp| *exp > now);
                if !blocked {
                    candidates.push((&e.info, &e.counters));
                }
            }
        }

        let pool = if candidates.is_empty() { &fallback } else { &candidates };
        if pool.is_empty() {
            return Err(anyhow!("no online NICs available in mux pool"));
        }

        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % pool.len();
        let mut best_idx = 0;
        let mut best_score = f64::MAX;

        for i in 0..pool.len() {
            let idx = (start + i) % pool.len();
            let (nic, ctr) = pool[idx];
            let weight = (nic.weight.max(1)) as f64;
            let active = ctr.active_conns.load(Ordering::Relaxed).max(0) as f64;
            let lat = ctr.latency_ms.load(Ordering::Relaxed).max(0) as f64;
            let score = (active + 1.0) / weight + lat * 0.001;
            if score < best_score {
                best_score = score;
                best_idx = idx;
            }
        }

        Ok(pool[best_idx].0.clone())
    }

    pub fn counters(&self, if_index: u32) -> Option<Arc<NICCounters>> {
        let g = self.inner.read().unwrap();
        g.entries.get(&if_index).map(|e| Arc::clone(&e.counters))
    }

    pub fn acquire_conn(&self, if_index: u32) {
        if let Some(c) = self.counters(if_index) {
            c.active_conns.fetch_add(1, Ordering::Relaxed);
            c.total_conns.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn release_conn(&self, if_index: u32) {
        if let Some(c) = self.counters(if_index) {
            c.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn add_bytes(&self, if_index: u32, rx: u64, tx: u64) {
        if let Some(c) = self.counters(if_index) {
            if rx > 0 {
                c.rx_bytes.fetch_add(rx, Ordering::Relaxed);
            }
            if tx > 0 {
                c.tx_bytes.fetch_add(tx, Ordering::Relaxed);
            }
        }
    }

    pub fn record_success(&self, if_index: u32, target_host: &str, rtt_ms: i64) {
        let mut g = self.inner.write().unwrap();
        if let Some(e) = g.entries.get(&if_index) {
            e.counters.latency_ms.store(rtt_ms.max(0), Ordering::Relaxed);
        }
        let host = target_host.trim().to_ascii_lowercase();
        if !host.is_empty() {
            g.blacklist.remove(&BlacklistKey { if_index, host });
        }
    }

    pub fn mark_domain_failed(&self, if_index: u32, target_host: &str) {
        let mut g = self.inner.write().unwrap();
        if let Some(e) = g.entries.get(&if_index) {
            e.counters.failed_conns.fetch_add(1, Ordering::Relaxed);
        }
        let host = target_host.trim().to_ascii_lowercase();
        if !host.is_empty() {
            g.blacklist
                .insert(BlacklistKey { if_index, host }, Instant::now() + BLACKLIST_TTL);
        }
    }

    pub fn snapshot_stats(&self) -> Vec<NICStatsSnapshot> {
        let g = self.inner.read().unwrap();
        g.order
            .iter()
            .filter_map(|idx| {
                g.entries.get(idx).map(|e| NICStatsSnapshot {
                    if_index: *idx,
                    active_conns: e.counters.active_conns.load(Ordering::Relaxed),
                    total_conns: e.counters.total_conns.load(Ordering::Relaxed),
                    failed_conns: e.counters.failed_conns.load(Ordering::Relaxed),
                    rx_bytes: e.counters.rx_bytes.load(Ordering::Relaxed),
                    tx_bytes: e.counters.tx_bytes.load(Ordering::Relaxed),
                    latency_ms: e.counters.latency_ms.load(Ordering::Relaxed),
                })
            })
            .collect()
    }
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u32) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}
