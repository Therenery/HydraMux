use crate::domain::PortalCredential;
use crate::portal::srun::MaxDevicesReachedError;
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

#[derive(Default)]
pub struct AccountPool {
    inner: RwLock<AccountPoolInner>,
}

#[derive(Default)]
struct AccountPoolInner {
    accounts: HashMap<String, PortalCredential>,
    order: Vec<String>,
    bindings: HashMap<u32, String>,
    usage: HashMap<String, HashSet<u32>>,
}

impl AccountPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_accounts(&self, creds: Vec<PortalCredential>) {
        let mut g = self.inner.write().unwrap();
        g.accounts.clear();
        g.order.clear();
        for mut c in creds {
            if c.max_slots == 0 {
                c.max_slots = 1;
            }
            let id = c.id.clone();
            g.order.push(id.clone());
            g.accounts.insert(id.clone(), c);
            g.usage.entry(id).or_default();
        }
    }

    pub fn bind_nic(&self, if_index: u32, account_id: String) {
        self.inner.write().unwrap().bindings.insert(if_index, account_id);
    }

    pub fn allocate_for_nic(&self, if_index: u32) -> Result<PortalCredential> {
        let mut g = self.inner.write().unwrap();
        if let Some(acc_id) = g.bindings.get(&if_index).cloned() {
            if let Some(cred) = g.accounts.get(&acc_id).cloned() {
                let used = g.usage.entry(acc_id).or_default();
                if !used.contains(&if_index) && used.len() >= cred.max_slots {
                    return Err(MaxDevicesReachedError(format!(
                        "account {} slots full ({}/{})",
                        cred.username,
                        used.len(),
                        cred.max_slots
                    ))
                    .into());
                }
                used.insert(if_index);
                return Ok(cred);
            }
        }

        let order = g.order.clone();
        for id in order {
            if let Some(cred) = g.accounts.get(&id).cloned() {
                let used = g.usage.entry(id.clone()).or_default();
                if used.contains(&if_index) || used.len() < cred.max_slots {
                    used.insert(if_index);
                    g.bindings.insert(if_index, id);
                    return Ok(cred);
                }
            }
        }

        Err(MaxDevicesReachedError("no campus account with free slots".into()).into())
    }

    pub fn release_nic(&self, if_index: u32) {
        let mut g = self.inner.write().unwrap();
        for used in g.usage.values_mut() {
            used.remove(&if_index);
        }
        g.bindings.remove(&if_index);
    }
}
