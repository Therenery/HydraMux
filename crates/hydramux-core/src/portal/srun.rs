use crate::domain::{AuthState, NICInfo, PortalCredential, ProbeResult};
use crate::mux::OutboundDialer;
use crate::portal::bound_http::bound_http_get_with_dialer;
use crate::portal::srun_crypto::{build_srun_checksum, build_srun_info, hmac_md5};
use anyhow::{anyhow, Result};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

const DEFAULT_PROBE_URL: &str = "http://www.msftconnecttest.com/connecttest.txt";
const EXPECTED_PROBE_SNIPPET: &str = "Microsoft Connect Test";

#[derive(Debug, Error)]
#[error("campus account online device limit reached: {0}")]
pub struct MaxDevicesReachedError(pub String);

fn re_js_redirect() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)location(?:\.href)?\s*=\s*['"]([^'"]+)['"]"#).unwrap())
}

fn re_acid() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:ac_id|acid)=([0-9]+)").unwrap())
}

pub async fn probe_nic(nic: &NICInfo, probe_url: Option<&str>) -> ProbeResult {
    probe_nic_with_dialer(nic, probe_url, None).await
}

pub async fn probe_nic_with_dialer(
    nic: &NICInfo,
    probe_url: Option<&str>,
    dialer: Option<&dyn OutboundDialer>,
) -> ProbeResult {
    if nic.parsed_ipv4().is_none() {
        return ProbeResult {
            if_index: nic.if_index,
            state: AuthState::Offline,
            redirect_url: None,
            gateway_host: None,
            ac_id: None,
            detected_ip: None,
            message: "no IPv4 address assigned".into(),
        };
    }

    let url = probe_url.unwrap_or(DEFAULT_PROBE_URL);
    let resp = match bound_http_get_with_dialer(nic, url, Duration::from_secs(6), dialer).await {
        Ok(r) => r,
        Err(e) => {
            return ProbeResult {
                if_index: nic.if_index,
                state: AuthState::Offline,
                redirect_url: None,
                gateway_host: None,
                ac_id: None,
                detected_ip: Some(nic.ipv4.clone()),
                message: e.to_string(),
            };
        }
    };

    if (300..400).contains(&resp.status) {
        let loc = resp.headers.get("location").cloned().unwrap_or_default();
        let (gw, acid) = parse_portal_redirect(&loc);
        return ProbeResult {
            if_index: nic.if_index,
            state: AuthState::PortalRequired,
            redirect_url: Some(loc),
            gateway_host: gw,
            ac_id: acid,
            detected_ip: Some(nic.ipv4.clone()),
            message: format!("HTTP {} redirect to portal", resp.status),
        };
    }

    if resp.status == 200 && resp.body.contains(EXPECTED_PROBE_SNIPPET) {
        return ProbeResult {
            if_index: nic.if_index,
            state: AuthState::Online,
            redirect_url: None,
            gateway_host: None,
            ac_id: None,
            detected_ip: Some(nic.ipv4.clone()),
            message: "direct internet reachable".into(),
        };
    }

    if let Some(caps) = re_js_redirect().captures(&resp.body) {
        let loc = caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
        let (gw, acid) = parse_portal_redirect(&loc);
        return ProbeResult {
            if_index: nic.if_index,
            state: AuthState::PortalRequired,
            redirect_url: Some(loc),
            gateway_host: gw,
            ac_id: acid,
            detected_ip: Some(nic.ipv4.clone()),
            message: "JS portal redirect detected".into(),
        };
    }

    ProbeResult {
        if_index: nic.if_index,
        state: AuthState::PortalRequired,
        redirect_url: None,
        gateway_host: None,
        ac_id: None,
        detected_ip: Some(nic.ipv4.clone()),
        message: format!("unexpected HTTP {} probe response", resp.status),
    }
}

fn parse_portal_redirect(raw: &str) -> (Option<String>, Option<String>) {
    let mut gw = None;
    let mut acid = None;
    if let Ok(u) = Url::parse(raw) {
        if let Some(host) = u.host_str() {
            gw = Some(format!("{}://{}", u.scheme(), host));
        }
        for (k, v) in u.query_pairs() {
            if k == "ac_id" || k == "acid" {
                acid = Some(v.to_string());
                break;
            }
        }
    }
    if acid.is_none() {
        if let Some(c) = re_acid().captures(raw) {
            acid = c.get(1).map(|m| m.as_str().to_string());
        }
    }
    (gw, acid)
}

#[derive(Default, Clone)]
pub struct SRunAuthenticator {
    pub gateway_override: Option<String>,
    pub ac_id_override: Option<String>,
    pub probe_url: Option<String>,
}

impl SRunAuthenticator {
    pub async fn probe(&self, nic: &NICInfo) -> ProbeResult {
        self.probe_with_dialer(nic, None).await
    }

    pub async fn probe_with_dialer(&self, nic: &NICInfo, dialer: Option<&dyn OutboundDialer>) -> ProbeResult {
        let mut res = probe_nic_with_dialer(nic, self.probe_url.as_deref(), dialer).await;
        if let Some(gw) = &self.gateway_override {
            if !gw.trim().is_empty() {
                res.gateway_host = Some(gw.trim_end_matches('/').to_string());
            }
        }
        if let Some(acid) = &self.ac_id_override {
            if !acid.trim().is_empty() {
                res.ac_id = Some(acid.clone());
            }
        }
        res
    }

    pub async fn login(
        &self,
        nic: &NICInfo,
        cred: &PortalCredential,
        probe: Option<&ProbeResult>,
    ) -> Result<()> {
        self.login_with_dialer(nic, cred, probe, None).await
    }

    pub async fn login_with_dialer(
        &self,
        nic: &NICInfo,
        cred: &PortalCredential,
        probe: Option<&ProbeResult>,
        dialer: Option<&dyn OutboundDialer>,
    ) -> Result<()> {
        let (gw, ac_id, mut ip) = self.resolve_params(nic, probe);
        if gw.is_empty() {
            return Err(anyhow!("missing SRun gateway URL"));
        }

        let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        let mut challenge_url = Url::parse(&format!("{gw}/cgi-bin/get_challenge"))?;
        challenge_url
            .query_pairs_mut()
            .append_pair("callback", &format!("jQuery1124_{ts}"))
            .append_pair("username", &cred.username)
            .append_pair("ip", &ip)
            .append_pair("_", &ts.to_string());

        let ch_resp = bound_http_get_with_dialer(nic, challenge_url.as_str(), Duration::from_secs(10), dialer).await?;
        let ch_json = parse_jsonp(&ch_resp.body)?;
        let token = ch_json
            .get("challenge")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("srun get_challenge missing token"))?
            .to_string();

        if let Some(client_ip) = ch_json.get("client_ip").and_then(|v| v.as_str()) {
            if !client_ip.is_empty() {
                ip = client_ip.to_string();
            }
        }

        let n_val = "200";
        let type_val = "1";
        let hmd5 = hmac_md5(&cred.password, &token);
        let info = build_srun_info(&cred.username, &cred.password, &ip, &ac_id, &token)?;
        let chksum = build_srun_checksum(
            &token,
            &cred.username,
            &hmd5,
            &ac_id,
            &ip,
            n_val,
            type_val,
            &info,
        );

        let mut login_url = Url::parse(&format!("{gw}/cgi-bin/srun_portal"))?;
        login_url
            .query_pairs_mut()
            .append_pair("callback", &format!("jQuery1124_{ts}"))
            .append_pair("action", "login")
            .append_pair("username", &cred.username)
            .append_pair("password", &format!("{{MD5}}{hmd5}"))
            .append_pair("ac_id", &ac_id)
            .append_pair("ip", &ip)
            .append_pair("chksum", &chksum)
            .append_pair("info", &info)
            .append_pair("n", n_val)
            .append_pair("type", type_val)
            .append_pair("os", "Windows 10")
            .append_pair("name", "Windows")
            .append_pair("double_stack", "0")
            .append_pair("_", &ts.to_string());

        let login_resp = bound_http_get_with_dialer(nic, login_url.as_str(), Duration::from_secs(10), dialer).await?;
        let res_json = parse_jsonp(&login_resp.body)?;
        classify_srun_result(&res_json)
    }

    fn resolve_params(&self, nic: &NICInfo, probe: Option<&ProbeResult>) -> (String, String, String) {
        let mut gw = probe
            .and_then(|p| p.gateway_host.clone())
            .unwrap_or_default();
        let mut ac_id = probe.and_then(|p| p.ac_id.clone()).unwrap_or_default();
        let mut ip = probe
            .and_then(|p| p.detected_ip.clone())
            .unwrap_or_else(|| nic.ipv4.clone());

        if let Some(o) = &self.gateway_override {
            if !o.trim().is_empty() {
                gw = o.clone();
            }
        }
        if let Some(o) = &self.ac_id_override {
            if !o.trim().is_empty() {
                ac_id = o.clone();
            }
        }
        if !gw.is_empty() && !gw.starts_with("http://") && !gw.starts_with("https://") {
            gw = format!("http://{gw}");
        }
        gw = gw.trim_end_matches('/').to_string();
        if ac_id.is_empty() {
            ac_id = "1".to_string();
        }
        if ip.is_empty() {
            ip = nic.ipv4.clone();
        }
        (gw, ac_id, ip)
    }
}

pub fn parse_jsonp(body: &str) -> Result<Value> {
    let slice = match (body.find('('), body.rfind(')')) {
        (Some(s), Some(e)) if e > s => &body[s + 1..e],
        _ => body,
    };
    Ok(serde_json::from_str(slice.trim())?)
}

pub fn classify_srun_result(v: &Value) -> Result<()> {
    if v.get("res").and_then(|x| x.as_str()) == Some("ok") {
        return Ok(());
    }
    if v.get("ecode").and_then(|x| x.as_str()) == Some("0") {
        return Ok(());
    }
    let err_str = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    let err_msg = v.get("error_msg").and_then(|x| x.as_str()).unwrap_or("");
    let combined = format!("{err_str} {err_msg}").to_ascii_lowercase();

    if combined.contains("online_num_error")
        || combined.contains("e2901")
        || combined.contains("e2616")
        || combined.contains("max online")
        || combined.contains("already online")
        || err_msg.contains("在线")
    {
        return Err(MaxDevicesReachedError(format!("{err_str} ({err_msg})")).into());
    }
    Err(anyhow!("srun login rejected: error={err_str:?} msg={err_msg:?}"))
}
