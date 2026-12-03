use hmac::{Hmac, Mac};
use md5::Md5;
use serde::Serialize;
use sha1::{Digest, Sha1};

pub const SRUN_CUSTOM_ALPHABET: &[u8; 64] =
    b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

/// Encodes raw bytes using the SRun shuffled Base64 alphabet.
pub fn custom_base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(SRUN_CUSTOM_ALPHABET[(triple >> 18) & 0x3F] as char);
        out.push(SRUN_CUSTOM_ALPHABET[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(SRUN_CUSTOM_ALPHABET[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(SRUN_CUSTOM_ALPHABET[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn str_to_long(msg: &[u8], append_len: bool) -> Vec<u32> {
    let mut res = Vec::with_capacity(msg.len().div_ceil(4) + usize::from(append_len));
    for chunk in msg.chunks(4) {
        let mut v = 0u32;
        for (j, &b) in chunk.iter().enumerate() {
            v |= (b as u32) << (8 * j);
        }
        res.push(v);
    }
    if append_len {
        res.push(msg.len() as u32);
    }
    res
}

fn long_to_str(v: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for &word in v {
        out.push((word & 0xff) as u8);
        out.push(((word >> 8) & 0xff) as u8);
        out.push(((word >> 16) & 0xff) as u8);
        out.push(((word >> 24) & 0xff) as u8);
    }
    out
}

/// XXTEA-based SRun payload encryption aligned with BitSrunLoginGo.
pub fn xencode(msg: &str, key: &str) -> Vec<u8> {
    if msg.is_empty() {
        return Vec::new();
    }
    let mut v = str_to_long(msg.as_bytes(), true);
    let mut k = str_to_long(key.as_bytes(), false);
    while k.len() < 4 {
        k.push(0);
    }

    let n = v.len() - 1;
    let mut z = v[n];
    let c: u32 = 0x8601_4019 | 0x1836_39A0; // 0x9E3779B9
    let mut q = 6 + 52 / (n + 1);
    let mut d: u32 = 0;

    while q > 0 {
        q -= 1;
        d = d.wrapping_add(c);
        let e = (d >> 2) & 3;
        for p in 0..n {
            let y = v[p + 1];
            let m = (z >> 5 ^ y << 2)
                .wrapping_add((y >> 3 ^ z << 4) ^ (d ^ y))
                .wrapping_add(k[((p as u32) & 3 ^ e) as usize] ^ z);
            v[p] = v[p].wrapping_add(m);
            z = v[p];
        }
        let y = v[0];
        let m = (z >> 5 ^ y << 2)
            .wrapping_add((y >> 3 ^ z << 4) ^ (d ^ y))
            .wrapping_add(k[((n as u32) & 3 ^ e) as usize] ^ z);
        v[n] = v[n].wrapping_add(m);
        z = v[n];
    }

    long_to_str(&v)
}

pub fn hmac_md5(password: &str, token: &str) -> String {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(token.as_bytes()).expect("hmac key");
    mac.update(password.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Serialize)]
struct SRunInfoPayload<'a> {
    username: &'a str,
    password: &'a str,
    ip: &'a str,
    acid: &'a str,
    enc_ver: &'a str,
}

pub fn build_srun_info(
    username: &str,
    password: &str,
    ip: &str,
    ac_id: &str,
    token: &str,
) -> anyhow::Result<String> {
    let raw = serde_json::to_string(&SRunInfoPayload {
        username,
        password,
        ip,
        acid: ac_id,
        enc_ver: "srun_bx1",
    })?;
    let enc = xencode(&raw, token);
    Ok(format!("{{SRBX1}}{}", custom_base64_encode(&enc)))
}

#[allow(clippy::too_many_arguments)]
pub fn build_srun_checksum(
    token: &str,
    username: &str,
    hmd5: &str,
    ac_id: &str,
    ip: &str,
    n: &str,
    typ: &str,
    info: &str,
) -> String {
    let chkstr = format!(
        "{token}{username}{token}{hmd5}{token}{ac_id}{token}{ip}{token}{n}{token}{typ}{token}{info}"
    );
    let mut hasher = Sha1::new();
    hasher.update(chkstr.as_bytes());
    hex::encode(hasher.finalize())
}
