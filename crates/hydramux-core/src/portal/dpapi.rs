use crate::domain::PortalCredential;
use anyhow::Result;
use std::path::Path;

#[cfg(windows)]
pub fn encrypt_dpapi(plain: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};

    if plain.is_empty() {
        return Ok(Vec::new());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe { LocalFree(out_blob.pbData as *mut core::ffi::c_void) };
    Ok(out)
}

#[cfg(windows)]
pub fn decrypt_dpapi(cipher: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    if cipher.is_empty() {
        return Ok(Vec::new());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    unsafe { LocalFree(out_blob.pbData as *mut core::ffi::c_void) };
    Ok(out)
}

#[cfg(not(windows))]
pub fn encrypt_dpapi(plain: &[u8]) -> Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
pub fn decrypt_dpapi(cipher: &[u8]) -> Result<Vec<u8>> {
    Ok(cipher.to_vec())
}

pub fn save_encrypted_credentials(path: &Path, creds: &[PortalCredential]) -> Result<()> {
    let raw = serde_json::to_vec(creds)?;
    let enc = encrypt_dpapi(&raw)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, enc)?;
    Ok(())
}

pub fn load_encrypted_credentials(path: &Path) -> Result<Vec<PortalCredential>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let enc = std::fs::read(path)?;
    let raw = decrypt_dpapi(&enc)?;
    Ok(serde_json::from_slice(&raw)?)
}
