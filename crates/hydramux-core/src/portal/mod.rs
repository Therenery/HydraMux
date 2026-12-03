pub mod account_pool;
pub mod bound_http;
pub mod dpapi;
pub mod srun;
pub mod srun_crypto;

#[cfg(test)]
mod tests {
    use super::account_pool::AccountPool;
    use super::dpapi;
    use super::srun::{classify_srun_result, MaxDevicesReachedError};
    use super::srun_crypto::*;
    use crate::domain::PortalCredential;
    use serde_json::json;

    #[test]
    fn test_srun_crypto_vectors() {
        let enc = xencode(r#"{"username":"test","ip":"10.0.0.2"}"#, "token123");
        assert!(!enc.is_empty());
        let b64 = custom_base64_encode(&enc);
        assert!(!b64.is_empty());

        let h = hmac_md5("secret", "token123");
        assert_eq!(h.len(), 32);

        let info = build_srun_info("20260001", "pwd", "10.0.0.2", "1", "token123").unwrap();
        assert!(info.starts_with("{SRBX1}"));

        let chk = build_srun_checksum("token123", "20260001", &h, "1", "10.0.0.2", "200", "1", &info);
        assert_eq!(chk.len(), 40);
    }

    #[test]
    fn test_classify_srun_max_devices() {
        let err = classify_srun_result(&json!({
            "res": "error",
            "error": "online_num_error",
            "error_msg": "E2901: Max online devices reached"
        }))
        .unwrap_err();
        assert!(err.downcast_ref::<MaxDevicesReachedError>().is_some());
    }

    #[test]
    fn test_account_pool_slots() {
        let ap = AccountPool::new();
        ap.set_accounts(vec![PortalCredential {
            id: "a1".into(),
            username: "u1".into(),
            password: "p1".into(),
            max_slots: 2,
        }]);
        assert!(ap.allocate_for_nic(10).is_ok());
        assert!(ap.allocate_for_nic(11).is_ok());
        assert!(ap.allocate_for_nic(12).is_err());
        ap.release_nic(11);
        assert!(ap.allocate_for_nic(12).is_ok());
    }

    #[test]
    fn test_dpapi_roundtrip() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = dir.path().join("creds.dpapi");
        let creds = vec![PortalCredential {
            id: "1".into(),
            username: "20260001".into(),
            password: "my-secret-password".into(),
            max_slots: 2,
        }];
        dpapi::save_encrypted_credentials(&path, &creds).unwrap();
        let raw_file = std::fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw_file).contains("my-secret-password"));
        let loaded = dpapi::load_encrypted_credentials(&path).unwrap();
        assert_eq!(loaded[0].password, "my-secret-password");
    }
}
