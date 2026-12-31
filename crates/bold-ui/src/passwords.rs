//! Local per-user password manager vault for Bold.
//!
//! - On Windows: credentials are encrypted with Windows DPAPI
//!   (`CryptProtectData` / `CryptUnprotectData`, format `dpapi:<hex>`).
//! - On macOS & Linux: credentials are encrypted with XChaCha20-Poly1305
//!   (format `v2:<nonce_hex>:<ciphertext_hex>`) using a 256-bit master key
//!   stored in the OS keychain (`keyring`). If the OS keychain is unavailable,
//!   saving is refused — credentials are never stored in plaintext.

use std::collections::HashSet;

use bold_storage::Store;
use serde::{Deserialize, Serialize};

const VAULT_SETTING_KEY: &str = "bold_password_vault_v1";
const NEVER_SETTING_KEY: &str = "bold_password_never_hosts_v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedCredential {
    pub host: String,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Default)]
pub struct PasswordVault {
    pub entries: Vec<SavedCredential>,
    pub never_hosts: HashSet<String>,
}

impl PasswordVault {
    pub fn load(store: &Store) -> Self {
        let mut vault = Self::default();
        if let Ok(map) = store.settings() {
            if let Some(raw_never) = map.get(NEVER_SETTING_KEY) {
                if let Ok(list) = serde_json::from_str::<Vec<String>>(raw_never) {
                    for h in list {
                        let norm = normalize_host(&h);
                        if !norm.is_empty() {
                            vault.never_hosts.insert(norm);
                        }
                    }
                }
            }
            if let Some(raw_vault) = map.get(VAULT_SETTING_KEY) {
                if let Some(plain) = unprotect_string(raw_vault) {
                    if let Ok(entries) = serde_json::from_str::<Vec<SavedCredential>>(&plain) {
                        vault.entries = entries;
                    }
                }
            }
        }
        vault
    }

    pub fn save(&self, store: &Store) {
        if store.is_private() {
            return;
        }
        let mut never_vec: Vec<String> = self.never_hosts.iter().cloned().collect();
        never_vec.sort();
        if let Ok(json) = serde_json::to_string(&never_vec) {
            let _ = store.set_setting(NEVER_SETTING_KEY, &json);
        }
        if let Ok(json) = serde_json::to_string(&self.entries) {
            if let Some(enc) = protect_string(&json) {
                let _ = store.set_setting(VAULT_SETTING_KEY, &enc);
            }
        }
    }

    pub fn is_never(&self, host: &str) -> bool {
        self.never_hosts.contains(&normalize_host(host))
    }

    pub fn add_never(&mut self, host: &str, store: &Store) {
        let h = normalize_host(host);
        if !h.is_empty() {
            self.never_hosts.insert(h);
            self.save(store);
        }
    }

    pub fn remove_never(&mut self, host: &str, store: &Store) {
        let h = normalize_host(host);
        if self.never_hosts.remove(&h) {
            self.save(store);
        }
    }

    pub fn has_exact(&self, host: &str, username: &str, password: &str) -> bool {
        let h = normalize_host(host);
        self.entries
            .iter()
            .any(|e| e.host == h && e.username == username && e.password == password)
    }

    pub fn upsert(&mut self, host: &str, username: &str, password: &str, store: &Store) {
        let h = normalize_host(host);
        if h.is_empty() || username.trim().is_empty() || password.is_empty() {
            return;
        }
        self.never_hosts.remove(&h);
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.host == h && e.username == username)
        {
            existing.password = password.to_string();
        } else {
            self.entries.push(SavedCredential {
                host: h,
                username: username.to_string(),
                password: password.to_string(),
            });
        }
        self.save(store);
    }

    pub fn remove(&mut self, host: &str, username: &str, store: &Store) {
        let h = normalize_host(host);
        self.entries
            .retain(|e| !(e.host == h && e.username == username));
        self.save(store);
    }

    pub fn find_for_host(&self, host: &str) -> Vec<SavedCredential> {
        let h = normalize_host(host);
        if h.is_empty() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|e| e.host == h)
            .cloned()
            .collect()
    }
}

pub fn normalize_host(raw: &str) -> String {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_string()
}

/// Overwrites sensitive plaintext bytes in memory before dropping them.
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized byte.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(target_os = "windows")]
fn protect_string(plain: &str) -> Option<String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    unsafe {
        let crypt = LoadLibraryW(w!("crypt32.dll")).ok()?;
        let kernel = match LoadLibraryW(w!("kernel32.dll")) {
            Ok(h) => h,
            Err(_) => {
                let _ = FreeLibrary(crypt);
                return None;
            }
        };
        let result = (|| {
            let protect_fn: unsafe extern "system" fn(
                *const DataBlob,
                *const u16,
                *const DataBlob,
                *mut core::ffi::c_void,
                *mut core::ffi::c_void,
                u32,
                *mut DataBlob,
            ) -> i32 = std::mem::transmute(GetProcAddress(crypt, s!("CryptProtectData"))?);
            let local_free: unsafe extern "system" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void =
                std::mem::transmute(GetProcAddress(kernel, s!("LocalFree"))?);

            let mut input = plain.as_bytes().to_vec();
            let in_blob = DataBlob {
                cb_data: input.len() as u32,
                pb_data: input.as_mut_ptr(),
            };
            let mut out_blob = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };
            // CRYPTPROTECT_UI_FORBIDDEN = 0x1
            let ok = protect_fn(
                &in_blob,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0x1,
                &mut out_blob,
            );
            zeroize_bytes(&mut input);
            if ok == 0 || out_blob.pb_data.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let encoded = format!("dpapi:{}", hex_encode(slice));
            local_free(out_blob.pb_data as *mut core::ffi::c_void);
            Some(encoded)
        })();
        let _ = FreeLibrary(kernel);
        let _ = FreeLibrary(crypt);
        result
    }
}

#[cfg(target_os = "windows")]
fn unprotect_string(encoded: &str) -> Option<String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    let hex = encoded.strip_prefix("dpapi:")?;
    let mut cipher = hex_decode(hex)?;
    unsafe {
        let crypt = LoadLibraryW(w!("crypt32.dll")).ok()?;
        let kernel = match LoadLibraryW(w!("kernel32.dll")) {
            Ok(h) => h,
            Err(_) => {
                let _ = FreeLibrary(crypt);
                return None;
            }
        };
        let result = (|| {
            let unprotect_fn: unsafe extern "system" fn(
                *const DataBlob,
                *mut *mut u16,
                *const DataBlob,
                *mut core::ffi::c_void,
                *mut core::ffi::c_void,
                u32,
                *mut DataBlob,
            ) -> i32 = std::mem::transmute(GetProcAddress(crypt, s!("CryptUnprotectData"))?);
            let local_free: unsafe extern "system" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void =
                std::mem::transmute(GetProcAddress(kernel, s!("LocalFree"))?);

            let in_blob = DataBlob {
                cb_data: cipher.len() as u32,
                pb_data: cipher.as_mut_ptr(),
            };
            let mut out_blob = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };
            let ok = unprotect_fn(
                &in_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0x1,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pb_data.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
            let plain = String::from_utf8(slice.to_vec()).ok();
            zeroize_bytes(slice);
            local_free(out_blob.pb_data as *mut core::ffi::c_void);
            plain
        })();
        let _ = FreeLibrary(kernel);
        let _ = FreeLibrary(crypt);
        result
    }
}

/// Encrypts `plain` with XChaCha20-Poly1305 using a 32-byte master key and a
/// fresh 24-byte random nonce (`v2:<nonce_hex>:<ciphertext_hex>`).
pub fn encrypt_v2(key: &[u8; 32], plain: &str) -> Option<String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::RngCore;

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut pt = plain.as_bytes().to_vec();
    let ct = cipher.encrypt(nonce, pt.as_ref()).ok();
    zeroize_bytes(&mut pt);
    let ct = ct?;
    Some(format!("v2:{}:{}", hex_encode(&nonce_bytes), hex_encode(&ct)))
}

/// Decrypts a `v2:<nonce_hex>:<ciphertext_hex>` XChaCha20-Poly1305 payload.
pub fn decrypt_v2(key: &[u8; 32], encoded: &str) -> Option<String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    let rest = encoded.strip_prefix("v2:")?;
    let (nonce_hex, ct_hex) = rest.split_once(':')?;
    let nonce_vec = hex_decode(nonce_hex)?;
    if nonce_vec.len() != 24 {
        return None;
    }
    let ct = hex_decode(ct_hex)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut pt = cipher.decrypt(XNonce::from_slice(&nonce_vec), ct.as_ref()).ok()?;
    let out = String::from_utf8(pt.clone()).ok();
    zeroize_bytes(&mut pt);
    out
}

#[cfg(not(target_os = "windows"))]
fn os_keychain_master_key(create_if_missing: bool) -> Option<[u8; 32]> {
    use rand::RngCore;

    let entry = keyring::Entry::new("bold-browser", "vault-master-key").ok()?;
    match entry.get_password() {
        Ok(hex) => {
            let bytes = hex_decode(&hex)?;
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Some(key);
            }
            None
        }
        Err(keyring::Error::NoEntry) if create_if_missing => {
            let mut key = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut key);
            let mut encoded = hex_encode(&key);
            let res = entry.set_password(&encoded);
            // SAFETY: overwrite temporary hex representation.
            unsafe { zeroize_bytes(encoded.as_bytes_mut()); }
            if res.is_ok() {
                Some(key)
            } else {
                zeroize_bytes(&mut key);
                None
            }
        }
        // Fail closed: if keychain is locked, denied, or unavailable, refuse.
        Err(_) => None,
    }
}

#[cfg(not(target_os = "windows"))]
fn protect_string(plain: &str) -> Option<String> {
    let mut key = os_keychain_master_key(true)?;
    let out = encrypt_v2(&key, plain);
    zeroize_bytes(&mut key);
    out
}

#[cfg(not(target_os = "windows"))]
fn unprotect_string(encoded: &str) -> Option<String> {
    if !encoded.starts_with("v2:") {
        return None;
    }
    let mut key = os_keychain_master_key(false)?;
    let out = decrypt_v2(&key, encoded);
    zeroize_bytes(&mut key);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_xchacha20_roundtrip_ciphertext_differs_and_tamper_fails() {
        let key = [0x5Au8; 32];
        let wrong_key = [0xA5u8; 32];
        let secret = "super-secret-password-123!";

        let enc1 = encrypt_v2(&key, secret).expect("encrypt v2");
        let enc2 = encrypt_v2(&key, secret).expect("encrypt v2 again");
        assert!(enc1.starts_with("v2:"));
        assert!(!enc1.contains(secret));
        assert_ne!(enc1, enc2, "fresh random nonces must produce distinct ciphertexts");
        assert_eq!(decrypt_v2(&key, &enc1).as_deref(), Some(secret));
        assert!(decrypt_v2(&wrong_key, &enc1).is_none());

        // Tamper with the ciphertext -> authentication tag must fail.
        let mut tampered = enc1.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(decrypt_v2(&key, &tampered).is_none());
    }

    #[test]
    fn dpapi_roundtrip_and_vault_ops() {
        let store = Store::open_private().unwrap();
        let mut vault = PasswordVault::default();
        vault.upsert("WWW.Example.com", "user@example.com", "s3cr3t!", &store);
        assert!(vault.has_exact("example.com", "user@example.com", "s3cr3t!"));
        assert_eq!(vault.find_for_host("www.example.com").len(), 1);
        vault.add_never("blocked.example", &store);
        assert!(vault.is_never("www.blocked.example"));

        #[cfg(target_os = "windows")]
        {
            let enc = protect_string("hello-bold").unwrap();
            assert!(enc.starts_with("dpapi:"));
            assert_ne!(enc, "hello-bold");
            assert_eq!(unprotect_string(&enc).as_deref(), Some("hello-bold"));
        }
    }
}
