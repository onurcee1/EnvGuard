use std::fs;
use std::path::{Component, Path, PathBuf};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::scanner::{self, EnvFileReport};

const MAGIC: &[u8; 8] = b"ENVG1\0\0\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 8 + SALT_LEN + NONCE_LEN;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItem {
    pub project_name: String,
    pub rel_path: String,
    pub original_path: String,
    pub sha256: String,
    pub key_count: usize,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub created_at: DateTime<Utc>,
    pub item_count: usize,
    pub items: Vec<VaultItem>,
}

#[derive(Debug, Clone)]
pub struct VaultSummary {
    pub path: PathBuf,
    pub item_count: usize,
    pub byte_size: usize,
}

fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(19_456, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn relative_vault_path(base_root: Option<&Path>, report: &EnvFileReport) -> String {
    if let Some(root) = base_root {
        if let Ok(rel) = report.path.strip_prefix(root) {
            return rel.to_string_lossy().replace('\\', "/");
        }
    }
    format!("{}/{}", report.project_name, report.file_name)
}

pub fn is_safe_relative_path(rel: &str) -> bool {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() || rel.contains('\\') {
        return false;
    }
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

pub fn backup_to_vault(
    reports: &[EnvFileReport],
    base_root: Option<&Path>,
    password: &str,
    dest_path: &Path,
) -> Result<VaultSummary, String> {
    if password.chars().count() < 8 {
        return Err("Vault password must be at least 8 characters.".to_string());
    }
    if reports.is_empty() {
        return Err("No .env files selected for backup.".to_string());
    }

    let mut items = Vec::with_capacity(reports.len());
    for report in reports {
        let content = fs::read_to_string(&report.path)
            .map_err(|e| format!("Failed to read {}: {e}", report.path.display()))?;
        let rel_path = relative_vault_path(base_root, report);
        items.push(VaultItem {
            project_name: report.project_name.clone(),
            rel_path,
            original_path: report.path.to_string_lossy().into_owned(),
            sha256: scanner::sha256_hex(content.as_bytes()),
            key_count: report.entries.len(),
            content,
        });
    }

    let payload = VaultPayload {
        created_at: Utc::now(),
        item_count: items.len(),
        items,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| format!("Cipher init error: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|_| "Encryption failed.".to_string())?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(dest_path, &out).map_err(|e| e.to_string())?;

    Ok(VaultSummary {
        path: dest_path.to_path_buf(),
        item_count: payload.item_count,
        byte_size: out.len(),
    })
}

pub fn decrypt_vault(vault_path: &Path, password: &str) -> Result<VaultPayload, String> {
    let raw = fs::read(vault_path).map_err(|e| e.to_string())?;
    if raw.len() <= HEADER_LEN || &raw[..8] != MAGIC {
        return Err("Not a valid EnvGuard (.envguard) vault file.".to_string());
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    salt.copy_from_slice(&raw[8..8 + SALT_LEN]);
    nonce_bytes.copy_from_slice(&raw[8 + SALT_LEN..HEADER_LEN]);
    let ciphertext = &raw[HEADER_LEN..];

    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| format!("Cipher init error: {e}"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
        .map_err(|_| "Decryption failed — wrong password or corrupted vault.".to_string())?;
    let zero_plain = Zeroizing::new(plaintext);
    serde_json::from_slice(&zero_plain).map_err(|e| format!("Invalid vault payload: {e}"))
}

pub fn restore_vault(
    vault_path: &Path,
    password: &str,
    target_dir: &Path,
    overwrite: bool,
) -> Result<(usize, usize), String> {
    let payload = decrypt_vault(vault_path, password)?;
    let mut restored = 0usize;
    let mut skipped = 0usize;

    for item in &payload.items {
        if !is_safe_relative_path(&item.rel_path) {
            return Err(format!("Blocked unsafe path in vault: {}", item.rel_path));
        }
        let dest = target_dir.join(&item.rel_path);
        if dest.exists() && !overwrite {
            skipped += 1;
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&dest, &item.content).map_err(|e| e.to_string())?;
        restored += 1;
    }

    Ok((restored, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_decrypts_rejects_wrong_password_and_tampering() {
        let tmp = std::env::temp_dir().join(format!("envguard_vault_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("proj")).unwrap();
        let env_file = tmp.join("proj/.env");
        fs::write(&env_file, "SECRET_TOKEN=super-secret-value\n").unwrap();

        let report = scanner::inspect_env_file(&env_file, 33).unwrap();
        let vault_path = tmp.join("backup.envguard");
        backup_to_vault(&[report], Some(&tmp), "correct-horse-99", &vault_path).unwrap();

        // Ensure ciphertext does not contain plaintext secret
        let raw = fs::read(&vault_path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("super-secret-value"));

        // Wrong password fails cleanly
        assert!(decrypt_vault(&vault_path, "wrong-password-1").is_err());

        // Valid decrypt works
        let payload = decrypt_vault(&vault_path, "correct-horse-99").unwrap();
        assert_eq!(payload.item_count, 1);
        assert_eq!(payload.items[0].rel_path, "proj/.env");

        // Restore into clean target dir
        let restore_dir = tmp.join("restored");
        let (restored, skipped) =
            restore_vault(&vault_path, "correct-horse-99", &restore_dir, false).unwrap();
        assert_eq!((restored, skipped), (1, 0));
        assert_eq!(
            fs::read_to_string(restore_dir.join("proj/.env")).unwrap(),
            "SECRET_TOKEN=super-secret-value\n"
        );

        // Tamper 1 bit and verify GCM rejects it
        let mut tampered = raw;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&vault_path, tampered).unwrap();
        assert!(decrypt_vault(&vault_path, "correct-horse-99").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_path_traversal_entries() {
        assert!(is_safe_relative_path("app/.env"));
        assert!(!is_safe_relative_path("../.env"));
        assert!(!is_safe_relative_path("/etc/.env"));
        assert!(!is_safe_relative_path("a\\..\\b"));
    }
}
