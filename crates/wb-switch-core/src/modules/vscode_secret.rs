//! Electron/Chromium Safe Storage 注入（Windows 专用）。
//!
//! 把账号会话 JSON 加密写入 `state.vscdb` 的 ItemTable，键形如
//! `secret://{"extensionId":"<ext>","key":"<key>"}`。
//!
//! 仅支持 Windows 的 Chromium/Electron 加密模型：
//! Local State `os_crypt.encrypted_key` + DPAPI → AES-256-GCM `v10`。
//!
//! 目前唯一目标是 VS Code 内的 WorkBuddy Code 扩展（`vscode_ext`）。

use std::path::{Path, PathBuf};

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, AeadCore, OsRng};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose, Engine as _};
use rusqlite::{Connection, OpenFlags};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

const V10_PREFIX: &[u8] = b"v10";

/// 一个「基于 Electron/Chromium Safe Storage」的应用目标描述符。
pub struct VscodeSafeStorageTarget {
    /// 数据根目录解析函数；返回 `None` 表示无法定位。
    pub data_dir_resolver: fn() -> Option<PathBuf>,
    /// 目标展示名（用于错误文案）。
    pub display_name: &'static str,
    /// secret key 中的 `extensionId` 字段。
    pub secret_item_prefix_extension_id: &'static str,
    /// secret key 中的 `key` 字段。
    pub secret_key: &'static str,
}

/// 构造指定目标的 ItemTable 完整 key。
pub fn secret_storage_item_key_for(target: &VscodeSafeStorageTarget) -> String {
    format!(
        r#"secret://{{"extensionId":"{}","key":"{}"}}"#,
        target.secret_item_prefix_extension_id, target.secret_key
    )
}

/// 指定目标的 state.vscdb 路径。
pub fn state_db_path_for(target: &VscodeSafeStorageTarget) -> Option<PathBuf> {
    (target.data_dir_resolver)().map(|d| d.join("User").join("globalStorage").join("state.vscdb"))
}

/// 解析指定目标的 state.vscdb 路径；优先返回已存在的候选，否则准备首选路径。
pub fn resolve_state_db_path_for(
    target: &VscodeSafeStorageTarget,
    user_data_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let root = match user_data_dir {
        Some(p) => p.to_path_buf(),
        None => (target.data_dir_resolver)()
            .ok_or_else(|| format!("无法定位 {} 数据目录", target.display_name))?,
    };
    let candidates = [
        root.join("User").join("globalStorage").join("state.vscdb"),
        root.join("globalStorage").join("state.vscdb"),
        root.join("state.vscdb"),
    ];
    if let Some(path) = candidates.iter().find(|p| p.exists()) {
        return Ok(path.clone());
    }
    let preferred = candidates[0].clone();
    if let Some(parent) = preferred.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建 globalStorage 失败: {e}"))?;
    }
    Ok(preferred)
}

/// 只挑已存在的 state.vscdb 候选路径；找不到返回 `None`，**不创建任何目录或文件**。
///
/// 只读探测（读 secret、查行存在性）必须走这里，不要复用
/// [`resolve_state_db_path_for`]——它有 `create_dir_all` 副作用，会让
/// `installed`（依赖数据目录存在性）形成自我维持的误报（issue #91）。
fn find_existing_state_db_path(root: &Path) -> Option<PathBuf> {
    [
        root.join("User").join("globalStorage").join("state.vscdb"),
        root.join("globalStorage").join("state.vscdb"),
        root.join("state.vscdb"),
    ]
    .into_iter()
    .find(|path| path.exists())
}

fn data_root_from_db(db_path: &Path) -> Result<&Path, String> {
    db_path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .ok_or_else(|| format!("无法从 db 路径推断数据目录: {}", db_path.display()))
}

fn decode_buffer_data(buffer: &serde_json::Value) -> Result<Vec<u8>, String> {
    let data_arr = buffer["data"]
        .as_array()
        .ok_or_else(|| "Secret data is not in Buffer format".to_string())?;
    let mut encrypted_bytes = Vec::with_capacity(data_arr.len());
    for (idx, v) in data_arr.iter().enumerate() {
        let n = v
            .as_u64()
            .ok_or_else(|| format!("Secret data element at index {idx} is not an integer"))?;
        if n > 255 {
            return Err(format!(
                "Secret data element at index {idx} is out of range ({n} > 255)"
            ));
        }
        encrypted_bytes.push(n as u8);
    }
    Ok(encrypted_bytes)
}

fn encode_secret_buffer(encrypted: Vec<u8>) -> Result<String, String> {
    let buffer_json = serde_json::json!({
        "type": "Buffer",
        "data": encrypted
    });
    serde_json::to_string(&buffer_json).map_err(|e| format!("Failed to serialize Buffer: {e}"))
}

fn get_local_state_path(data_root: &Path) -> Result<PathBuf, String> {
    let path = data_root.join("Local State");
    if path.exists() {
        Ok(path)
    } else {
        Err(format!("未找到 Local State: {}", path.display()))
    }
}

fn dpapi_decrypt(encrypted: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let data_in = CRYPT_INTEGER_BLOB {
            cbData: encrypted.len() as u32,
            pbData: encrypted.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        CryptUnprotectData(&data_in, None, None, None, None, 0, &mut data_out)
            .map_err(|e| format!("DPAPI CryptUnprotectData failed: {e}"))?;
        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err("DPAPI returned empty data".to_string());
        }
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(HLOCAL(data_out.pbData as _));
        Ok(result)
    }
}

fn get_windows_encryption_key(data_root: &Path) -> Result<Vec<u8>, String> {
    let local_state = get_local_state_path(data_root)?;
    let text =
        std::fs::read_to_string(&local_state).map_err(|e| format!("读取 Local State 失败: {e}"))?;
    let json: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析 Local State 失败: {e}"))?;
    let encrypted_key_b64 = json["os_crypt"]["encrypted_key"]
        .as_str()
        .ok_or_else(|| "Local State 缺少 os_crypt.encrypted_key".to_string())?;
    let encrypted_key_bytes = general_purpose::STANDARD
        .decode(encrypted_key_b64)
        .map_err(|e| format!("Base64 decode failed for encrypted_key: {e}"))?;
    if encrypted_key_bytes.len() < 6 {
        return Err("encrypted_key data too short".to_string());
    }
    let prefix = String::from_utf8_lossy(&encrypted_key_bytes[..5]);
    if prefix != "DPAPI" {
        return Err(format!("encrypted_key prefix is not DPAPI, got: {prefix}"));
    }
    dpapi_decrypt(&encrypted_key_bytes[5..])
}

fn decrypt_windows_gcm_v10(key: &[u8], encrypted: &[u8]) -> Result<Vec<u8>, String> {
    if encrypted.len() < 31 {
        return Err("ciphertext too short for AES-GCM".to_string());
    }
    if &encrypted[..3] != V10_PREFIX {
        return Err(format!(
            "Unexpected ciphertext prefix: {:?}",
            &encrypted[..3]
        ));
    }
    let nonce_bytes = &encrypted[3..15];
    let ciphertext = &encrypted[15..];
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("AES-GCM decryption failed: {e}"))
}

fn encrypt_windows_gcm_v10(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| format!("AES-GCM encryption failed: {e}"))?;
    let mut result = Vec::with_capacity(3 + nonce.len() + ciphertext.len());
    result.extend_from_slice(V10_PREFIX);
    result.extend_from_slice(&nonce);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

fn decrypt_secret_payload(encrypted: &[u8], data_root: &Path) -> Result<Vec<u8>, String> {
    let key = get_windows_encryption_key(data_root)?;
    decrypt_windows_gcm_v10(&key, encrypted)
}

fn encrypt_secret_payload(plaintext: &[u8], data_root: &Path) -> Result<Vec<u8>, String> {
    let key = get_windows_encryption_key(data_root)?;
    encrypt_windows_gcm_v10(&key, plaintext)
}

fn decode_secret_storage_value(raw_value: &str, data_root: &Path) -> Result<String, String> {
    let parsed: serde_json::Value = match serde_json::from_str(raw_value) {
        Ok(value) => value,
        Err(_) => return Ok(raw_value.to_string()),
    };
    if parsed.get("data").is_some() {
        let encrypted_bytes = decode_buffer_data(&parsed)?;
        let decrypted = decrypt_secret_payload(&encrypted_bytes, data_root)?;
        return String::from_utf8(decrypted)
            .map_err(|e| format!("Decrypted data is not valid UTF-8: {e}"));
    }
    if let Some(value) = parsed.as_str() {
        return Ok(value.to_string());
    }
    Ok(raw_value.to_string())
}

/// 读取并解密指定目标的 secret（明文 JSON 字符串）。
///
/// 只读探测：即使 db 不存在也只返回 `Ok(None)`，绝不创建目录或文件（issue #91）。
pub fn read_secret_for(
    target: &VscodeSafeStorageTarget,
    user_data_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    let root = match user_data_dir {
        Some(p) => p.to_path_buf(),
        None => (target.data_dir_resolver)()
            .ok_or_else(|| format!("无法定位 {} 数据目录", target.display_name))?,
    };
    let Some(db_path) = find_existing_state_db_path(&root) else {
        return Ok(None);
    };
    let data_root = data_root_from_db(&db_path)?.to_path_buf();
    let conn = Connection::open(&db_path).map_err(|e| format!("打开 state.vscdb 失败: {e}"))?;
    let key = secret_storage_item_key_for(target);
    let raw_value: Option<String> = match conn.query_row(
        "SELECT value FROM ItemTable WHERE key = ?1",
        [key.as_str()],
        |row| row.get(0),
    ) {
        Ok(value) => Some(value),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(err) => return Err(format!("查询 {} secret 失败: {err}", target.display_name)),
    };
    match raw_value {
        Some(value) => decode_secret_storage_value(&value, &data_root).map(Some),
        None => Ok(None),
    }
}

/// 目标 `state.vscdb` 中是否存在该 secret 行（只读查询、**不解密**）。
///
/// 与 [`resolve_state_db_path_for`] 的关键差异：**不创建任何目录或文件**——
/// 三个候选路径都不存在时直接返回 `Ok(false)`（`resolve_state_db_path_for` 会
/// `create_dir_all`，不能用于只读探测）。
pub fn has_secret_row_for(
    target: &VscodeSafeStorageTarget,
    user_data_dir: Option<&Path>,
) -> Result<bool, String> {
    let root = match user_data_dir {
        Some(path) => path.to_path_buf(),
        None => match (target.data_dir_resolver)() {
            Some(dir) => dir,
            None => return Ok(false),
        },
    };
    let Some(db_path) = find_existing_state_db_path(&root) else {
        return Ok(false);
    };
    // 只读打开：避免在「文件不存在」等边缘情况下由 SQLite 兜底新建空库。
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("打开 state.vscdb 失败: {e}"))?;
    let key = secret_storage_item_key_for(target);
    match conn.query_row(
        "SELECT 1 FROM ItemTable WHERE key = ?1 LIMIT 1",
        [key.as_str()],
        |row| row.get::<_, i64>(0),
    ) {
        Ok(_) => Ok(true),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
        // 空库 / 尚未初始化 ItemTable：按「无该行」处理，不是失败。
        Err(err) if is_missing_table_error(&err) => Ok(false),
        Err(err) => Err(format!("查询 {} secret 行失败: {err}", target.display_name)),
    }
}

/// SQLite「表不存在」（`no such table`）：空库或尚未初始化 ItemTable。
fn is_missing_table_error(err: &rusqlite::Error) -> bool {
    err.to_string()
        .to_ascii_lowercase()
        .contains("no such table")
}

/// 加密并写入指定目标 secret。
pub fn inject_secret_for(
    target: &VscodeSafeStorageTarget,
    plaintext: &str,
    user_data_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let db_path = resolve_state_db_path_for(target, user_data_dir)?;
    let data_root = data_root_from_db(&db_path)?.to_path_buf();
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建 state.vscdb 父目录失败: {e}"))?;
    }
    let conn = Connection::open(&db_path).map_err(|e| format!("打开 state.vscdb 失败: {e}"))?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT PRIMARY KEY, value TEXT)",
        [],
    )
    .map_err(|e| format!("初始化 ItemTable 失败: {e}"))?;

    let db_key = secret_storage_item_key_for(target);
    let encrypted = encrypt_secret_payload(plaintext.as_bytes(), &data_root)?;
    let buffer_str = encode_secret_buffer(encrypted)?;
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        rusqlite::params![db_key, buffer_str],
    )
    .map_err(|e| format!("写入 state.vscdb 失败: {e}"))?;

    // 写后校验：行存在且为 Buffer JSON
    let written: String = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [db_key.as_str()],
            |row| row.get(0),
        )
        .map_err(|e| format!("写后校验失败: {e}"))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&written).map_err(|e| format!("写后校验 JSON 失败: {e}"))?;
    if parsed.get("type").and_then(|v| v.as_str()) != Some("Buffer") {
        return Err("写后校验失败：value 不是 Buffer".to_string());
    }
    Ok(db_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_target() -> VscodeSafeStorageTarget {
        VscodeSafeStorageTarget {
            data_dir_resolver: || None,
            display_name: "Test",
            secret_item_prefix_extension_id: "tencent-cloud.coding-copilot",
            secret_key: "Tencent-Cloud.coding-copilot.new.accessToken",
        }
    }

    #[test]
    fn secret_key_matches_verified_format() {
        let key = secret_storage_item_key_for(&test_target());
        assert_eq!(
            key,
            r#"secret://{"extensionId":"tencent-cloud.coding-copilot","key":"Tencent-Cloud.coding-copilot.new.accessToken"}"#
        );
    }

    #[test]
    fn resolve_prefers_existing_candidate() {
        let dir = std::env::temp_dir().join(format!("wb-vscdb-path-test-{}", uuid::Uuid::new_v4()));
        let db = dir.join("User").join("globalStorage").join("state.vscdb");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, b"").unwrap();
        let resolved = resolve_state_db_path_for(&test_target(), Some(&dir)).unwrap();
        assert_eq!(resolved, db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `has_secret_row_for`：只看 key 是否存在（有行 / 无行 / 无文件三态），
    /// 且不读值、不解密、不创建任何目录或文件。
    #[test]
    fn has_secret_row_detects_row_without_creating_files() {
        let target = test_target();
        let dir = std::env::temp_dir().join(format!("wb-secret-row-test-{}", uuid::Uuid::new_v4()));
        let db = dir.join("User").join("globalStorage").join("state.vscdb");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();

        // ① 库文件不存在 → false，且不得顺手创建目录/文件
        assert!(!has_secret_row_for(&target, Some(&dir)).unwrap());
        assert!(!db.exists(), "只读探测不得创建 state.vscdb");

        let missing_root = dir.join("no-such-data-dir");
        assert!(!has_secret_row_for(&target, Some(&missing_root)).unwrap());
        assert!(!missing_root.exists(), "只读探测不得创建数据目录");

        // ①b 空库（0 字节文件）：ItemTable 尚未初始化 → false，且不得报错
        std::fs::write(&db, b"").unwrap();
        assert!(!has_secret_row_for(&target, Some(&dir)).unwrap());

        // ② 表存在但无该 key → false
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable (key, value) VALUES ('other', 'x')",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(!has_secret_row_for(&target, Some(&dir)).unwrap());

        // ③ 有该 key → true（值是不可解密的占位串，证明只查存在性、不走解密）
        let key = secret_storage_item_key_for(&target);
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?1, 'not-a-ciphertext')",
            [key.as_str()],
        )
        .unwrap();
        drop(conn);
        assert!(has_secret_row_for(&target, Some(&dir)).unwrap());

        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 回归 issue #91：只读探测（`read_secret_for`）不得有任何建目录副作用，
    /// 否则 `installed` 会把探测自建的空数据目录误判为「已接入」，且用户删掉后
    /// 下次探测又会重建，形成自我维持的误报。
    #[test]
    fn read_secret_probe_creates_nothing() {
        let target = test_target();
        let base = std::env::temp_dir().join(format!("wb-readonly-probe-{}", uuid::Uuid::new_v4()));

        for (label, root) in [
            ("数据目录整体缺失", base.join("missing")),
            ("目录存在但无 globalStorage", base.join("empty-root")),
        ] {
            if label.ends_with("无 globalStorage") {
                std::fs::create_dir_all(&root).unwrap();
            }
            assert_eq!(
                read_secret_for(&target, Some(&root)).unwrap(),
                None,
                "{label}: 无 db 时应返回 Ok(None)"
            );
            assert!(!root.join("User").exists(), "{label}: 不得创建 User/");
            assert!(
                !root.join("User").join("globalStorage").exists(),
                "{label}: 不得创建 User/globalStorage/"
            );
            assert!(
                !root.join("globalStorage").exists(),
                "{label}: 不得创建 globalStorage/"
            );
            assert!(
                !root.join("state.vscdb").exists(),
                "{label}: 不得创建 state.vscdb"
            );
        }

        std::fs::remove_dir_all(base).ok();
    }

    /// 回归 issue #91（写入路径不受影响）：db 不存在时注入仍会自动准备目录并写库成功。
    #[test]
    fn inject_still_prepares_directory() {
        let target = test_target();
        let dir = std::env::temp_dir().join(format!("wb-inject-mkdir-{}", uuid::Uuid::new_v4()));
        let plaintext = r#"{"token":"tok","accessToken":"uid+tok"}"#;
        let result = inject_secret_for(&target, plaintext, Some(&dir));
        // Windows 上加密依赖系统 Safe Storage，无该条目会失败；只断言目录已准备好。
        let db = dir.join("User").join("globalStorage").join("state.vscdb");
        if result.is_ok() {
            assert!(db.exists(), "注入应创建 state.vscdb");
            let read = read_secret_for(&target, Some(&dir)).unwrap();
            assert_eq!(read.as_deref(), Some(plaintext));
        } else {
            assert!(
                db.parent().map(|p| p.exists()).unwrap_or(false),
                "注入路径解析应准备 globalStorage 目录"
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
