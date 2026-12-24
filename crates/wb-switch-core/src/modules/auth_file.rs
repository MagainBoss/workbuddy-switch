//! 官方认证文件 `workbuddy-desktop.info` 的路径与读写（四段 JSON）。
//!
//! 对照 server.py `auth_file_path` / `workbuddy_app_path` / `read_auth_file` /
//! `import_from_auth_file`。切换写入（build_account_obj / build_auth_obj /
//! write_account_to_auth_file）在阶段 2 随 switch.rs 落地。

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::modules::account::{
    enterprise_id_of, get_str, load_accounts, secret_value, upsert_account, variant_of,
};
use crate::modules::config::{
    atomic_write_with_default_mode, backup_dir, norm_ts, now_ms, utc_iso,
};
use crate::modules::variant::{auth_logout_marker_path, WbVariant};

/// 与官方 App（proper-lockfile）争用认证文件的等待上限与陈旧阈值。
const APP_LOCK_WAIT: Duration = Duration::from_secs(2);
const APP_LOCK_STALE: Duration = Duration::from_secs(10);
const APP_LOCK_POLL: Duration = Duration::from_millis(50);

/// WorkBuddy 官方认证文件路径（按档位解析：5.13+ 已迁移时是新位置，否则是旧位置）。
pub fn auth_file_path(variant: WbVariant) -> PathBuf {
    variant.auth_file_path()
}

/// 与官方 App 同名的目录锁 `.<文件名>.workbuddy.lock`：App 用 proper-lockfile 维护它。
///
/// 写入认证文件前先拿到这把锁，避免和运行中的 App 并发刷新 / 写盘互相踩踏；陈旧目录
/// （超过 10 秒）按 App 同款策略接管。Drop 时删除锁目录。
struct AppAuthLock {
    dir: PathBuf,
}

impl Drop for AppAuthLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn acquire_app_auth_lock(auth_path: &Path) -> Result<AppAuthLock, String> {
    let parent = auth_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("无法创建 WorkBuddy 认证目录：{error}"))?;
    let file_name = auth_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let lock_dir = parent.join(format!(".{file_name}.workbuddy.lock"));
    let deadline = Instant::now() + APP_LOCK_WAIT;
    loop {
        match std::fs::create_dir(&lock_dir) {
            Ok(()) => return Ok(AppAuthLock { dir: lock_dir }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::metadata(&lock_dir)
                    .and_then(|meta| meta.modified())
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .is_some_and(|age| age > APP_LOCK_STALE);
                if stale {
                    let _ = std::fs::remove_dir(&lock_dir);
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err("WorkBuddy 正在写入它的登录态，请稍后再试".to_string());
                }
                std::thread::sleep(APP_LOCK_POLL);
            }
            Err(error) => return Err(format!("无法锁定 WorkBuddy 认证文件：{error}")),
        }
    }
}

/// 一次拿齐多个认证文件的 App 同款锁（5.13 前两处都写时会有两个目标）。
///
/// 路径去重后按字典序获取，避免不同调用以相反顺序加锁互相死等；任一目标获取失败时
/// 已拿到的锁随 `Vec` 一同 Drop 释放。
fn acquire_app_auth_locks(targets: &[PathBuf]) -> Result<Vec<AppAuthLock>, String> {
    let mut unique: Vec<PathBuf> = Vec::new();
    for path in targets {
        if !unique.contains(path) {
            unique.push(path.clone());
        }
    }
    unique.sort();
    let mut locks = Vec::with_capacity(unique.len());
    for path in &unique {
        locks.push(acquire_app_auth_lock(path)?);
    }
    Ok(locks)
}

/// WorkBuddy 应用路径（按档位）。
pub fn workbuddy_app_path(variant: WbVariant) -> PathBuf {
    #[cfg(target_os = "macos")]
    return crate::modules::process::macos_workbuddy_app_path(variant);

    #[cfg(target_os = "windows")]
    {
        // 探测顺序：运行进程 Path → 缓存 → 注册表 → 环境变量/盘符扫描。
        // 都找不到时返回 LOCALAPPDATA 默认路径，供启动失败文案写出尝试路径。
        if let Some(exe) = crate::modules::process::windows_workbuddy_exe_path(variant) {
            return exe;
        }
        crate::modules::process::windows_default_app_path(variant)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return variant.linux_app_path();
}

/// 读取认证文件 JSON；不存在或解析失败返回 None。
pub fn read_auth_file(variant: WbVariant) -> Option<Value> {
    read_auth_file_at(&auth_file_path(variant))
}

/// 读取指定路径的认证文件（单测注入临时登录态文件用）。
pub fn read_auth_file_at(path: &Path) -> Option<Value> {
    if !path.exists() {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// 官方认证文件里当前账号的凭据快照。
///
/// 只用于「账号库与客户端谁持有更新一代凭据」的判定：`access_token` / `refresh_token`
/// 可能是明文串，也可能是 WorkBuddy 5.6 的加密信封对象，调用方必须按形态区分处理。
#[derive(Debug, Clone)]
pub struct AuthCredentialSnapshot {
    pub uid: String,
    /// 企业账号 ID（个人版为空）。同一 uid 可以同时有个人版与企业版登录，匹配时不能只看 uid。
    pub enterprise_id: Option<String>,
    pub access_token: Value,
    pub refresh_token: Value,
    pub expires_at: Option<i64>,
    pub refresh_expires_at: Option<i64>,
    /// 客户端最后一次写入文件的时间（`auth.lastRefreshTime`）。
    pub refreshed_at: Option<i64>,
    /// 退出标记存在时客户端认为未登录：此时文件里的凭据既不该被采纳，也不该被写回。
    pub logged_out: bool,
}

/// 读取某档位官方认证文件的凭据快照（不含该账号时返回 None）。
pub fn credential_snapshot(variant: WbVariant) -> Option<AuthCredentialSnapshot> {
    credential_snapshot_at(&auth_file_path(variant))
}

/// 从指定路径读取凭据快照（单测注入临时认证文件用）。
pub fn credential_snapshot_at(path: &Path) -> Option<AuthCredentialSnapshot> {
    let root = read_auth_file_at(path)?;
    let account = root.get("account")?;
    let uid = get_str(account, "uid").or_else(|| get_str(account, "id"))?;
    let auth = root.get("auth").cloned().unwrap_or_else(|| json!({}));
    let enterprise_id = get_str(account, "enterpriseId")
        .or_else(|| get_str(account, "enterprise_id"))
        .or_else(|| root.get("profile_raw").and_then(enterprise_id_of));
    Some(AuthCredentialSnapshot {
        uid,
        enterprise_id,
        access_token: auth.get("accessToken").cloned().unwrap_or(Value::Null),
        refresh_token: auth.get("refreshToken").cloned().unwrap_or(Value::Null),
        expires_at: norm_ts(auth.get("expiresAt").or_else(|| root.get("expiresAt"))),
        refresh_expires_at: norm_ts(
            auth.get("refreshExpiresAt")
                .or_else(|| root.get("refreshExpiresAt")),
        ),
        refreshed_at: norm_ts(
            auth.get("lastRefreshTime")
                .or_else(|| root.get("lastRefreshTime")),
        ),
        logged_out: auth_logout_marker_path(path).exists(),
    })
}

/// 把认证文件里客户端写入的那一代凭据对齐进账号库（切换 / 写入前调用）。
///
/// 官方 App 也会续期并把最新凭据写进认证文件：
/// - **明文一代**：可能是 App 刷新后的新 token，切走前必须收进账号库，否则下一次切回
///   仍写出被轮转掉的旧 refresh token；
/// - **字段级加密信封**（WorkBuddy 5.6+）：本应用解不开，但必须原样留档到 `client_auth`，
///   写入目标账号时优先使用它，否则客户端那条 refresh 链已被服务端吊销，表现就是
///   「刚切过去就掉登录」。
///
/// 只采纳不旧于账号库的一代（按 `refreshedAt` / `lastRefreshTime` 比较），避免把账号库
/// 里更新的一代降级回旧值。
fn apply_snapshot_to_account(account: &mut Value, snapshot: &AuthCredentialSnapshot) -> bool {
    if snapshot.logged_out {
        return false;
    }
    if get_str(account, "uid").as_deref() != Some(snapshot.uid.as_str()) {
        return false;
    }
    // 个人版与企业版可以共享 uid：认证文件带了企业 ID 时必须一致才能覆盖。
    // 文件没带企业 ID（个人版 / 旧格式）时由调用方按唯一候选定位，不再重复拦截。
    if let Some(snap_enterprise) = snapshot.enterprise_id.as_deref() {
        if snap_enterprise != enterprise_id_of(account).unwrap_or_default() {
            return false;
        }
    }
    let file_ts = snapshot.refreshed_at.unwrap_or(0);
    let store_ts = norm_ts(account.get("refreshedAt"))
        .or_else(|| norm_ts(account.get("createdAt")))
        .unwrap_or(0);
    // 账号库里的新一代（刚扫码登录 / 刚导入）比认证文件里的旧一代更新时，不接受旧值。
    if store_ts > 0 && file_ts < store_ts {
        return false;
    }
    let plain_access = snapshot
        .access_token
        .as_str()
        .is_some_and(|value| !value.trim().is_empty());
    let plain_refresh = snapshot
        .refresh_token
        .as_str()
        .is_some_and(|value| !value.trim().is_empty());
    let envelope_access = matches!(
        &snapshot.access_token,
        Value::Object(map) if map.contains_key("$wbEncrypted")
    );
    if !plain_access && !envelope_access {
        return false;
    }
    let before = account.clone();
    if plain_access && plain_refresh {
        account["access_token"] = snapshot.access_token.clone();
        account["refresh_token"] = snapshot.refresh_token.clone();
        if let Some(expires_at) = snapshot.expires_at {
            account["expiresAt"] = json!(expires_at);
        }
        if let Some(refresh_expires_at) = snapshot.refresh_expires_at.or(snapshot.expires_at) {
            account["refreshExpiresAt"] = json!(refresh_expires_at);
        }
        account["refreshedAt"] = json!(snapshot.refreshed_at.unwrap_or_else(now_ms));
        // 明文一代重新成为唯一真源，客户端信封留档与旧刷新错误一并清掉。
        if let Some(map) = account.as_object_mut() {
            map.remove("client_auth");
            for key in [
                "needs_relogin",
                "needs_relogin_reason",
                "refresh_failures",
                "last_refresh_error",
                "last_refresh_error_at",
                "next_refresh_at",
            ] {
                map.remove(key);
            }
        }
    } else {
        let client = json!({
            "accessToken": snapshot.access_token,
            "refreshToken": snapshot.refresh_token,
            "expiresAt": snapshot.expires_at,
            "refreshExpiresAt": snapshot.refresh_expires_at,
            "lastRefreshTime": snapshot.refreshed_at,
        });
        if account.get("client_auth") == Some(&client) {
            return false;
        }
        account["client_auth"] = client;
    }
    *account != before
}

/// 从指定认证文件捕获当前登录账号的最新凭据并写回账号库，返回更新后的账号记录。
fn capture_credentials_at(path: &Path, variant: WbVariant) -> Option<Value> {
    let snapshot = credential_snapshot_at(path)?;
    if snapshot.logged_out || snapshot.uid.trim().is_empty() {
        return None;
    }
    // 按「档位 + uid + 企业 ID」定位：两个档位、个人 / 企业记录可能共享 uid，
    // 只按 uid 查找会串档并覆盖错账号的凭据。
    let snapshot_enterprise = snapshot.enterprise_id.clone().unwrap_or_default();
    let mut candidates: Vec<Value> = load_accounts()
        .into_iter()
        .filter(|acc| {
            variant_of(acc) == variant
                && get_str(acc, "uid").as_deref() == Some(snapshot.uid.as_str())
        })
        .collect();
    let exact = candidates
        .iter()
        .position(|acc| enterprise_id_of(acc).unwrap_or_default() == snapshot_enterprise);
    let mut account = match exact {
        Some(index) => candidates.swap_remove(index),
        // 旧认证文件可能没写 enterpriseId：只有唯一候选时按它处理，多个候选时保守跳过。
        None if snapshot.enterprise_id.is_none() && candidates.len() == 1 => candidates.remove(0),
        None => return None,
    };
    if !apply_snapshot_to_account(&mut account, &snapshot) {
        return None;
    }
    let _ = upsert_account(&account);
    Some(account)
}

/// 从当前档位的官方认证文件捕获最新一代凭据（明文或加密信封）并同步进账号库。
pub fn capture_current_app_credentials(variant: WbVariant) -> Option<Value> {
    capture_credentials_at(&auth_file_path(variant), variant)
}

/// 兼容旧调用名：现在同时捕获明文一代与客户端加密信封。
pub fn adopt_client_credentials(variant: WbVariant) -> Option<Value> {
    capture_current_app_credentials(variant)
}

/// 切换前备份当前认证文件，返回备份路径。对照 server.py `backup_auth_file`。
pub fn backup_auth_file(variant: WbVariant) -> Option<PathBuf> {
    let path = auth_file_path(variant);
    if !path.exists() {
        return None;
    }
    let dir = backup_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let ts = utc_iso();
    let dest = dir.join(variant.backup_file_name(&ts));
    std::fs::copy(&path, &dest).ok()?;
    Some(dest)
}

/// 从账号库记录构造官方 account 字段。对照 server.py `build_account_obj`。
pub fn build_account_obj(acc: &Value) -> Value {
    let mut obj: Map<String, Value> = match acc.get("profile_raw") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    obj.insert(
        "uid".to_string(),
        acc.get("uid").cloned().unwrap_or_else(|| json!("")),
    );
    obj.insert(
        "nickname".to_string(),
        acc.get("nickname").cloned().unwrap_or_else(|| json!("")),
    );
    // 企业身份来自账号记录解析出的顶层字段（profile_raw 可能缺），写回时补上，
    // 避免企业账号切回后变成个人账号。
    if !obj.contains_key("enterpriseId") && !obj.contains_key("enterprise_id") {
        if let Some(enterprise_id) = enterprise_id_of(acc) {
            obj.insert("enterpriseId".to_string(), json!(enterprise_id));
        }
    }
    if !obj.contains_key("enterpriseName") && !obj.contains_key("enterprise_name") {
        if let Some(enterprise_name) =
            get_str(acc, "enterpriseName").or_else(|| get_str(acc, "enterprise_name"))
        {
            obj.insert("enterpriseName".to_string(), json!(enterprise_name));
        }
    }
    setdefault(&mut obj, "type", json!("personal"));
    setdefault(&mut obj, "accountType", json!(""));
    setdefault(&mut obj, "idp", json!(""));
    setdefault(&mut obj, "oneidAccountId", json!(""));
    setdefault(&mut obj, "areaInfoComplete", json!(false));
    setdefault(&mut obj, "isCurrentOneIdEnterprise", json!(false));
    setdefault(&mut obj, "isCurrentOneIdPersonal", json!(false));
    setdefault(&mut obj, "isFirstLogin", json!(false));
    setdefault(&mut obj, "isCreator", json!(false));
    setdefault(&mut obj, "isAdmin", json!(false));
    setdefault(&mut obj, "uin", json!(""));
    setdefault(&mut obj, "phoneNumber", json!(""));
    setdefault(&mut obj, "lastLogin", json!(true));
    setdefault(&mut obj, "pluginEnabled", json!(true));
    setdefault(
        &mut obj,
        "deployStatus",
        json!({"statusCode": 0, "statusMsg": "", "detailMsg": ""}),
    );
    setdefault(
        &mut obj,
        "sso",
        json!({"domain": "", "domainModifiedTimes": 0}),
    );
    Value::Object(obj)
}

/// 从账号库记录构造官方 auth 字段。对照 server.py `build_auth_obj`。
pub fn build_auth_obj(acc: &Value) -> Value {
    let mut obj: Map<String, Value> = Map::new();
    let raw = acc.get("auth_raw");
    if let Some(Value::Object(m)) = raw {
        let inner = match m.get("auth") {
            Some(Value::Object(im)) => im.clone(),
            _ => m.clone(),
        };
        obj.extend(inner);
    }
    let token_type = acc
        .get("token_type")
        .and_then(|v| v.as_str())
        .unwrap_or("Bearer")
        .to_string();
    let expires_at = acc.get("expiresAt").and_then(|v| v.as_i64());
    let now = now_ms();

    // token 可能是明文字符串或 WorkBuddy 5.6 加密信封：信封必须原样写回，
    // 由 WorkBuddy 读取时自行解密（同一 keyblob）。降级为空串会静默毁掉登录态。
    obj.insert(
        "accessToken".to_string(),
        secret_value(acc, "access_token").unwrap_or_else(|| json!("")),
    );
    obj.insert(
        "refreshToken".to_string(),
        secret_value(acc, "refresh_token").unwrap_or_else(|| json!("")),
    );
    obj.insert("tokenType".to_string(), token_type.into());
    obj.insert(
        "domain".to_string(),
        get_str(acc, "domain").unwrap_or_default().into(),
    );
    obj.insert("lastRefreshTime".to_string(), json!(now));
    setdefault(
        &mut obj,
        "scope",
        json!("openid profile offline_access email"),
    );

    if let Some(expires_at) = expires_at {
        obj.insert("expiresAt".to_string(), json!(expires_at));
        obj.insert(
            "expiresIn".to_string(),
            json!(((expires_at - now) / 1000).max(0)),
        );
        // refresh token 的有效期以账号库为准：`auth_raw` 里是导入当时的旧值，
        // 每次续期都会往后滚动，沿用旧值会让客户端以为 refresh 会话已经到期。
        let refresh_exp = acc
            .get("refreshExpiresAt")
            .and_then(|v| v.as_i64())
            .or_else(|| {
                raw.and_then(|r| r.get("refreshExpiresAt"))
                    .and_then(|v| v.as_i64())
            })
            .unwrap_or(expires_at);
        obj.insert("refreshExpiresAt".to_string(), json!(refresh_exp));
        obj.insert(
            "refreshExpiresIn".to_string(),
            json!(((refresh_exp - now) / 1000).max(0)),
        );
    } else {
        setdefault(&mut obj, "expiresIn", json!(0));
        setdefault(&mut obj, "refreshExpiresIn", json!(0));
    }
    setdefault(&mut obj, "notBeforePolicy", json!(0));
    setdefault(&mut obj, "sessionState", json!(""));
    // 客户端自己续期过（`client_auth`，加密信封）时，写回它那一代而不是账号库的明文：
    // 信封只能由 WorkBuddy 解密，写回旧明文会让客户端那条 refresh 链被服务端吊销。
    if let Some(client) = acc.get("client_auth").and_then(|v| v.as_object()) {
        for (from, to) in [
            ("accessToken", "accessToken"),
            ("refreshToken", "refreshToken"),
        ] {
            if let Some(value) = client.get(from) {
                obj.insert(to.to_string(), value.clone());
            }
        }
        // 客户端文件的语义：expiresIn / refreshExpiresIn 是相对 lastRefreshTime 的剩余秒数；
        // 写回时保留客户端的 lastRefreshTime，并用同一基准计算，否则客户端会以为会话已过期。
        let client_last_refresh = client
            .get("lastRefreshTime")
            .and_then(Value::as_i64)
            .unwrap_or(now);
        match client.get("expiresAt").and_then(Value::as_i64) {
            Some(expires_at) => {
                obj.insert("expiresAt".to_string(), json!(expires_at));
                obj.insert(
                    "expiresIn".to_string(),
                    json!(((expires_at - client_last_refresh) / 1000).max(0)),
                );
            }
            None => {
                // 客户端一代缺到期时间：不能沿用账号库旧明文的到期时间。
                obj.remove("expiresAt");
                obj.remove("expiresIn");
            }
        }
        match client.get("refreshExpiresAt").and_then(Value::as_i64) {
            Some(refresh_exp) => {
                obj.insert("refreshExpiresAt".to_string(), json!(refresh_exp));
                obj.insert(
                    "refreshExpiresIn".to_string(),
                    json!(((refresh_exp - client_last_refresh) / 1000).max(0)),
                );
            }
            None => {
                obj.remove("refreshExpiresAt");
                obj.remove("refreshExpiresIn");
            }
        }
        obj.insert(
            "lastRefreshTime".to_string(),
            client
                .get("lastRefreshTime")
                .cloned()
                .unwrap_or_else(|| json!(now)),
        );
    }
    Value::Object(obj)
}

/// 把账号写入官方认证文件（App 同款目录锁 + 原子写 + 写后校验）。
///
/// 写入目标由 [`WbVariant::auth_file_write_targets`] 决定：5.13+ 已迁移时只写新位置；
/// 只有旧位置有状态时只写旧位置；两处都没有时新旧两份都写。对照 server.py
/// `write_account_to_auth_file`。
pub fn write_account_to_auth_file(acc: &Value, variant: WbVariant) -> Result<(), String> {
    let result = write_account_to_auth_file_targets(acc, &variant.auth_file_write_targets());
    if result.is_ok() {
        cleanup_stray_modern_auth(variant);
    }
    result
}

/// 清理国际版新位置里没有迁移标记的残留登录文件。
///
/// AI 5.12.5 的客户端固定读旧位置；旧版本本工具误写到 `~/.workbuddy-ai/auth` 的
/// 明文文件不仅客户端不读，还会在未来客户端升级 5.13 执行迁移时被当成「新位置已有
/// 状态」而跳过从旧位置复制，留下过期一代。下次写入 / 切换时顺手清掉（仅限无
/// `.migrated` 标记的 AI 档位；有标记说明已是客户端新布局，绝不删除）。
fn cleanup_stray_modern_auth(variant: WbVariant) {
    remove_stray_modern_auth_at(
        variant,
        &variant.auth_file_path_modern(),
        &variant.auth_file_path_legacy(),
    );
}

fn remove_stray_modern_auth_at(variant: WbVariant, modern: &Path, legacy: &Path) {
    if variant != WbVariant::Ai || modern == legacy {
        return;
    }
    if crate::modules::variant::auth_migrated_marker_path(modern).exists() {
        return;
    }
    let _ = std::fs::remove_file(modern);
    let _ = std::fs::remove_file(auth_logout_marker_path(modern));
}

/// 按给定目标集合写入（一次持锁写完所有目标；任一目标失败即返回错误，不报成功）。
fn write_account_to_auth_file_targets(acc: &Value, targets: &[PathBuf]) -> Result<(), String> {
    let _locks = acquire_app_auth_locks(targets)?;
    for path in targets {
        write_account_to_auth_file_locked(acc, path)?;
    }
    Ok(())
}

/// 刷新成功后写回：在 App 同款锁内重新读取当前认证文件，确认它仍是我们刚消费掉的
/// 那一代，再整体写回；返回是否真的写入。
///
/// 不能在锁外先查快照再调 `write_account_to_auth_file`：中间客户端若抢先续期并写入
/// 加密信封，本进程会用明文刷新结果覆盖掉客户端最新一代，直接导致掉登录。
pub fn write_account_to_auth_file_if_same_generation(
    acc: &Value,
    variant: WbVariant,
    previous_access_token: Option<&Value>,
) -> Result<bool, String> {
    let targets = variant.auth_file_write_targets();
    let _locks = acquire_app_auth_locks(&targets)?;
    let active = auth_file_path(variant);
    let Some(snapshot) = credential_snapshot_at(&active) else {
        return Ok(false);
    };
    if snapshot.logged_out {
        return Ok(false);
    }
    if get_str(acc, "uid").as_deref() != Some(snapshot.uid.as_str()) {
        return Ok(false);
    }
    if enterprise_id_of(acc).unwrap_or_default()
        != snapshot.enterprise_id.clone().unwrap_or_default()
    {
        return Ok(false);
    }
    let same_generation = match previous_access_token {
        Some(previous) => &snapshot.access_token == previous,
        None => snapshot.access_token.is_null(),
    };
    if !same_generation {
        return Ok(false);
    }
    for path in &targets {
        write_account_to_auth_file_locked(acc, path)?;
    }
    cleanup_stray_modern_auth(variant);
    Ok(true)
}

/// 切换专用：拿锁后先把当前 App 登录态（明文 / 加密信封）收进账号库，再写入目标账号。
///
/// 若当前认证文件里的账号就是目标账号本身，写入使用刚捕获到的最新一代，避免回退。
pub fn write_account_to_auth_file_for_switch(
    acc: &Value,
    variant: WbVariant,
) -> Result<Value, String> {
    let targets = variant.auth_file_write_targets();
    let _locks = acquire_app_auth_locks(&targets)?;
    let mut target = acc.clone();
    // 当前客户端实际在读的那一份（5.13 迁移后是新位置）；锁已拿齐，读到的代次不会
    // 在「捕获 → 写入」之间被刷新流程改写。
    let active = auth_file_path(variant);
    if let Some(updated) = capture_credentials_at(&active, variant) {
        let same_identity = variant_of(&updated) == variant
            && get_str(&target, "uid").is_some()
            && get_str(&target, "uid") == get_str(&updated, "uid")
            && enterprise_id_of(&target).unwrap_or_default()
                == enterprise_id_of(&updated).unwrap_or_default();
        if same_identity {
            target = updated;
        }
    }
    for path in &targets {
        write_account_to_auth_file_locked(&target, path)?;
    }
    cleanup_stray_modern_auth(variant);
    Ok(target)
}

#[cfg(test)]
fn write_account_to_auth_file_at(acc: &Value, path: &Path) -> Result<(), String> {
    let _lock = acquire_app_auth_lock(path)?;
    write_account_to_auth_file_locked(acc, path)
}

fn write_account_to_auth_file_locked(acc: &Value, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    // 既有文件无法解析时必须拒绝覆盖：整文件加密态（WorkBuddy 的 WBENC1 封装）或损坏的
    // JSON 都是用户当前唯一登录态，按空对象合并写回会直接毁掉它（对齐 Magpie 的拒绝策略）。
    let existing = if path.exists() {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if bytes.is_empty() {
            json!({})
        } else {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) if value.is_object() => value,
                _ => {
                    return Err(if looks_whole_file_encrypted(&bytes) {
                        "当前 WorkBuddy 认证文件为整文件加密态，无法安全合并写入；请先在 WorkBuddy 中重新登录或关闭凭据保护后再试"
                            .to_string()
                    } else {
                        "当前 WorkBuddy 认证文件无法解析为有效 JSON，已拒绝覆盖以保护现有登录态"
                            .to_string()
                    });
                }
            }
        }
    } else {
        json!({})
    };
    let all_accounts = existing
        .get("allAccounts")
        .cloned()
        .or_else(|| existing.get("accounts").cloned())
        .filter(|v| v.is_array())
        .unwrap_or_else(|| json!([]));
    let target_uid = get_str(acc, "uid").unwrap_or_default();
    let target_enterprise = enterprise_id_of(acc).unwrap_or_default();
    let mut all: Vec<Value> = all_accounts.as_array().cloned().unwrap_or_default();
    // 同一 uid 的个人版与企业版是不同登录：只在企业身份一致时视为同一条目。
    let same_target_entry = |entry: &Value| -> bool {
        let primary = entry
            .get("uid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                entry
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");
        primary == target_uid && enterprise_id_of(entry).unwrap_or_default() == target_enterprise
    };
    // 目标账号在既有文件里已有条目（之前登录过）：用它补全目标 account 缺失的字段
    //（uin / wecomStatus / loginMethod / 加密的昵称手机号等），避免每次切换都退化字段。
    let merge_source = all
        .iter()
        .find(|entry| same_target_entry(entry))
        .cloned()
        .or_else(|| {
            existing.get("account").and_then(|account| {
                let uid = get_str(account, "uid").unwrap_or_default();
                (uid == target_uid
                    && enterprise_id_of(account).unwrap_or_default() == target_enterprise)
                    .then(|| account.clone())
            })
        });
    let mut account_obj = build_account_obj(acc);
    if let (Some(map), Some(source)) = (account_obj.as_object_mut(), merge_source.as_ref()) {
        if let Some(source_map) = source.as_object() {
            merge_missing_fields(map, source_map);
        }
    }
    // 目标账号就是本次要登录的那一个，`lastLogin` 必须为 true。`build_account_obj` 只做
    // setdefault：账号库里 `profile_raw` 带着 `lastLogin: false`（导入时它不是当前账号）
    // 时不会被纠正，客户端按 `lastLogin=true` 找不到当前账号，会停在旧账号。
    if let Some(map) = account_obj.as_object_mut() {
        map.insert("lastLogin".to_string(), json!(true));
    }
    let mut auth_obj = build_auth_obj(acc);
    // 当前文件的 auth 就属于目标账号时，保留客户端私有字段（sessionState / 未知字段等）。
    let existing_is_target = existing
        .get("account")
        .and_then(|account| {
            let uid = get_str(account, "uid")?;
            Some(
                uid == target_uid
                    && enterprise_id_of(account).unwrap_or_default() == target_enterprise,
            )
        })
        .unwrap_or(false);
    if existing_is_target {
        if let (Some(auth_map), Some(existing_auth)) = (
            auth_obj.as_object_mut(),
            existing.get("auth").and_then(Value::as_object),
        ) {
            merge_missing_fields(auth_map, existing_auth);
        }
    }

    // 把目标账号并入 allAccounts（同一 uid + 企业身份去重）
    all.retain(|entry| !same_target_entry(entry));
    // 其余条目一律置 false：客户端按 accounts[] 里 `lastLogin=true` 的条目选当前账号，
    // 旧账号留着 true 会出现「写回成功、客户端仍是旧账号」（5.13 实测口径）。
    for entry in all.iter_mut() {
        if let Some(map) = entry.as_object_mut() {
            map.insert("lastLogin".to_string(), json!(false));
        }
    }
    all.push(account_obj.clone());

    let session = json!({
        "account": &account_obj,
        "auth": &auth_obj,
        "accounts": &all,
        "allAccounts": &all,
    });
    let content = serde_json::to_string_pretty(&session).map_err(|e| e.to_string())?;
    if let Err(e) = atomic_write_with_default_mode(path, &content, Some(0o600)) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(
                "无权限写入认证文件：请打开 系统设置→隐私与安全性→App 管理，允许本 App 控制 WorkBuddy 的数据（或为其开启『完全磁盘访问』后重试）"
                    .to_string(),
            );
        }
        return Err(e.to_string());
    }

    // 写后校验：按值比较 access/refresh token 与 uid（token 可能是明文串或 5.6 加密信封）。
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let auth_matches = |key: &str| {
        written
            .get("auth")
            .and_then(|a| a.get(key))
            .cloned()
            .unwrap_or(Value::Null)
            == auth_obj.get(key).cloned().unwrap_or(Value::Null)
    };
    if !auth_matches("accessToken") || !auth_matches("refreshToken") {
        return Err("认证文件写后校验失败，未写入目标账号".to_string());
    }
    if written
        .get("account")
        .and_then(|a| a.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("")
        != target_uid
    {
        return Err("认证文件写后校验失败，账号标识不一致".to_string());
    }

    // WorkBuddy 优先读取退出标记：即使认证文件已有凭据，标记仍存在时也视为未登录。
    // 必须在写入及校验成功后清理；失败时保留退出状态，并阻止调用方报告切换成功。
    let marker = auth_logout_marker_path(path);
    match std::fs::remove_file(&marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "清理 WorkBuddy 退出标记失败（{}）：{error}",
                marker.display()
            ));
        }
    }
    Ok(())
}

/// 认证文件是否像整文件加密封装：`WBENC1` 前缀或含 NUL 的二进制内容。
fn looks_whole_file_encrypted(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return true;
    }
    let head = &bytes[..bytes.len().min(16)];
    let text = String::from_utf8_lossy(head);
    text.trim_start().starts_with("WBENC")
}

fn setdefault(map: &mut Map<String, Value>, key: &str, value: Value) {
    if !map.contains_key(key) {
        map.insert(key.to_string(), value);
    }
}

/// 把 source 里 target 缺失 / 为 null / 为空串的字段补进 target（不覆盖已有非空值）。
fn merge_missing_fields(target: &mut Map<String, Value>, source: &Map<String, Value>) {
    for (key, value) in source {
        let missing = match target.get(key) {
            None | Some(Value::Null) => true,
            Some(Value::String(text)) => text.trim().is_empty(),
            _ => false,
        };
        if missing {
            target.insert(key.clone(), value.clone());
        }
    }
}

/// 从当前 WorkBuddy 登录态导入账号。对照 server.py `import_from_auth_file`。
///
/// 退出标记存在时客户端视为未登录：此时不导入文件里的旧凭据。
pub fn import_from_auth_file(variant: WbVariant) -> Option<Value> {
    let path = auth_file_path(variant);
    if auth_logout_marker_path(&path).exists() {
        return None;
    }
    imported_account_from_root(read_auth_file_at(&path)?, variant)
}

fn imported_account_from_root(root: Value, variant: WbVariant) -> Option<Value> {
    let account_obj = root
        .get("account")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let auth_obj = root
        .get("auth")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let uid = get_str(&root, "uid").or_else(|| get_str(&account_obj, "uid"));
    let uid = uid.or_else(|| get_str(&account_obj, "id"));
    // WorkBuddy 5.6 起 nickname/accessToken/refreshToken 可能是 `{$wbEncrypted, envelope}`
    // 加密信封：这里必须原样保留（secret_value），不能 get_str 强转字符串——
    // 否则 accessToken 取不到导致导入恒 400，切换写回时也会把信封覆盖成空串。
    let nickname = secret_value(&root, "nickname")
        .or_else(|| secret_value(&root, "name"))
        .or_else(|| secret_value(&account_obj, "nickname"))
        .or_else(|| secret_value(&account_obj, "label"));
    let email = get_str(&root, "email")
        .or_else(|| get_str(&account_obj, "email"))
        .or_else(|| get_str(&auth_obj, "email"));
    let access_token = secret_value(&auth_obj, "accessToken")
        .or_else(|| secret_value(&auth_obj, "access_token"))
        .or_else(|| secret_value(&root, "accessToken"))
        .or_else(|| secret_value(&root, "access_token"));
    let refresh_token = secret_value(&auth_obj, "refreshToken")
        .or_else(|| secret_value(&auth_obj, "refresh_token"))
        .or_else(|| secret_value(&root, "refreshToken"))
        .or_else(|| secret_value(&root, "refresh_token"));
    let token_type = get_str(&auth_obj, "tokenType")
        .or_else(|| get_str(&auth_obj, "token_type"))
        .unwrap_or_else(|| "Bearer".to_string());
    let domain = get_str(&root, "domain").or_else(|| get_str(&auth_obj, "domain"));
    let now = now_ms();
    let expires_at =
        norm_ts(root.get("expiresAt").or_else(|| auth_obj.get("expiresAt"))).or_else(|| {
            // 兼容只带相对秒数 `expiresIn` 的导出格式。
            auth_obj
                .get("expiresIn")
                .or_else(|| root.get("expiresIn"))
                .and_then(Value::as_i64)
                .filter(|secs| *secs > 0)
                .map(|secs| now + secs * 1000)
        });
    let refresh_expires_at = norm_ts(
        root.get("refreshExpiresAt")
            .or_else(|| auth_obj.get("refreshExpiresAt")),
    )
    .or_else(|| {
        auth_obj
            .get("refreshExpiresIn")
            .or_else(|| root.get("refreshExpiresIn"))
            .and_then(Value::as_i64)
            .filter(|secs| *secs > 0)
            .map(|secs| now + secs * 1000)
    })
    .or_else(|| {
        // 只给了明文 refresh token 时，取其 JWT exp 作为到期时间（不猜信封）。
        refresh_token
            .as_ref()
            .and_then(Value::as_str)
            .and_then(crate::modules::refresh::jwt_exp_ms)
    });
    let refreshed_at = norm_ts(
        auth_obj
            .get("lastRefreshTime")
            .or_else(|| root.get("lastRefreshTime")),
    )
    .unwrap_or(now);

    access_token.as_ref()?;

    Some(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "uid": uid,
        "nickname": nickname,
        "email": email,
        "variant": variant.as_str(),
        "enterpriseName": get_str(&root, "enterpriseName")
            .or_else(|| get_str(&root, "enterprise_name"))
            .or_else(|| get_str(&account_obj, "enterpriseName"))
            .or_else(|| get_str(&account_obj, "enterprise_name")),
        "enterpriseId": get_str(&root, "enterpriseId")
            .or_else(|| get_str(&root, "enterprise_id"))
            .or_else(|| get_str(&account_obj, "enterpriseId"))
            .or_else(|| get_str(&account_obj, "enterprise_id")),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": token_type,
        "domain": domain,
        "expiresAt": expires_at,
        "refreshExpiresAt": refresh_expires_at,
        "auth_raw": root,
        "profile_raw": account_obj,
        "createdAt": now,
        "refreshedAt": refreshed_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct TempAuthDir(PathBuf);

    impl TempAuthDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "wb-switch-auth-file-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn auth_path(&self, variant: WbVariant) -> PathBuf {
            self.0.join(auth_file_path(variant).file_name().unwrap())
        }

        fn marker_path(&self, variant: WbVariant) -> PathBuf {
            // 独立指定官方文件名，避免测试与生产实现共享错误的后缀拼接规则。
            self.0.join(match variant {
                WbVariant::Cn => "workbuddy-desktop.info.logged-out",
                WbVariant::Ai => "workbuddy-desktop-ai.info.logged-out",
            })
        }
    }

    impl Drop for TempAuthDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn successful_auth_write_clears_only_target_logout_marker() {
        for variant in [WbVariant::Cn, WbVariant::Ai] {
            for token in [
                json!("test-access-token"),
                json!({"$wbEncrypted": 1, "envelope": {"v": 1, "wrapped": "test"}}),
            ] {
                let dir = TempAuthDir::new();
                let path = dir.auth_path(variant);
                let marker = dir.marker_path(variant);
                let other_variant = match variant {
                    WbVariant::Cn => WbVariant::Ai,
                    WbVariant::Ai => WbVariant::Cn,
                };
                let other_path = dir.auth_path(other_variant);
                let other_marker = dir.marker_path(other_variant);
                std::fs::write(&marker, "logged-out").unwrap();
                std::fs::write(&other_marker, "other-logout").unwrap();
                std::fs::write(&other_path, "other-session").unwrap();
                let account = json!({"uid": "target", "access_token": token});

                write_account_to_auth_file_at(&account, &path).unwrap();

                assert!(
                    !marker.exists(),
                    "WorkBuddy 会忽略带退出标记的认证文件，切换成功必须清理标记"
                );
                let written = read_auth_file_at(&path).unwrap();
                assert_eq!(written["auth"]["accessToken"], token);
                assert_eq!(written["account"]["uid"], "target");
                assert_eq!(
                    std::fs::read_to_string(other_marker).unwrap(),
                    "other-logout"
                );
                assert_eq!(
                    std::fs::read_to_string(other_path).unwrap(),
                    "other-session"
                );
            }
        }
    }

    #[test]
    fn auth_write_without_logout_marker_remains_idempotent() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let account = json!({"uid": "target", "access_token": "test-access-token"});

        write_account_to_auth_file_at(&account, &path).unwrap();
        write_account_to_auth_file_at(&account, &path).unwrap();

        assert!(!dir.marker_path(WbVariant::Cn).exists());
        let written = read_auth_file_at(&path).unwrap();
        assert_eq!(written["auth"]["accessToken"], "test-access-token");
        assert_eq!(written["allAccounts"].as_array().unwrap().len(), 1);
    }

    /// 客户端自己续期过（`client_auth` 是它写的加密信封）时，写回客户端那一代：
    /// 本应用解不开信封，用账号库里的旧明文覆盖会让客户端那条 refresh 链被吊销，
    /// 用户看到的就是「切过去就掉登录」。
    #[test]
    fn auth_write_prefers_client_owned_credentials() {
        let account = json!({
            "uid": "u-1",
            "access_token": "plain-at",
            "refresh_token": "plain-rt",
            "expiresAt": 1_000,
            "refreshExpiresAt": 2_000,
            "client_auth": {
                "accessToken": {"$wbEncrypted": 1, "envelope": "enc-at"},
                "refreshToken": {"$wbEncrypted": 1, "envelope": "enc-rt"},
                "expiresAt": 3_000,
                "refreshExpiresAt": 4_000,
                "lastRefreshTime": 5_000,
            },
        });

        let auth = build_auth_obj(&account);

        assert_eq!(auth["accessToken"]["$wbEncrypted"], 1);
        assert_eq!(auth["accessToken"]["envelope"], "enc-at");
        assert_eq!(auth["refreshToken"]["envelope"], "enc-rt");
        assert_eq!(auth["expiresAt"], 3_000);
        assert_eq!(auth["refreshExpiresAt"], 4_000);
        assert_eq!(auth["lastRefreshTime"], 5_000);
    }

    /// refresh token 的有效期按账号库（每次续期都会后滚）而不是导入时的 `auth_raw`：
    /// 写回旧值会让客户端以为 refresh 会话已经到期而提前重新登录。
    #[test]
    fn auth_write_takes_rolling_refresh_expiry_from_account() {
        let account = json!({
            "uid": "u-1",
            "access_token": "at",
            "refresh_token": "rt",
            "expiresAt": 1_000,
            "refreshExpiresAt": 9_000,
            "auth_raw": {"refreshExpiresAt": 2_000},
        });

        let auth = build_auth_obj(&account);

        assert_eq!(auth["refreshExpiresAt"], 9_000);
    }

    /// 凭据快照要能读出当前账号、两枚 token 与退出标记，供刷新侧判断代次。
    #[test]
    fn credential_snapshot_reports_uid_tokens_and_logout_marker() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Ai);
        std::fs::write(
            &path,
            json!({
                "account": {"uid": "u-ai"},
                "auth": {
                    "accessToken": {"$wbEncrypted": 1, "envelope": "enc-at"},
                    "refreshToken": {"$wbEncrypted": 1, "envelope": "enc-rt"},
                    "expiresAt": 1786728333000i64,
                    "refreshExpiresAt": 1789320333000i64,
                    "lastRefreshTime": 1786728333558i64,
                },
            })
            .to_string(),
        )
        .unwrap();

        let snapshot = credential_snapshot_at(&path).expect("认证文件应可解析");
        assert_eq!(snapshot.uid, "u-ai");
        assert_eq!(snapshot.access_token["envelope"], "enc-at");
        assert_eq!(snapshot.refresh_token["envelope"], "enc-rt");
        assert_eq!(snapshot.expires_at, Some(1786728333000));
        assert_eq!(snapshot.refresh_expires_at, Some(1789320333000));
        assert_eq!(snapshot.refreshed_at, Some(1786728333558));
        assert!(!snapshot.logged_out);

        // 退出标记：客户端认为未登录，凭据不得再被采纳或写回。
        std::fs::write(dir.marker_path(WbVariant::Ai), "logged-out").unwrap();
        let snapshot = credential_snapshot_at(&path).unwrap();
        assert!(snapshot.logged_out);
    }

    #[test]
    fn failed_auth_write_preserves_logout_marker() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep"), "existing-data").unwrap();
        std::fs::write(&marker, "logged-out").unwrap();
        let account = json!({"uid": "target", "access_token": "test-access-token"});

        assert!(write_account_to_auth_file_at(&account, &path).is_err());

        assert_eq!(std::fs::read_to_string(marker).unwrap(), "logged-out");
        assert_eq!(
            std::fs::read_to_string(path.join("keep")).unwrap(),
            "existing-data"
        );
    }

    #[test]
    fn failed_logout_marker_removal_is_not_reported_as_success() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        // 用同名非空目录模拟无法 remove_file 的标记，不依赖平台权限行为。
        std::fs::create_dir(&marker).unwrap();
        std::fs::write(marker.join("keep"), "existing-data").unwrap();
        let account = json!({"uid": "target", "access_token": "test-access-token"});

        let error = write_account_to_auth_file_at(&account, &path).unwrap_err();

        assert!(
            error.contains("退出标记"),
            "错误应说明未清理退出标记：{error}"
        );
        assert!(marker.exists());
        assert_eq!(
            read_auth_file_at(&path).unwrap()["account"]["uid"],
            "target"
        );
    }

    #[test]
    fn auth_file_path_is_expected_location() {
        // 运行期解析依赖磁盘上是否已迁移（5.13+ 新位置 vs 旧位置），这里只断言与磁盘
        // 状态无关的文件名部分；新旧位置的选择规则由 variant 模块的用例覆盖。
        let cn = auth_file_path(WbVariant::Cn);
        assert!(
            cn.to_string_lossy().ends_with("workbuddy-desktop.info"),
            "国内版文件名应为 workbuddy-desktop.info: {cn:?}"
        );
        let ai = auth_file_path(WbVariant::Ai);
        assert!(
            ai.to_string_lossy().ends_with("workbuddy-desktop-ai.info"),
            "国际版文件名应为 workbuddy-desktop-ai.info: {ai:?}"
        );
        assert_ne!(cn, ai, "两档位不能是同一个认证文件");

        // 5.13 新位置始终落在 <数据根>/auth 下。
        assert_eq!(
            WbVariant::Cn
                .auth_file_path_modern()
                .parent()
                .unwrap()
                .file_name(),
            Some(std::ffi::OsStr::new("auth"))
        );
        assert!(WbVariant::Cn
            .auth_file_path_modern()
            .to_string_lossy()
            .ends_with("workbuddy-desktop.info"));
        assert!(WbVariant::Ai
            .auth_file_path_modern()
            .to_string_lossy()
            .ends_with("workbuddy-desktop-ai.info"));
    }

    #[test]
    fn backup_file_name_is_distinguishable_per_variant() {
        let ts = "2026-09-15T00-00-00Z";
        assert_eq!(
            WbVariant::Cn.backup_file_name(ts),
            "workbuddy-desktop.2026-09-15T00-00-00Z.info"
        );
        assert_eq!(
            WbVariant::Ai.backup_file_name(ts),
            "workbuddy-desktop-ai.2026-09-15T00-00-00Z.info"
        );
    }

    #[test]
    fn import_from_auth_file_extracts_fields() {
        let root = json!({
            "account": {"uid": "u-1", "nickname": "小明", "email": "a@b.c"},
            "auth": {
                "accessToken": "AT-1",
                "refreshToken": "RT-1",
                "tokenType": "Bearer",
                "domain": "www.codebuddy.cn",
                "expiresAt": "1791912333558",
            },
            "domain": "www.codebuddy.cn",
        });
        // import_from_auth_file 从真实认证文件读取，此处直接测时间戳归一化与字段提取逻辑
        assert_eq!(norm_ts(root["auth"].get("expiresAt")), Some(1791912333558));
        assert_eq!(norm_ts(root["auth"].get("refreshToken")), None);
        // 秒级时间戳换算成毫秒（codebuddy-import 口径）。
        assert_eq!(norm_ts(Some(&json!("1786728333"))), Some(1786728333000));
    }

    #[test]
    fn import_without_email_does_not_synthesize_one() {
        let account = imported_account_from_root(
            json!({
                "account": {"uid": "u-1", "nickname": "同名用户"},
                "auth": {"accessToken": "test-token"}
            }),
            WbVariant::Cn,
        )
        .expect("auth payload should import");

        assert_eq!(account["uid"], "u-1");
        assert_eq!(account["nickname"], "同名用户");
        assert!(account["email"].is_null());
        assert_eq!(account["variant"], "cn");
    }

    /// 回归：`"accessToken": ""`（含纯空白）的登录态必须判为「没有 token」。
    /// 修复前 `secret_value` 对空串返回 `Some("")`，`imported_account_from_root` 里
    /// `access_token.is_none()` 的检查拦不住，导入会落库一条空凭据账号；
    /// `/api/import-local` 也因此不再返回 400「未读取到本地 WorkBuddy 登录信息」。
    #[test]
    fn blank_access_token_is_not_imported() {
        for blank in ["", "   ", "\t\n"] {
            let imported = imported_account_from_root(
                json!({
                    "account": {"uid": "u-1", "nickname": "小明"},
                    "auth": {"accessToken": blank, "refreshToken": "RT-1"}
                }),
                WbVariant::Cn,
            );
            assert!(imported.is_none(), "空 accessToken（{blank:?}）不得被导入");
        }

        // 加密信封不受影响：仍原样保留，切换写回依赖它。
        let envelope = json!({"$wbEncrypted": 1, "envelope": "enc"});
        let imported = imported_account_from_root(
            json!({
                "account": {"uid": "u-1"},
                "auth": {"accessToken": envelope.clone()}
            }),
            WbVariant::Cn,
        )
        .expect("加密信封 accessToken 必须可导入");
        assert_eq!(imported["access_token"], envelope);
    }

    #[test]
    fn imported_account_records_source_variant() {
        let account = imported_account_from_root(
            json!({
                "account": {"uid": "u-ai"},
                "auth": {"accessToken": "at-ai", "domain": "www.workbuddy.ai"}
            }),
            WbVariant::Ai,
        )
        .expect("auth payload should import");

        assert_eq!(account["variant"], "ai");
        assert_eq!(
            crate::modules::account::variant_of(&account),
            WbVariant::Ai,
            "导入账号自带档位，无需依赖域名兜底"
        );
    }

    /// 切换前捕获：App 续期后的明文一代要收进账号库并清掉旧的客户端信封 / 刷新错误标记；
    /// 更旧的一代不得把账号库降级；客户端加密信封则原样留档到 `client_auth`。
    #[test]
    fn apply_snapshot_adopts_newer_plaintext_and_envelope_without_downgrade() {
        let plain_newer = AuthCredentialSnapshot {
            uid: "u-1".to_string(),
            enterprise_id: None,
            access_token: json!("at-new"),
            refresh_token: json!("rt-new"),
            expires_at: Some(2_000_000_000_000),
            refresh_expires_at: Some(3_000_000_000_000),
            refreshed_at: Some(2_000_000_000_000),
            logged_out: false,
        };
        let mut account = json!({
            "uid": "u-1",
            "access_token": "at-old",
            "refresh_token": "rt-old",
            "refreshedAt": 1_000_000_000_000i64,
            "needs_relogin": true,
            "needs_relogin_reason": "old",
            "client_auth": {"accessToken": {"$wbEncrypted": 1, "envelope": "old"}},
        });
        assert!(apply_snapshot_to_account(&mut account, &plain_newer));
        assert_eq!(account["access_token"], "at-new");
        assert_eq!(account["refresh_token"], "rt-new");
        assert_eq!(account["expiresAt"], 2_000_000_000_000i64);
        assert_eq!(account["refreshExpiresAt"], 3_000_000_000_000i64);
        assert!(account.get("client_auth").is_none());
        assert!(account.get("needs_relogin").is_none());

        let stale = AuthCredentialSnapshot {
            refreshed_at: Some(500_000_000_000),
            access_token: json!("at-stale"),
            refresh_token: json!("rt-stale"),
            ..plain_newer.clone()
        };
        let mut kept = account.clone();
        assert!(
            !apply_snapshot_to_account(&mut kept, &stale),
            "更旧的一代不能把账号库降级"
        );
        assert_eq!(kept["access_token"], "at-new");

        let envelope = AuthCredentialSnapshot {
            access_token: json!({"$wbEncrypted": 1, "envelope": "enc-at"}),
            refresh_token: json!({"$wbEncrypted": 1, "envelope": "enc-rt"}),
            ..plain_newer.clone()
        };
        let mut client_owned = json!({"uid": "u-1", "access_token": "plain-at"});
        assert!(apply_snapshot_to_account(&mut client_owned, &envelope));
        assert_eq!(
            client_owned["client_auth"]["accessToken"]["envelope"],
            "enc-at"
        );
        assert_eq!(client_owned["access_token"], "plain-at");
        assert!(!apply_snapshot_to_account(&mut client_owned, &envelope));
    }

    /// 整文件加密 / 损坏的认证文件是用户唯一登录态：写入必须拒绝且逐字节保留原文件与退出标记。
    #[test]
    fn write_refuses_unreadable_auth_file_and_preserves_existing_state() {
        for content in [
            b"WBENC1\x00encrypted-session".as_slice(),
            b"{not-json".as_slice(),
            b"[]".as_slice(),
        ] {
            let dir = TempAuthDir::new();
            let path = dir.auth_path(WbVariant::Cn);
            let marker = dir.marker_path(WbVariant::Cn);
            std::fs::write(&path, content).unwrap();
            std::fs::write(&marker, "logged-out").unwrap();
            let account = json!({"uid": "target", "access_token": "at"});

            let error = write_account_to_auth_file_at(&account, &path).unwrap_err();

            assert!(
                error.contains("拒绝覆盖") || error.contains("整文件加密"),
                "错误应说明拒绝覆盖：{error}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), content);
            assert_eq!(std::fs::read_to_string(&marker).unwrap(), "logged-out");
            assert!(
                !path
                    .parent()
                    .unwrap()
                    .join(".workbuddy-desktop.info.workbuddy.lock")
                    .exists(),
                "失败路径也必须释放 App 同款锁目录"
            );
        }
    }

    /// 成功写入后 App 同款锁目录必须释放，避免卡住官方 App 下一次写登录态。
    #[test]
    fn auth_write_uses_and_releases_workbuddy_lock() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Ai);
        let account = json!({"uid": "target", "access_token": "at"});
        write_account_to_auth_file_at(&account, &path).unwrap();
        assert!(!path
            .parent()
            .unwrap()
            .join(".workbuddy-desktop-ai.info.workbuddy.lock")
            .exists());
    }

    /// 切换写回必须归一 `lastLogin`：目标账号置 true，其余条目一律 false。
    /// 客户端按 `allAccounts` / `accounts` 里 `lastLogin=true` 的条目选当前账号；
    /// `profile_raw` 带着导入时的 `lastLogin: false` 时只靠 setdefault 不会纠正。
    #[test]
    fn auth_write_normalizes_last_login_flags_in_both_account_lists() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        std::fs::write(
            &path,
            json!({
                "account": {"uid": "uid-old", "lastLogin": true},
                "allAccounts": [
                    {"uid": "uid-old", "lastLogin": true},
                    {"uid": "uid-other", "lastLogin": true}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let account = json!({
            "uid": "uid-target",
            "nickname": "目标账号",
            "access_token": "at-target",
            "profile_raw": {"uid": "uid-target", "lastLogin": false}
        });

        write_account_to_auth_file_at(&account, &path).unwrap();

        let written = read_auth_file_at(&path).unwrap();
        assert_eq!(
            written["account"]["lastLogin"],
            json!(true),
            "顶层 account 必须是当前登录账号"
        );
        for key in ["allAccounts", "accounts"] {
            let entries = written[key].as_array().expect("账号列表应是数组");
            assert_eq!(entries.len(), 3, "{key}: {entries:?}");
            for entry in entries {
                let uid = entry["uid"].as_str().unwrap();
                assert_eq!(
                    entry["lastLogin"],
                    json!(uid == "uid-target"),
                    "{key}: {entry}"
                );
            }
            assert_eq!(
                entries.last().unwrap()["uid"],
                "uid-target",
                "目标账号应并入列表且为唯一 lastLogin=true"
            );
        }
    }

    /// 5.13 迁移后的写入目标：只写新位置，旧位置逐字节不变；两处都无状态时两份都写。
    #[test]
    fn write_targets_follow_workbuddy_5_13_migration() {
        let root = std::env::temp_dir().join(format!(
            "wb-switch-auth-targets-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let modern = root
            .join(".workbuddy")
            .join("auth")
            .join("workbuddy-desktop.info");
        let legacy = root
            .join("CodeBuddyExtension")
            .join("Data")
            .join("Public")
            .join("auth")
            .join("workbuddy-desktop.info");
        std::fs::create_dir_all(modern.parent().unwrap()).unwrap();
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();

        // 场景一：5.13 已迁移（新位置有登录文件 + 迁移标记 + 退出标记），旧位置是冻结的旧文件。
        std::fs::write(
            &modern,
            json!({
                "account": {"uid": "uid-old", "lastLogin": true},
                "allAccounts": [{"uid": "uid-old", "lastLogin": true}]
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            crate::modules::variant::auth_migrated_marker_path(&modern),
            "{\"version\":1,\"result\":\"copied\"}",
        )
        .unwrap();
        let modern_logout = crate::modules::variant::auth_logout_marker_path(&modern);
        std::fs::write(&modern_logout, "logged-out").unwrap();
        let legacy_bytes = b"legacy-frozen-bytes".to_vec();
        std::fs::write(&legacy, &legacy_bytes).unwrap();
        let legacy_logout = crate::modules::variant::auth_logout_marker_path(&legacy);
        std::fs::write(&legacy_logout, "legacy-logout").unwrap();

        let targets = crate::modules::variant::auth_file_write_targets_for_variant(
            crate::modules::variant::WbVariant::Cn,
            &modern,
            &legacy,
        );
        assert_eq!(targets, vec![modern.clone()], "已迁移时只写新位置");
        write_account_to_auth_file_targets(
            &json!({"uid": "uid-target", "access_token": "at-target"}),
            &targets,
        )
        .unwrap();

        let written = read_auth_file_at(&modern).unwrap();
        assert_eq!(written["account"]["uid"], "uid-target");
        assert_eq!(written["account"]["lastLogin"], json!(true));
        assert!(!modern_logout.exists(), "新位置的退出标记必须被清理");
        assert_eq!(
            std::fs::read(&legacy).unwrap(),
            legacy_bytes,
            "旧位置已不被 5.13 读取，必须逐字节保持原样"
        );
        assert_eq!(
            std::fs::read_to_string(&legacy_logout).unwrap(),
            "legacy-logout",
            "旧位置的退出标记不得被误删"
        );
        assert!(
            crate::modules::variant::auth_migrated_marker_path(&modern).exists(),
            "迁移标记不是凭据，写入不应删除"
        );
        for path in [&modern, &legacy] {
            let lock = path.parent().unwrap().join(format!(
                ".{}.workbuddy.lock",
                path.file_name().unwrap().to_string_lossy()
            ));
            assert!(!lock.exists(), "写入后锁目录必须释放: {lock:?}");
        }

        // 场景二：两处都没有任何状态（首次登录 / 全新安装）→ 新旧两份都写。
        let _ = std::fs::remove_file(&modern);
        let _ = std::fs::remove_file(&legacy);
        let _ = std::fs::remove_file(&legacy_logout);
        let _ = std::fs::remove_file(crate::modules::variant::auth_migrated_marker_path(&modern));
        let targets = crate::modules::variant::auth_file_write_targets_for_variant(
            crate::modules::variant::WbVariant::Cn,
            &modern,
            &legacy,
        );
        assert_eq!(targets, vec![modern.clone(), legacy.clone()]);
        write_account_to_auth_file_targets(
            &json!({"uid": "uid-fresh", "access_token": "at-fresh"}),
            &targets,
        )
        .unwrap();
        for path in [&modern, &legacy] {
            let written = read_auth_file_at(path).expect("两份目标都应写入");
            assert_eq!(written["account"]["uid"], "uid-fresh");
            assert_eq!(written["account"]["lastLogin"], json!(true));
        }

        // 场景三：只有旧位置有登录文件（5.12 客户端）→ 只写旧位置，不凭空建新目录文件。
        let _ = std::fs::remove_file(&modern);
        std::fs::write(&legacy, b"{}").unwrap();
        let targets = crate::modules::variant::auth_file_write_targets_for_variant(
            crate::modules::variant::WbVariant::Cn,
            &modern,
            &legacy,
        );
        assert_eq!(targets, vec![legacy.clone()]);
        write_account_to_auth_file_targets(
            &json!({"uid": "uid-legacy", "access_token": "at-legacy"}),
            &targets,
        )
        .unwrap();
        assert_eq!(
            read_auth_file_at(&legacy).unwrap()["account"]["uid"],
            "uid-legacy"
        );
        assert!(
            !modern.exists(),
            "5.12 客户端不应被凭空创建的新位置文件遮住"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 切换写回时保留目标账号既有条目字段、当前文件的客户端私有 auth 字段，并按
    /// 「uid + 企业身份」去重（同 uid 的旧个人条目不能被删）。
    #[test]
    fn write_merges_existing_account_fields_and_client_auth_extras() {
        let root = std::env::temp_dir().join(format!(
            "wb-switch-auth-merge-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("workbuddy-desktop.info");
        let existing = json!({
            "account": {"uid": "u-new", "nickname": "旧昵称"},
            "auth": {
                "accessToken": "old-at",
                "refreshToken": "old-rt",
                "sessionState": "client-state",
                "scope": "custom-scope",
                "privateKey": "keep-me",
            },
            "accounts": [
                {"uid": "u-old", "lastLogin": true, "wecomStatus": "non_wecom"},
                {
                    "uid": "u-new",
                    "lastLogin": false,
                    "wecomStatus": "non_wecom",
                    "loginMethod": "wechat",
                    "uniqueUserId": "uniq-1",
                    "uin": "123456",
                },
            ],
            "allAccounts": [
                {"uid": "u-old", "lastLogin": true, "wecomStatus": "non_wecom"},
                {
                    "uid": "u-new",
                    "lastLogin": false,
                    "wecomStatus": "non_wecom",
                    "loginMethod": "wechat",
                    "uniqueUserId": "uniq-1",
                    "uin": "123456",
                },
            ],
        });
        std::fs::write(&path, serde_json::to_string(&existing).unwrap()).unwrap();
        let acc = json!({
            "uid": "u-new",
            "nickname": "新昵称",
            "access_token": "new-at",
            "refresh_token": "new-rt",
            "profile_raw": {"uid": "u-new", "type": "personal"},
            "auth_raw": {"domain": "www.workbuddy.cn"},
        });
        write_account_to_auth_file_targets(&acc, std::slice::from_ref(&path)).unwrap();
        let written = read_auth_file_at(&path).unwrap();
        // 目标条目缺失的既有字段被补全
        assert_eq!(written["account"]["wecomStatus"], "non_wecom");
        assert_eq!(written["account"]["loginMethod"], "wechat");
        assert_eq!(written["account"]["uniqueUserId"], "uniq-1");
        assert_eq!(written["account"]["uin"], "123456");
        assert_eq!(written["account"]["lastLogin"], true);
        assert_eq!(written["account"]["nickname"], "新昵称");
        // 当前文件属于目标账号：客户端私有 auth 字段不被清掉
        assert_eq!(written["auth"]["sessionState"], "client-state");
        assert_eq!(written["auth"]["privateKey"], "keep-me");
        assert_eq!(written["auth"]["accessToken"], "new-at");
        assert_eq!(written["auth"]["refreshToken"], "new-rt");
        // 其余条目保留且 lastLogin 置 false；目标只有一条
        let all = written["allAccounts"].as_array().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["uid"], "u-old");
        assert_eq!(all[0]["lastLogin"], false);
        assert_eq!(all[1]["lastLogin"], true);
        assert_eq!(written["accounts"], written["allAccounts"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 客户端信封一代的 expiresIn 必须以客户端自己的 lastRefreshTime 为基准，
    /// 否则客户端会按「刷新时间 + 剩余秒数」把未到期的会话当成已过期。
    #[test]
    fn client_auth_expiry_uses_client_last_refresh_time_as_base() {
        let now = now_ms();
        let day = 86_400_000_i64;
        let last_refresh = now - 10 * day;
        let lifetime = 28 * day;
        let expires_at = last_refresh + lifetime;
        let acc = json!({
            "uid": "u-enc",
            "client_auth": {
                "accessToken": {"$wbEncrypted": 1, "envelope": "enc-at"},
                "refreshToken": {"$wbEncrypted": 1, "envelope": "enc-rt"},
                "expiresAt": expires_at,
                "refreshExpiresAt": expires_at,
                "lastRefreshTime": last_refresh,
            },
        });
        let auth = build_auth_obj(&acc);
        assert_eq!(auth["lastRefreshTime"], last_refresh);
        assert_eq!(auth["expiresAt"], expires_at);
        assert_eq!(auth["expiresIn"], 28 * 86_400);
        assert_eq!(auth["refreshExpiresIn"], 28 * 86_400);
        assert_eq!(auth["accessToken"]["envelope"], "enc-at");
    }

    /// 同 uid 的个人 / 企业快照不得互相覆盖凭据。
    #[test]
    fn snapshot_enterprise_identity_must_match_account() {
        let now = now_ms();
        let mut personal = json!({
            "uid": "u-1",
            "access_token": "old-at",
            "refresh_token": "old-rt",
            "enterpriseId": null,
            "refreshedAt": now - 1000,
        });
        let enterprise_snapshot = AuthCredentialSnapshot {
            uid: "u-1".to_string(),
            enterprise_id: Some("ent-1".to_string()),
            access_token: json!("team-at"),
            refresh_token: json!("team-rt"),
            expires_at: None,
            refresh_expires_at: None,
            refreshed_at: Some(now),
            logged_out: false,
        };
        assert!(!apply_snapshot_to_account(
            &mut personal,
            &enterprise_snapshot
        ));
        assert_eq!(personal["access_token"], "old-at");

        let mut enterprise = json!({
            "uid": "u-1",
            "access_token": "old-team-at",
            "refresh_token": "old-team-rt",
            "enterpriseId": "ent-1",
            "refreshedAt": now - 1000,
        });
        assert!(apply_snapshot_to_account(
            &mut enterprise,
            &enterprise_snapshot
        ));
        assert_eq!(enterprise["access_token"], "team-at");
    }

    /// AI 档位写入旧位置后清理新目录残留：无迁移标记才删；有标记或 CN 档位不动。
    #[test]
    fn stray_modern_ai_auth_file_is_removed_only_without_migration_marker() {
        let root = std::env::temp_dir().join(format!(
            "wb-switch-auth-cleanup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let modern = root.join("modern").join("workbuddy-desktop-ai.info");
        let legacy = root.join("legacy").join("workbuddy-desktop-ai.info");
        std::fs::create_dir_all(modern.parent().unwrap()).unwrap();
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let modern_logout = auth_logout_marker_path(&modern);

        // 无标记：AI 写旧位置时清理残留的现代文件与退出标记。
        std::fs::write(&modern, b"{}").unwrap();
        std::fs::write(&modern_logout, b"").unwrap();
        remove_stray_modern_auth_at(WbVariant::Ai, &modern, &legacy);
        assert!(!modern.exists());
        assert!(!modern_logout.exists());

        // 有迁移标记：说明客户端已是新布局，不删。
        std::fs::write(&modern, b"{}").unwrap();
        std::fs::write(
            crate::modules::variant::auth_migrated_marker_path(&modern),
            "{}",
        )
        .unwrap();
        remove_stray_modern_auth_at(WbVariant::Ai, &modern, &legacy);
        assert!(modern.exists(), "有 .migrated 标记的现代文件是客户端状态");

        // CN 档位不执行 AI 残留清理。
        std::fs::write(&modern, b"{}").unwrap();
        let _ = std::fs::remove_file(crate::modules::variant::auth_migrated_marker_path(&modern));
        remove_stray_modern_auth_at(WbVariant::Cn, &modern, &legacy);
        assert!(modern.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
