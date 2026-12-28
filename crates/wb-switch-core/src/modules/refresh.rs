//! Token 刷新与保活。
//!
//! 对照 server.py `refresh_account_token` / `ensure_fresh_token` /
//! `run_keepalive_cycle`。续期口径参考 magpie 社区 WorkBuddy 插件
//! （`magpie-community/plugins` → `packages/workbuddy`）的保号策略，四条约束：
//!
//! 1. **一次只允许一个刷新**：同一账号的续期用跨进程文件锁串行化，拿锁后按账号库
//!    最新记录判断要不要真的发请求。同一个 refresh token 被两个调用同时消费会触发
//!    服务端的复用检测，整族 refresh token 直接 `revoked`——这是账号被迫重新登录
//!    最常见的原因（实测报错 `12153 … invalid_grant: refresh token revoked`）。
//! 2. **优先采用已经落地的那一代**：WorkBuddy 客户端也会续期，谁先写谁生效。刷新前
//!    先看认证文件里是不是已经是一代更新的凭据，是就直接采纳，不再消耗 refresh token。
//! 3. **只有服务端明确拒绝才判定掉登录**：网络错误、网关 5xx、429 等瞬时失败保留旧
//!    token（旧 access token 在其有效期内仍可用），只记错误并按指数退避重试。
//! 4. **刷新成功后反向写回认证文件**：账号就是官方客户端当前登录账号时，把新 token
//!    写回 `workbuddy-desktop.info`，避免客户端拿着被轮转掉的旧 refresh token 续期
//!    而被踢下线。
//!
//! 客户端自己续期出来的加密信封（WorkBuddy 5.6+）本应用解不开，只能原样留档
//! （账号记录的 `client_auth`），切号时写回；此时不以本进程的明文刷新它，也不据此
//! 判定掉登录——那条链的持有者是客户端。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::modules::account::{
    account_display_name, enterprise_id_of, find_account, get_str, has_envelope_credentials,
    is_envelope, upsert_account, variant_of,
};
use crate::modules::auth_file::{self, AuthCredentialSnapshot};
use crate::modules::config::{
    http_request_raw, load_checkin_config, norm_ts, now_ms, response_code, store_dir, RunFlagGuard,
};
use crate::modules::session_link::{try_lock_file, FileLock, LockError};

static KEEPALIVE_RUNNING: AtomicBool = AtomicBool::new(false);

/// 单账号刷新锁的最长等待：正常一次续期 1s 上下，20s 足够覆盖并发调用里最慢的那次。
const REFRESH_LOCK_WAIT: Duration = Duration::from_secs(20);
const REFRESH_LOCK_POLL: Duration = Duration::from_millis(50);
/// 瞬时失败 / 未决拒绝的退避上限：1 分钟起翻倍，封顶 30 分钟（对齐 Magpie
/// `AHEAD_RETRY_MS` / `AHEAD_RETRY_MOST`）。
const MAX_BACKOFF_MS: i64 = 30 * 60 * 1000;

/// 一次续期尝试的结局，供保活与切号流程如实汇报。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// 续期成功，账号库已换新 token。
    Refreshed,
    /// 库里（或认证文件里）已经是一代更新的凭据，本次没有消耗 refresh token。
    AlreadyFresh,
    /// 最新一代凭据由官方客户端持有（加密信封），本进程不碰。
    AppOwned,
    /// 服务端明确拒绝：refresh token 已失效 / 被吊销，只能重新登录。
    Rejected,
    /// 瞬时失败（网络、网关、限流、响应异常），旧 token 继续用。
    Transient,
    /// 没有可用的明文 refresh token（加密信封态或历史脏数据）。
    MissingRefreshToken,
    /// 另一个进程正在刷新同一账号，本次直接让出。
    LockBusy,
}

impl RefreshOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refreshed => "ok",
            Self::AlreadyFresh => "already_fresh",
            Self::AppOwned => "app_owned",
            Self::Rejected => "rejected",
            Self::Transient => "transient",
            Self::MissingRefreshToken => "missing_rt",
            Self::LockBusy => "lock_busy",
        }
    }

    /// 是否已验证 refresh token 真的不可用了（只有这种才允许打断切换到重新登录）。
    pub fn is_rejected(self) -> bool {
        matches!(self, Self::Rejected)
    }
}

/// 刷新接口 URL：域名与路径前缀按账号自身档位选（缺档位字段 → 国内版，零回归）；
/// 云托管企业账号直连企业域（对齐 Magpie `spend()` → `call(at(site, a), …)`）。
fn refresh_url(account: &Value) -> String {
    let variant = crate::modules::account::variant_of(account);
    let domain = account.get("domain").and_then(Value::as_str).unwrap_or("");
    format!(
        "{}{}/auth/token/refresh",
        variant.api_endpoint_for(domain),
        variant.api_prefix()
    )
}

/// 构造刷新请求头（对齐 Magpie WorkBuddy 插件 `spend()` + `call()`）。
///
/// 刷新请求**不**带过期的 access token 的 `Authorization` / `X-User-Id`：插件与客户端
/// 只用 `X-Refresh-Token` 换新凭据；带上过期 Bearer 会被网关先按 401 拒绝。
/// `X-Auth-Refresh-Source: plugin` 必须保留：两个档位的官方客户端刷新时都发送该头，
/// 缺失时网关会把这次刷新判定成另一个 client 来源，国际版实测返回
/// `invalid_grant: Invalid refresh token`（code 12153）。UA 走客户端自身的
/// `WorkBuddy/<app>`（插件 `call()`）。抽成纯函数是为了让单测能把这些头固定住，
/// 避免将来被顺手删掉。
fn refresh_headers(account: &Value, refresh_token: &str) -> HashMap<String, String> {
    let variant = variant_of(account);
    let mut headers = HashMap::new();
    headers.insert("Accept".to_string(), "application/json".to_string());
    headers.insert("User-Agent".to_string(), variant.client_user_agent());
    headers.insert("X-Refresh-Token".to_string(), refresh_token.to_string());
    headers.insert("X-Auth-Refresh-Source".to_string(), "plugin".to_string());
    let domain = get_str(account, "domain").unwrap_or_else(|| {
        variant
            .api_endpoint()
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_string()
    });
    headers.insert("X-Domain".to_string(), domain);
    if let Some(enterprise_id) = enterprise_id_of(account) {
        headers.insert("X-Enterprise-Id".to_string(), enterprise_id.clone());
        headers.insert("X-Tenant-Id".to_string(), enterprise_id);
    }
    headers
}

/// 解析 JWT 载荷里的 `exp`（秒）并换算成毫秒；非 JWT / 读不出 `exp` 返回 None。
pub(crate) fn jwt_exp_ms(token: &str) -> Option<i64> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload))
        .ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let exp = value.get("exp")?.as_f64()?;
    (exp > 0.0).then(|| (exp * 1000.0).round() as i64)
}

/// 续期响应如何更新 `refreshExpiresAt`（对齐 Magpie `merge` 的到期时间规则）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshExpiryUpdate {
    /// 写入给定毫秒时间戳。
    Set(i64),
    /// 新 refresh token 的到期时间未知：移除字段，绝不沿用旧 token 的到期时间。
    Clear,
    /// 响应既没给到期时间也没返回新 refresh token：保持账号库里原值不变。
    Keep,
}

/// 响应显式给了 `refreshExpiresAt` / `refreshExpiresIn` 就用它；否则若返回了 refresh
/// token，从该 token 自身的 JWT `exp` 声明取；读不出则视为未知（绝不保留旧值）。
/// 只有响应没返回 refresh token 且没给时间时，才沿用原值。
fn refresh_expiry_update(data: &Value, returned_refresh: Option<&str>) -> RefreshExpiryUpdate {
    if let Some(ms) = norm_ts(
        data.get("refreshExpiresAt")
            .or_else(|| data.get("refresh_expires_at")),
    )
    .filter(|ms| *ms > 0)
    {
        return RefreshExpiryUpdate::Set(ms);
    }
    if let Some(secs) = data
        .get("refreshExpiresIn")
        .or_else(|| data.get("refresh_expires_in"))
        .and_then(Value::as_i64)
        .filter(|secs| *secs > 0)
    {
        return RefreshExpiryUpdate::Set(now_ms() + secs * 1000);
    }
    match returned_refresh {
        Some(token) => match jwt_exp_ms(token) {
            Some(ms) => RefreshExpiryUpdate::Set(ms),
            None => RefreshExpiryUpdate::Clear,
        },
        None => RefreshExpiryUpdate::Keep,
    }
}

/// 把续期响应里的 refresh token 与到期时间写进账号记录。
fn apply_refresh_token_fields(account: &mut Value, data: &Value) {
    let returned_refresh = data
        .get("refreshToken")
        .and_then(Value::as_str)
        .or_else(|| data.get("refresh_token").and_then(Value::as_str))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    if let Some(token) = returned_refresh.as_deref() {
        account["refresh_token"] = json!(token);
    }
    match refresh_expiry_update(data, returned_refresh.as_deref()) {
        RefreshExpiryUpdate::Set(ms) => account["refreshExpiresAt"] = json!(ms),
        RefreshExpiryUpdate::Clear => {
            if let Some(map) = account.as_object_mut() {
                map.remove("refreshExpiresAt");
            }
        }
        RefreshExpiryUpdate::Keep => {}
    }
}

// ---------------------------------------------------------------------------
// 失败判定与退避（纯函数：口径固定下来才能被单测钉住）
// ---------------------------------------------------------------------------

/// 服务端是否**明确**表示这条 refresh 会话已经不可用（决定是否标 `needs_relogin`）。
///
/// 对齐 Magpie 0.2.89 `signInGone`（README「Since 0.2.89」与 `unsure.test.mjs`）：
/// 只认 WorkBuddy 的「话」而非单独的状态码——
/// - 消息含 `invalid_grant`（任意 code / HTTP 状态，含 200 信封）；
/// - 消息含 `revoked` 且（业务码 `12153` 或 HTTP 状态 `401`）。
///
/// **12153 本身只是「刷新失败」通用码**，正文常包着上游瞬时故障（如
/// `refresh token failed:idsvc token: context deadline exceeded`），不能据此判掉登录。
/// 裸 401（前门 HTML）、`invalid_token`、`10000:token format error`、403、429、5xx、
/// 断网同样不判掉登录，按瞬时/未决失败保留旧 token 并退避重试。
fn is_definitive_rejection(status: i64, code: i64, message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("invalid_grant") {
        return true;
    }
    (code == 12153 || status == 401) && lower.contains("revoked")
}

/// 刷新被拒响应（真实 HTTP `status` 与响应体业务 `code` 分开保存）。
struct RefreshRejection {
    code: i64,
    message: String,
    search_text: String,
}

fn first_non_empty_str<'a>(
    candidates: impl IntoIterator<Item = Option<&'a Value>>,
) -> Option<String> {
    candidates
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_string)
}

/// 解析刷新失败响应：`status` 为真实 HTTP 状态（传输错误为 0），`text` 为原始响应体。
///
/// 对齐 Magpie `call()`：`code` 取 body `code`（无则 0，传输错误 -1），`message` 取
/// `msg || message || error.message || error || text 前 200 字符`；`search_text` 把
/// `message` 与原始体前 200 字符拼在一起，保证 `{"error":"invalid_grant"}` 这类非标准
/// 字段里的掉登录关键词也不漏判（与 Magpie `why` 回退 `text.slice(0,200)` 同效）。
fn parse_refresh_error(status: u16, text: &str) -> RefreshRejection {
    if status == 0 {
        let message = if text.trim().is_empty() {
            "网络请求失败".to_string()
        } else {
            text.trim().chars().take(200).collect::<String>()
        };
        return RefreshRejection {
            code: -1,
            search_text: message.clone(),
            message,
        };
    }
    let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let code = response_code(&body).unwrap_or(i64::from(status));
    let snippet: String = text.chars().take(200).collect();
    let message = first_non_empty_str([
        body.get("msg"),
        body.get("message"),
        body.get("error").and_then(|e| e.get("message")),
        body.get("error").filter(|e| e.is_string()),
    ])
    .unwrap_or_else(|| {
        if snippet.trim().is_empty() {
            format!("HTTP {status}")
        } else {
            snippet.clone()
        }
    });
    RefreshRejection {
        code,
        search_text: format!("{message} {snippet}"),
        message,
    }
}

/// 最新一代凭据是否由官方客户端持有：`client_auth` 信封留档，或凭据本身就是
/// WorkBuddy 5.13+ 的字段级加密信封。
///
/// 客户端续期会把 refresh token 轮转掉，账号库里的明文 refresh token 已被消费；
/// 再拿明文去刷新会触发服务端复用检测（12153 / 整族吊销），必须让出。
/// 这类登录同样不能被本应用标记成「需重新登录」（对齐 Magpie：桌面登录永不标记）。
fn client_owned(account: &Value) -> bool {
    account
        .get("client_auth")
        .map(Value::is_object)
        .unwrap_or(false)
}

fn client_held(account: &Value) -> bool {
    client_owned(account) || has_envelope_credentials(account)
}

/// 第 `failures` 次瞬时失败后要等多久再试：1 分钟起逐次翻倍，封顶 [`MAX_BACKOFF_MS`]。
fn backoff_delay_ms(failures: i64) -> i64 {
    let exponent = failures.clamp(1, 7) as u32 - 1;
    (60_000i64 << exponent).min(MAX_BACKOFF_MS)
}

/// 是否还在失败退避窗口内。
fn backoff_active(account: &Value) -> bool {
    account
        .get("next_refresh_at")
        .and_then(Value::as_i64)
        .is_some_and(|at| at > now_ms())
}

/// 等锁期间是否已有其它刷新尝试对同一代凭据记了新的瞬时失败（对齐 Magpie `renew`
/// 锁内 `now.n !== failures` 的共享拒绝语义）。手动刷新 / 保活刚读库的快照计数相等，
/// 不会被历史退避窗口拦住；只有并发排队期间新发生的失败才直接共享。
fn shared_failure_while_waiting(snapshot: &Value, current: &Value) -> bool {
    if !backoff_active(current) {
        return false;
    }
    let before = snapshot
        .get("refresh_failures")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let now = current
        .get("refresh_failures")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    now > before
}

/// 记一次瞬时失败：不碰 token，只叠加失败次数与下一次可重试时间。
fn record_transient_failure(account: &mut Value, message: &str) {
    let failures = account
        .get("refresh_failures")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        + 1;
    let now = now_ms();
    account["refresh_failures"] = json!(failures);
    account["last_refresh_error"] = json!(message);
    account["last_refresh_error_at"] = json!(now);
    account["next_refresh_at"] = json!(now + backoff_delay_ms(failures));
}

/// 清掉全部刷新侧的临时状态（成功 / 采纳 / 重新登录后都不该留着）。
fn clear_refresh_marks(account: &mut Value) {
    if let Some(map) = account.as_object_mut() {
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
}

/// `needs_relogin` 是否为旧版本把「非掉登录词」的刷新拒绝误写出来的标记。
///
/// 对齐 Magpie 0.2.89 `invalidAt` 的旧标记迁移（`!held.gone && !GONE_WORDS.test(reason)`）：
/// 只清理由本模块刷新拒绝写入的 `"刷新失败…"` 且不含 `invalid_grant` / `revoked` 的标记；
/// 「缺少 refresh token」「凭据为加密信封」等仍成立的结构性标记一律不动。
fn is_stale_relogin_mark(account: &Value) -> bool {
    if account.get("needs_relogin").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let reason = account
        .get("needs_relogin_reason")
        .and_then(Value::as_str)
        .unwrap_or("");
    let lower = reason.to_ascii_lowercase();
    reason.starts_with("刷新失败") && !lower.contains("invalid_grant") && !lower.contains("revoked")
}

/// 若 `account` 带旧的非 gone 误标则清掉（连同退避计数），返回是否有改动。
fn clear_stale_relogin_mark(account: &mut Value) -> bool {
    if !is_stale_relogin_mark(account) {
        return false;
    }
    clear_refresh_marks(account);
    true
}

/// 服务端接受了该账号的 access token（计费 / 签到读到明确成功响应）时，摘掉刷新失败
/// 留下的 `needs_relogin` 标记（对齐 Magpie 0.2.90 `accepted` → `renewed`）。
///
/// 只清刷新拒绝写入的标记，不动「缺少 refresh token」等结构性原因；落盘前重读账号库
/// 最新记录，避免拿旧快照覆盖刚写入的新 token。
pub fn note_access_token_accepted(account: &Value) {
    if account.get("needs_relogin").and_then(Value::as_bool) != Some(true) || client_held(account) {
        return;
    }
    let id = get_str(account, "id");
    let mut target = match id.as_deref().and_then(find_account) {
        Some(found) => found,
        None => account.clone(),
    };
    if target.get("needs_relogin").and_then(Value::as_bool) != Some(true) || client_held(&target) {
        return;
    }
    let reason = target
        .get("needs_relogin_reason")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !reason.starts_with("刷新失败") {
        return;
    }
    if let Some(map) = target.as_object_mut() {
        map.remove("needs_relogin");
        map.remove("needs_relogin_reason");
    }
    let _ = upsert_account(&target);
}

/// 两代凭据是否相同（token 可能是明文串，也可能是加密信封对象，一律按值比较）。
fn same_generation(left: &Value, right: &Value) -> bool {
    left.get("access_token") == right.get("access_token")
        && left.get("refresh_token") == right.get("refresh_token")
}

/// 明文 refresh token；信封态 / 空值返回 None。
fn plain_refresh_token(account: &Value) -> Option<String> {
    get_str(account, "refresh_token")
}

// ---------------------------------------------------------------------------
// 与官方认证文件对齐
// ---------------------------------------------------------------------------

/// 认证文件相对账号库的处置方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthFilePlan {
    /// 采纳文件里更新的一代明文凭据。
    Adopt,
    /// 文件里是客户端自己续期出来的加密信封：只能由客户端续期。
    AppOwned,
    /// 与账号库同一代、属于别的账号、或文件里那一代更旧：不做处理。
    Ignore,
}

/// 判定要不要采纳认证文件里的那一代凭据。
///
/// 采纳的必要条件是「文件那一代更新」：客户端在切换之后自行续期过，账号库里的
/// refresh token 已经被轮转掉，再去刷新只会换来一次 `revoked`。
fn plan_from_snapshot(account: &Value, snapshot: &AuthCredentialSnapshot) -> AuthFilePlan {
    if snapshot.logged_out {
        return AuthFilePlan::Ignore;
    }
    if get_str(account, "uid").as_deref() != Some(snapshot.uid.as_str()) {
        return AuthFilePlan::Ignore;
    }
    // 个人版与企业版可以共享 uid：认证文件带了企业 ID 时必须一致才算同一条登录；
    // 文件未带企业 ID（个人版 / 旧格式）时按 uid 匹配。
    if let Some(snap_enterprise) = snapshot.enterprise_id.as_deref() {
        if enterprise_id_of(account).unwrap_or_default() != snap_enterprise {
            return AuthFilePlan::Ignore;
        }
    }
    if snapshot.access_token == account.get("access_token").cloned().unwrap_or(Value::Null) {
        return AuthFilePlan::Ignore;
    }
    let file_ts = snapshot.refreshed_at.unwrap_or(0);
    let store_ts = norm_ts(account.get("refreshedAt")).unwrap_or(0);
    if file_ts <= store_ts {
        return AuthFilePlan::Ignore;
    }
    let plain_access = matches!(&snapshot.access_token, Value::String(s) if !s.trim().is_empty());
    let plain_refresh = matches!(&snapshot.refresh_token, Value::String(s) if !s.trim().is_empty());
    if plain_access && plain_refresh {
        AuthFilePlan::Adopt
    } else {
        AuthFilePlan::AppOwned
    }
}

/// 把认证文件里更新的一代凭据对齐进账号记录（调用方必须持有刷新锁）。
fn adopt_from_auth_file(account: &mut Value) -> AuthFilePlan {
    let Some(snapshot) = auth_file::credential_snapshot(variant_of(account)) else {
        return AuthFilePlan::Ignore;
    };
    let plan = plan_from_snapshot(account, &snapshot);
    match plan {
        AuthFilePlan::Adopt => {
            let (Value::String(at), Value::String(rt)) =
                (&snapshot.access_token, &snapshot.refresh_token)
            else {
                return AuthFilePlan::Ignore;
            };
            account["access_token"] = json!(at);
            account["refresh_token"] = json!(rt);
            if let Some(expires_at) = snapshot.expires_at {
                account["expiresAt"] = json!(expires_at);
            }
            if let Some(refresh_exp) = snapshot.refresh_expires_at.or(snapshot.expires_at) {
                account["refreshExpiresAt"] = json!(refresh_exp);
            }
            account["refreshedAt"] = json!(snapshot.refreshed_at.unwrap_or_else(now_ms));
            // 明文一代重新成为唯一真源，客户端信封代的留档作废。
            if let Some(map) = account.as_object_mut() {
                map.remove("client_auth");
            }
            clear_refresh_marks(account);
            let _ = upsert_account(account);
        }
        AuthFilePlan::AppOwned => {
            // 解不开的信封也要留住：切号时原样写回，客户端才不会掉登录。
            let client = json!({
                "accessToken": snapshot.access_token,
                "refreshToken": snapshot.refresh_token,
                "expiresAt": snapshot.expires_at,
                "refreshExpiresAt": snapshot.refresh_expires_at,
                "lastRefreshTime": snapshot.refreshed_at,
            });
            if account.get("client_auth") != Some(&client) {
                account["client_auth"] = client;
                // 客户端换了一代：旧的失效标记作废（对齐 Magpie：重新登录/续期后撤掉标记）。
                if let Some(map) = account.as_object_mut() {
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
                let _ = upsert_account(account);
            }
        }
        AuthFilePlan::Ignore => {}
    }
    plan
}

/// 刷新成功后是否要把新 token 写回认证文件：该账号就是客户端当前登录账号，
/// 且文件里仍是**我们刚消费掉的那一代**（客户端没抢先续期，否则不能拿明文覆盖信封）。
#[cfg(test)]
fn should_write_back(
    account: &Value,
    snapshot: &AuthCredentialSnapshot,
    previous_access_token: Option<&Value>,
) -> bool {
    if snapshot.logged_out {
        return false;
    }
    if get_str(account, "uid").as_deref() != Some(snapshot.uid.as_str()) {
        return false;
    }
    if enterprise_id_of(account).unwrap_or_default()
        != snapshot.enterprise_id.as_deref().unwrap_or("")
    {
        return false;
    }
    match previous_access_token {
        Some(previous) => snapshot.access_token == *previous,
        None => snapshot.access_token.is_null(),
    }
}

/// 把刷新后的新 token 写回官方认证文件（best-effort，失败不影响账号库）。
///
/// 比对与写入在 App 锁内原子完成：若客户端在刷新期间抢先续期，这里会放弃写回。
fn write_back_to_auth_file(account: &Value, previous_access_token: Option<&Value>) -> bool {
    let variant = variant_of(account);
    match auth_file::write_account_to_auth_file_if_same_generation(
        account,
        variant,
        previous_access_token,
    ) {
        Ok(written) => written,
        Err(error) => {
            eprintln!("[refresh] 新 token 写回认证文件失败：{error}");
            false
        }
    }
}

// ---------------------------------------------------------------------------
// 单账号刷新锁
// ---------------------------------------------------------------------------

/// 单账号刷新锁的持有状态。
enum RefreshLock {
    Held(FileLock),
    /// 另一个进程持有锁、等待超时，或锁本身不可用。
    ///
    /// 对齐 Magpie 插件 `inLock`（0.2.81）：拿不到锁时本次不续期，旧 access token
    /// 继续用，等下一轮再试；绝不等价于「无锁继续刷新」——两个进程同时花掉同一枚
    /// refresh token 会触发 12153 并把整条登录链吊销。
    Busy,
}

/// 刷新锁文件路径：一账号一把，文件名只保留安全字符。
fn refresh_lock_path(account_id: Option<&str>) -> PathBuf {
    let key: String = account_id
        .unwrap_or("unknown")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    store_dir()
        .join("locks")
        .join(format!("account-refresh-{key}.lock"))
}

/// 取某账号的刷新锁：有界等待，超时即让出（本次不消耗 refresh token）。
async fn acquire_refresh_lock(account_id: Option<&str>) -> RefreshLock {
    let path = refresh_lock_path(account_id);
    let deadline = Instant::now() + REFRESH_LOCK_WAIT;
    loop {
        match try_lock_file(&path) {
            Ok(lock) => return RefreshLock::Held(lock),
            Err(LockError::Busy) => {
                if Instant::now() >= deadline {
                    return RefreshLock::Busy;
                }
                tokio::time::sleep(REFRESH_LOCK_POLL).await;
            }
            Err(LockError::Unavailable(reason)) => {
                eprintln!("[refresh] 刷新锁不可用（{reason}），本次不续期");
                return RefreshLock::Busy;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 刷新主流程
// ---------------------------------------------------------------------------

/// 续期单账号并返回结局（保活 / 切号流程需要区分成功、客户端持有、瞬时失败）。
pub async fn refresh_account_token_with_outcome(account: Value) -> (Value, RefreshOutcome) {
    let account_id = get_str(&account, "id").or_else(|| get_str(&account, "uid"));
    let _lock = match acquire_refresh_lock(account_id.as_deref()).await {
        RefreshLock::Held(lock) => Some(lock),
        RefreshLock::Busy => {
            // 另一个进程正在续期（或锁不可用）：这次不能用同一枚 refresh token，读回它落盘的结果。
            let latest = account_id
                .as_deref()
                .and_then(find_account)
                .unwrap_or(account);
            return (latest, RefreshOutcome::LockBusy);
        }
    };

    // 拿锁后以账号库里的最新记录为准：等待锁期间别的调用可能已经刷过。
    let mut current = match account_id.as_deref().and_then(find_account) {
        Some(found) => found,
        // 有身份但读不到记录（账号被并发删除 / 账号库暂时不可读）：不拿旧快照去花 refresh token。
        None if account_id.is_some() => return (account, RefreshOutcome::LockBusy),
        None => account.clone(),
    };
    if !same_generation(&current, &account) {
        return (current, RefreshOutcome::AlreadyFresh);
    }
    match adopt_from_auth_file(&mut current) {
        AuthFilePlan::Adopt => return (current, RefreshOutcome::AlreadyFresh),
        AuthFilePlan::AppOwned => return (current, RefreshOutcome::AppOwned),
        AuthFilePlan::Ignore => {}
    }
    // 账号库里的最新一代由官方客户端持有（`client_auth` 信封留档，或凭据本身就是
    // WorkBuddy 5.13+ 的信封形态）：本进程不能再去刷新，也不能按「缺少 refresh token」
    // 标成需重新登录。
    if client_held(&current) {
        return (current, RefreshOutcome::AppOwned);
    }
    // 清掉旧版本把非 gone 词误标成 needs_relogin 的记录（含其退避状态）。
    if clear_stale_relogin_mark(&mut current) {
        let _ = upsert_account(&current);
    }
    // 对齐 Magpie `renew` 锁内 `failed` 共享：等锁期间其它调用刚对同一代凭据失败过
    // （仍在退避窗口内）时直接沿用该结果，不再花同一枚 refresh token。
    if shared_failure_while_waiting(&account, &current) {
        return (current, RefreshOutcome::Transient);
    }

    let previous_access_token = current.get("access_token").cloned();
    let Some(rt) = plain_refresh_token(&current) else {
        current["needs_relogin"] = json!(true);
        current["needs_relogin_reason"] = json!(if is_envelope(&current, "access_token") {
            "该账号凭据为 WorkBuddy 加密信封态，无法由本应用续期；切换不受影响，重新扫码登录可恢复签到 / 积分等功能"
        } else {
            "缺少 refresh token，无法刷新，需重新登录"
        });
        let _ = upsert_account(&current);
        return (current, RefreshOutcome::MissingRefreshToken);
    };

    let headers = refresh_headers(&current, &rt);
    // 刷新必须走账号自身档位（云托管企业走企业域）：把国际版 token 打到国内网关等于登录失效。
    let url = refresh_url(&current);
    let (status, _resp_headers, text) =
        http_request_raw(&url, "POST", Some(json!({})), Some(&headers), None, true).await;
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let body_code = response_code(&body).unwrap_or(0);
    let is_success =
        status != 0 && (200..300).contains(&status) && (body_code == 0 || body_code == 200);
    if !is_success {
        let failure = parse_refresh_error(status, &text);
        if is_definitive_rejection(i64::from(status), failure.code, &failure.search_text) {
            current["needs_relogin"] = json!(true);
            current["needs_relogin_reason"] = json!(format!(
                "刷新失败(code={}): {}",
                failure.code, failure.message
            ));
            if let Some(map) = current.as_object_mut() {
                for key in ["next_refresh_at", "refresh_failures"] {
                    map.remove(key);
                }
            }
            let _ = upsert_account(&current);
            return (current, RefreshOutcome::Rejected);
        }
        record_transient_failure(
            &mut current,
            &format!("刷新失败(code={}): {}", failure.code, failure.message),
        );
        let _ = upsert_account(&current);
        return (current, RefreshOutcome::Transient);
    }

    let data = body.get("data").cloned().unwrap_or_else(|| json!({}));
    let new_at = data
        .get("accessToken")
        .and_then(|v| v.as_str())
        .or_else(|| data.get("access_token").and_then(|v| v.as_str()))
        .map(|s| s.to_string());
    let Some(new_at) = new_at else {
        // 200 却没有新 token 属于协议异常：按瞬时失败处理，旧 token 继续用，
        // 不因此把账号判成掉登录。
        record_transient_failure(&mut current, "刷新响应缺少 accessToken");
        let _ = upsert_account(&current);
        return (current, RefreshOutcome::Transient);
    };

    current["access_token"] = json!(new_at);
    apply_refresh_token_fields(&mut current, &data);
    // 官方接口只返回相对 expiresIn（秒），需换算为绝对时间戳
    let new_exp = norm_ts(data.get("expiresAt").or_else(|| data.get("expires_at")));
    let new_exp = match new_exp {
        Some(v) => Some(v),
        None => data
            .get("expiresIn")
            .and_then(|v| v.as_i64())
            .map(|e| now_ms() + e * 1000),
    };
    if let Some(v) = new_exp {
        current["expiresAt"] = json!(v);
    }
    current["refreshedAt"] = json!(now_ms());
    // 账号库这一代重新成为唯一真源：客户端信封代的留档作废（新 token 会写回认证文件）。
    if let Some(map) = current.as_object_mut() {
        map.remove("client_auth");
    }
    clear_refresh_marks(&mut current);
    let _ = upsert_account(&current);
    write_back_to_auth_file(&current, previous_access_token.as_ref());
    (current, RefreshOutcome::Refreshed)
}

/// 刷新单账号 token（POST /v2/plugin/auth/token/refresh），成功则落盘并返回新账号。
///
/// 刷新失败时只有「服务端明确拒绝」才标记 needs_relogin；瞬时失败按退避重试。
pub async fn refresh_account_token(account: Value) -> Value {
    refresh_account_token_with_outcome(account).await.0
}

/// 惰性刷新：expiresAt 缺失或剩余 < lazy_refresh_hours 则刷新。返回最新账号。
pub async fn ensure_fresh_token(mut account: Value, cfg: &Value) -> Value {
    // 客户端持有的加密信封一代不在这里消费明文 refresh token。
    if client_held(&account) {
        return account;
    }
    // 清掉旧版本误写的非 gone 刷新失败标记（连带退避），避免账号一直背着红标或挡住切号。
    if clear_stale_relogin_mark(&mut account) {
        let _ = upsert_account(&account);
    }
    // 已经在失败退避窗口里：这次不发请求，旧 token 继续用。
    if backoff_active(&account) {
        return account;
    }
    let lazy_h = cfg
        .get("lazy_refresh_hours")
        .and_then(|v| v.as_i64())
        .unwrap_or(24);
    let exp = account.get("expiresAt").and_then(|v| v.as_i64());
    let stale = match exp {
        Some(e) => now_ms() >= e || e - now_ms() < lazy_h * 3600 * 1000,
        None => true,
    };
    let has_rt = !account
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .is_empty();
    if stale && has_rt {
        account = refresh_account_token(account).await;
    }
    account
}

/// 切号前把目标账号的凭据对齐到最新一代（宿主在写认证文件前调用）。
///
/// 目的是让写进认证文件的那一代 token 就是「当前唯一活着的一代」：客户端启动后拿
/// 被轮转掉的 refresh token 续期会被服务端拒绝，用户看到的就是刚切过去就掉登录。
///
/// 只有一种情况返回 `Err`：服务端明确拒绝（refresh token 已吊销）且 access token
/// 已经过期——此时写进去必然立刻掉线，不如让用户先重新扫码登录。
pub async fn prepare_account_for_switch(account_id: &str) -> Result<Value, String> {
    let account = find_account(account_id).ok_or_else(|| format!("账号不存在: {account_id}"))?;
    let cfg = load_checkin_config();
    let fresh = ensure_fresh_token(account, &cfg).await;
    let rejected = fresh.get("needs_relogin").and_then(Value::as_bool) == Some(true);
    let access_expired = fresh
        .get("expiresAt")
        .and_then(Value::as_i64)
        .is_some_and(|exp| exp <= now_ms());
    // 凭据由客户端持有的账号不在此拦截：信封只能原样写回，写回才有登录态。
    let client_owned = client_held(&fresh);
    // 除了服务端明确拒绝，没有可续期的 refresh token 同样是「写进去必然掉线」。
    let cannot_renew = plain_refresh_token(&fresh).is_none();
    if (rejected || cannot_renew) && access_expired && !client_owned {
        return Err(format!(
            "该账号登录态已失效（{}），切过去会立刻掉线；请先重新扫码登录该账号",
            fresh
                .get("needs_relogin_reason")
                .and_then(Value::as_str)
                .unwrap_or("refresh token 已被吊销")
        ));
    }
    Ok(fresh)
}

/// 保活检查：每天由后台循环调用一次，默认（keepalive_days <= 0）无条件刷新
/// 全部带 refresh token 的账号；keepalive_days > 0 时仅刷新剩余不足该天数的账号。
///
/// 高频保活是为了避免官方服务端清理闲置的 refresh 会话——曾出现闲置数天后
/// 刷新返回 12153 invalid_grant（Session doesn't have required client）导致
/// 账号被迫重新登录。
pub async fn run_keepalive_cycle() -> Value {
    let Some(_guard) = RunFlagGuard::try_acquire(&KEEPALIVE_RUNNING) else {
        return json!({"skipped": "already_running"});
    };
    let cfg = load_checkin_config();
    let keep_days = cfg
        .get("keepalive_days")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let accounts = crate::modules::account::load_accounts();
    let total = accounts.len();
    let mut results: Vec<Value> = Vec::new();
    for mut acc in accounts {
        if clear_stale_relogin_mark(&mut acc) {
            let _ = upsert_account(&acc);
        }
        let exp = acc.get("expiresAt").and_then(|v| v.as_i64());
        let stale = keep_days <= 0
            || match exp {
                Some(e) => now_ms() >= e || e - now_ms() < keep_days * 24 * 3600 * 1000,
                None => true,
            };
        if !stale {
            continue;
        }
        // 官方客户端持有最新一代（client_auth 信封）或凭据本身就是信封态：保活不碰它，
        // 也不把客户端持有的登录态标成需重新登录。
        if client_held(&acc) {
            results.push(json!({
                "email": account_display_name(&acc),
                "status": RefreshOutcome::AppOwned.as_str(),
            }));
            continue;
        }
        if plain_refresh_token(&acc).is_none() {
            let mut marked = acc.clone();
            marked["needs_relogin"] = json!(true);
            marked["needs_relogin_reason"] = json!(if is_envelope(&marked, "access_token") {
                "该账号凭据为 WorkBuddy 加密信封态，无法由本应用续期；切换不受影响，重新扫码登录可恢复签到 / 积分等功能"
            } else {
                "缺少 refresh token，无法保活，需重新登录"
            });
            let _ = upsert_account(&marked);
            results.push(json!({
                "email": account_display_name(&marked),
                "status": RefreshOutcome::MissingRefreshToken.as_str(),
            }));
            continue;
        }
        let (fresh, outcome) = refresh_account_token_with_outcome(acc).await;
        let error = fresh
            .get("needs_relogin_reason")
            .or_else(|| fresh.get("last_refresh_error"))
            .and_then(Value::as_str)
            .map(str::to_string);
        results.push(json!({
            "email": account_display_name(&fresh),
            "status": outcome.as_str(),
            "error": error,
        }));
    }
    json!({"checked": total, "refreshed": results})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_url_follows_account_variant() {
        // 旧账号（无档位字段）→ 国内版，与改造前逐字一致。
        assert_eq!(
            refresh_url(&json!({"uid": "u-1"})),
            format!(
                "{}/v2/plugin/auth/token/refresh",
                crate::modules::variant::WbVariant::Cn.api_endpoint()
            )
        );
        assert_eq!(
            refresh_url(&json!({"uid": "u-1", "access_token": "t"})),
            "https://www.codebuddy.cn/v2/plugin/auth/token/refresh"
        );
        // 国际版账号 → 国际版域名。
        assert_eq!(
            refresh_url(&json!({"uid": "u-2", "variant": "ai"})),
            format!(
                "{}/v2/plugin/auth/token/refresh",
                crate::modules::variant::WbVariant::Ai.api_endpoint()
            )
        );
        assert_ne!(
            refresh_url(&json!({"variant": "ai"})),
            refresh_url(&json!({"variant": "cn"}))
        );
    }

    /// AC11：刷新请求头必须带 `X-Auth-Refresh-Source: plugin`，两个档位都覆盖。
    ///
    /// 断言为 `Some("plugin")`：头被删掉时为 `None`，用例立即失败，不会被写成恒真。
    #[test]
    fn refresh_headers_always_declare_plugin_refresh_source() {
        let cases = [
            // 国内版：旧账号（无档位字段）与显式档位各一例。
            json!({"uid": "u-cn", "access_token": "at", "refresh_token": "rt"}),
            json!({"uid": "u-cn", "access_token": "at", "variant": "cn"}),
            // 国际版：D1 的失败现场。
            json!({"uid": "u-ai", "access_token": "at", "variant": "ai"}),
        ];
        for account in cases {
            let headers = refresh_headers(&account, "rt-value");
            assert_eq!(
                headers.get("X-Auth-Refresh-Source").map(String::as_str),
                Some("plugin"),
                "刷新请求头缺少 X-Auth-Refresh-Source: plugin（{account}）"
            );
            // 刷新请求的 UA 是客户端自身的 `WorkBuddy/<app>`（插件 `call()`）。
            assert_eq!(
                headers.get("User-Agent").map(String::as_str),
                Some(variant_of(&account).client_user_agent().as_str()),
                "刷新请求头 UA 应随档位（{account}）"
            );
            // 刷新会话头不能被这次改动挤掉。
            assert_eq!(
                headers.get("X-Refresh-Token").map(String::as_str),
                Some("rt-value")
            );
            // 刷新不带过期的 Authorization / X-User-Id（对齐插件 spend()；带上过期 Bearer
            // 会被网关先按 401 拒绝，导致误判登录态）。
            assert!(
                !headers.contains_key("Authorization"),
                "刷新请求不应带 Authorization"
            );
            assert!(
                !headers.contains_key("X-User-Id"),
                "刷新请求不应带 X-User-Id"
            );
            // 刷新不带 platform 查询参数/头：官方刷新同样不带（research §2 已推翻旧假设）。
            assert!(!headers.contains_key("platform"));
        }
        // X-Domain 缺省回落档位接口域；企业账号带企业头。
        let ai = json!({"uid": "u-ai", "variant": "ai"});
        let headers = refresh_headers(&ai, "rt");
        assert_eq!(
            headers.get("X-Domain").map(String::as_str),
            Some("www.workbuddy.ai")
        );
        let enterprise = json!({"uid": "u-ent", "variant": "cn", "enterpriseId": "ent-1"});
        let headers = refresh_headers(&enterprise, "rt");
        assert_eq!(
            headers.get("X-Enterprise-Id").map(String::as_str),
            Some("ent-1")
        );
        assert_eq!(
            headers.get("X-Tenant-Id").map(String::as_str),
            Some("ent-1")
        );
    }

    /// 对齐 Magpie 0.2.89 `signInGone` / `unsure.test.mjs`：只有 `invalid_grant` 或
    /// 带 12153 / HTTP 401 语境的 `revoked` 才算掉登录；12153 本身只代表刷新失败。
    #[test]
    fn only_explicit_rejection_counts_as_signed_out() {
        // Magpie unsure.test.mjs 的 GONE 六类样例（status, body code, search text）。
        for (status, code, text) in [
            (
                401,
                12153,
                "refresh token failed:idsvc token: invalid_grant: refresh token revoked (http 401)",
            ),
            (
                401,
                12153,
                "12153:refresh token failed:400 Bad Request: invalid_grant: Invalid refresh token",
            ),
            (401, 12153, "refresh token failed: Refresh Token Revoked"),
            (200, 12153, "refresh token revoked"),
            (401, 10000, "10000:invalid_grant: refresh token revoked"),
            (401, 401, r#"{"error":"invalid_grant"}"#),
        ] {
            assert!(
                is_definitive_rejection(status, code, text),
                "应判为掉登录: status={status}, code={code}, text={text}"
            );
        }

        // Magpie unsure.test.mjs 的 UNSURE 九类样例 + 历史裸 401 / 传输错误样例（重点是裸 12153 不判死）。
        for (status, code, text) in [
            (
                401,
                12153,
                "refresh token failed:idsvc token: context deadline exceeded",
            ),
            (
                500,
                12153,
                "refresh token failed:idsvc token: context deadline exceeded",
            ),
            (
                200,
                12153,
                "refresh token failed:idsvc token: context deadline exceeded",
            ),
            (401, 12153, "error 12153"),
            (401, 10000, "10000:token format error"),
            (401, 11001, "refresh token expired"),
            (200, 11002, "bad refresh"),
            (403, 11004, "refused"),
            (
                401,
                401,
                "<html><head><title>401 Authorization Required</title></head></html>",
            ),
            (401, 401, "unauthorized"),
            (400, 400, "invalid_token"),
            (401, 401, "token invalid"),
            (-1, -1, "error sending request for url"),
            (500, 500, "internal server error"),
            (502, 502, "<html>bad gateway</html>"),
            (429, 429, "too many requests"),
            (0, 0, ""),
        ] {
            assert!(
                !is_definitive_rejection(status, code, text),
                "不应判为掉登录: status={status}, code={code}, text={text}"
            );
        }
    }

    #[test]
    fn parse_refresh_error_keeps_http_status_and_extracts_words() {
        // 12153 无掉登录词即使在 HTTP 401 下也不判死；status 与 body code 分开保留。
        let f = parse_refresh_error(401, r#"{"code":12153,"msg":"context deadline exceeded"}"#);
        assert_eq!(f.code, 12153);
        assert!(!is_definitive_rejection(401, f.code, &f.search_text));
        assert!(f.search_text.contains("context deadline exceeded"));

        // {"error":"invalid_grant"} 字符串字段也能捕获 invalid_grant。
        let f = parse_refresh_error(401, r#"{"error":"invalid_grant"}"#);
        assert!(is_definitive_rejection(401, f.code, &f.search_text));

        // 字符串业务码 "12153" + revoked 即使在 HTTP 200 下也判掉登录。
        let f = parse_refresh_error(200, r#"{"code":"12153","msg":"Refresh Token Revoked"}"#);
        assert_eq!(f.code, 12153);
        assert!(is_definitive_rejection(200, f.code, &f.search_text));

        // 网关前门 HTML 401（非 JSON 体）→ 未决不判死。
        let f = parse_refresh_error(
            401,
            "<html><head><title>401 Authorization Required</title></head></html>",
        );
        assert_eq!(f.code, 401);
        assert!(!is_definitive_rejection(401, f.code, &f.search_text));

        // 传输错误（http_request_raw 返回 status=0）→ code=-1，绝不判死。
        let f = parse_refresh_error(0, "error sending request: timed out");
        assert_eq!(f.code, -1);
        assert!(!is_definitive_rejection(0, f.code, &f.search_text));
    }

    #[test]
    fn stale_relogin_marks_clear_only_non_gone_refresh_rejections() {
        let mut a = json!({
            "access_token": "at", "refresh_token": "rt",
            "needs_relogin": true,
            "needs_relogin_reason": "刷新失败(code=12153): refresh token failed:idsvc token: context deadline exceeded",
            "refresh_failures": 3,
            "next_refresh_at": now_ms() + 600_000,
        });
        assert!(is_stale_relogin_mark(&a));
        assert!(clear_stale_relogin_mark(&mut a));
        assert!(a.get("needs_relogin").is_none());
        assert!(a.get("needs_relogin_reason").is_none());
        assert!(a.get("refresh_failures").is_none());
        assert!(!backoff_active(&a));

        // 真 gone 标记（含 invalid_grant / revoked）→ 保留。
        for reason in [
            "刷新失败(code=12153): refresh token revoked",
            "刷新失败(code=10000): invalid_grant: Invalid refresh token",
        ] {
            let m = json!({"needs_relogin": true, "needs_relogin_reason": reason});
            assert!(!is_stale_relogin_mark(&m));
        }

        // 结构性标记（缺 refresh token / 信封态）→ 保留。
        for reason in [
            "缺少 refresh token，无法刷新，需重新登录",
            "该账号凭据为 WorkBuddy 加密信封态，无法由本应用续期",
        ] {
            let m = json!({"needs_relogin": true, "needs_relogin_reason": reason});
            assert!(!is_stale_relogin_mark(&m));
        }
    }

    #[test]
    fn refresh_url_uses_cloud_hosted_endpoint_for_enterprise_domain() {
        assert_eq!(
            refresh_url(&json!({"uid": "u", "domain": "team.sso.copilot.tencent.com"})),
            "https://team.sso.copilot.tencent.com/v2/plugin/auth/token/refresh"
        );
        assert_eq!(
            refresh_url(&json!({"uid": "u", "domain": "tencent.sso.copilot.tencent.com"})),
            crate::modules::variant::WbVariant::Cn
                .api_endpoint()
                .to_string()
                + "/v2/plugin/auth/token/refresh"
        );
    }

    #[test]
    fn shared_failure_while_waiting_only_shares_new_failures() {
        let before = json!({"refresh_failures": 2});
        // 手动刷新 / 保活刚读库：计数未变，即使库里有退避也不拦截。
        let mut current = before.clone();
        current["next_refresh_at"] = json!(now_ms() + 60_000);
        assert!(!shared_failure_while_waiting(&before, &current));

        // 等锁期间另一个并发调用刚失败了一次：计数 +1 且仍在退避窗口 → 共享该失败。
        current["refresh_failures"] = json!(3);
        assert!(shared_failure_while_waiting(&before, &current));

        // 已过期出退避窗口（失败很早以前）→ 不共享。
        current["next_refresh_at"] = json!(now_ms() - 1000);
        assert!(!shared_failure_while_waiting(&before, &current));
    }

    /// 客户端持有最新一代（client_auth 信封）的账号不得再拿明文 refresh token 去刷新。
    #[test]
    fn client_owned_accounts_are_never_refreshed() {
        let owned = json!({
            "uid": "u-1",
            "access_token": "old-at",
            "refresh_token": "old-rt",
            "client_auth": {
                "accessToken": {"$wbEncrypted": 1, "envelope": "enc-at"},
                "refreshToken": {"$wbEncrypted": 1, "envelope": "enc-rt"},
            }
        });
        assert!(client_owned(&owned));
        assert!(!client_owned(&json!({"uid": "u-2", "refresh_token": "rt"})));
        assert!(!client_owned(&json!({"uid": "u-3", "client_auth": null})));
        assert!(!client_owned(&json!({"uid": "u-4", "client_auth": "bad"})));

        // 凭据本身就是 WorkBuddy 5.13+ 加密信封（本机登录态导入）：同样由客户端持有，
        // 续期 / 保活不得去刷新或把它标成需重新登录。
        let envelope_only = json!({
            "uid": "u-5",
            "access_token": {"$wbEncrypted": 1, "envelope": "enc-at"},
            "refresh_token": {"$wbEncrypted": 1, "envelope": "enc-rt"},
        });
        assert!(client_held(&envelope_only));
        assert!(client_held(&owned));
        assert!(!client_held(
            &json!({"uid": "u-6", "access_token": "at", "refresh_token": "rt"})
        ));
    }

    /// 退避按 1 分钟起翻倍并封顶，避免瞬时失败后要么立刻重试、要么永久放弃。
    #[test]
    fn transient_failures_back_off_exponentially_and_cap() {
        assert_eq!(backoff_delay_ms(1), 60_000);
        assert_eq!(backoff_delay_ms(2), 120_000);
        assert_eq!(backoff_delay_ms(3), 240_000);
        assert_eq!(backoff_delay_ms(7), MAX_BACKOFF_MS);
        assert_eq!(backoff_delay_ms(99), MAX_BACKOFF_MS);

        let mut account = json!({"access_token": "at", "refresh_token": "rt"});
        record_transient_failure(&mut account, "断网");
        assert_eq!(account["refresh_failures"], 1);
        assert_eq!(account["last_refresh_error"], "断网");
        assert!(backoff_active(&account));
        // 瞬时失败不得改动凭据，也不得判定掉登录。
        assert_eq!(account["access_token"], "at");
        assert!(account.get("needs_relogin").is_none());

        clear_refresh_marks(&mut account);
        assert!(!backoff_active(&account));
        assert!(account.get("refresh_failures").is_none());
    }

    /// 认证文件里若是客户端新续期出来的明文一代，采纳；更旧的一代则不采纳。
    #[test]
    fn adopt_plan_follows_the_newer_generation() {
        let account = json!({
            "uid": "u-1",
            "access_token": "at-store",
            "refresh_token": "rt-store",
            "refreshedAt": 1_000_000_000_000i64,
        });
        let plain_newer = AuthCredentialSnapshot {
            uid: "u-1".to_string(),
            enterprise_id: None,
            access_token: json!("at-file"),
            refresh_token: json!("rt-file"),
            expires_at: Some(2_000_000_000_000),
            refresh_expires_at: Some(3_000_000_000_000),
            refreshed_at: Some(2_000_000_000_000),
            logged_out: false,
        };
        assert_eq!(
            plan_from_snapshot(&account, &plain_newer),
            AuthFilePlan::Adopt,
            "文件那一代更新时必须采纳，否则会拿被轮转掉的 refresh token 去刷新"
        );

        // 文件更旧（客户端还没续期过）：账号库才是真源。
        let stale = AuthCredentialSnapshot {
            refreshed_at: Some(500_000_000_000),
            ..plain_newer.clone()
        };
        assert_eq!(plan_from_snapshot(&account, &stale), AuthFilePlan::Ignore);

        // 加密信封：解不开，只能由客户端续期，但要留档。
        let envelope = AuthCredentialSnapshot {
            access_token: json!({"$wbEncrypted": 1, "envelope": "..."}),
            refresh_token: json!({"$wbEncrypted": 1, "envelope": "..."}),
            ..plain_newer.clone()
        };
        assert_eq!(
            plan_from_snapshot(&account, &envelope),
            AuthFilePlan::AppOwned
        );

        // 别的账号 / 已退出：与本次刷新无关。
        let other_uid = AuthCredentialSnapshot {
            uid: "u-2".to_string(),
            ..plain_newer.clone()
        };
        assert_eq!(
            plan_from_snapshot(&account, &other_uid),
            AuthFilePlan::Ignore
        );
        let logged_out = AuthCredentialSnapshot {
            logged_out: true,
            ..plain_newer.clone()
        };
        assert_eq!(
            plan_from_snapshot(&account, &logged_out),
            AuthFilePlan::Ignore
        );

        // 同一代（切换时由本应用写入）不需要任何对齐动作。
        let same = AuthCredentialSnapshot {
            access_token: json!("at-store"),
            refresh_token: json!("rt-store"),
            ..plain_newer.clone()
        };
        assert_eq!(plan_from_snapshot(&account, &same), AuthFilePlan::Ignore);
    }

    /// 写回只发生「文件里还是我们刚消费掉的那一代」时：客户端抢先续期后不能拿明文覆盖信封。
    #[test]
    fn write_back_only_when_auth_file_still_holds_consumed_generation() {
        let account = json!({"uid": "u-1", "access_token": "at-new", "refresh_token": "rt-new"});
        let snapshot = AuthCredentialSnapshot {
            uid: "u-1".to_string(),
            enterprise_id: None,
            access_token: json!("at-old"),
            refresh_token: json!("rt-old"),
            expires_at: None,
            refresh_expires_at: None,
            refreshed_at: Some(10),
            logged_out: false,
        };
        assert!(should_write_back(
            &account,
            &snapshot,
            Some(&json!("at-old"))
        ));

        // 客户端已经换成它自己的一代（信封）：不能覆盖。
        let client_owned = AuthCredentialSnapshot {
            access_token: json!({"$wbEncrypted": 1, "envelope": "..."}),
            ..snapshot.clone()
        };
        assert!(!should_write_back(
            &account,
            &client_owned,
            Some(&json!("at-old"))
        ));

        // 文件里已经是新 token（另一次刷新先写回）：无需重复写。
        let already_new = AuthCredentialSnapshot {
            access_token: json!("at-new"),
            ..snapshot.clone()
        };
        assert!(!should_write_back(
            &account,
            &already_new,
            Some(&json!("at-old"))
        ));

        // 退出标记存在：不写回，避免把用户已经退出的账号偷偷登回来。
        let logged_out = AuthCredentialSnapshot {
            logged_out: true,
            ..snapshot.clone()
        };
        assert!(!should_write_back(
            &account,
            &logged_out,
            Some(&json!("at-old"))
        ));

        // 文件当前是别的账号：与本次刷新无关。
        let other = AuthCredentialSnapshot {
            uid: "u-9".to_string(),
            ..snapshot.clone()
        };
        assert!(!should_write_back(&account, &other, Some(&json!("at-old"))));
    }

    /// 拿锁后若库里已经换过一代，就不能再用旧快照里的 refresh token 续期。
    #[test]
    fn generation_comparison_detects_rotation() {
        let snapshot = json!({"access_token": "at-1", "refresh_token": "rt-1"});
        assert!(same_generation(&snapshot, &snapshot.clone()));
        let rotated = json!({"access_token": "at-2", "refresh_token": "rt-2"});
        assert!(!same_generation(&snapshot, &rotated));
        // 只轮转 refresh token 也算换了一代。
        let rt_only = json!({"access_token": "at-1", "refresh_token": "rt-2"});
        assert!(!same_generation(&snapshot, &rt_only));
    }

    #[test]
    fn refresh_lock_path_is_per_account_and_filename_safe() {
        let a = refresh_lock_path(Some("account-a"));
        let b = refresh_lock_path(Some("account-b"));
        assert_ne!(a, b);
        assert!(a.to_string_lossy().contains("locks"));
        let weird = refresh_lock_path(Some("../../etc/passwd"));
        let name = weird.file_name().unwrap().to_string_lossy().to_string();
        assert!(!name.contains('/') && !name.contains('\\'), "{name}");
    }

    fn jwt_with_exp(exp: i64) -> String {
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::json!({"exp": exp}).to_string());
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn jwt_exp_reads_payload_and_rejects_non_jwt() {
        let token = jwt_with_exp(1_900_000_000);
        assert_eq!(jwt_exp_ms(&token), Some(1_900_000_000_000));
        assert_eq!(jwt_exp_ms("opaque-refresh-token"), None);
        assert_eq!(jwt_exp_ms("abc.def.ghi"), None);
        assert_eq!(jwt_exp_ms(""), None);
    }

    /// 对齐插件 `merge`：响应给了到期时间就用；否则新 refresh token 从自身 JWT exp 取，
    /// 读不出则移除字段（未知），绝不沿用上一枚 refresh token 的到期时间。
    #[test]
    fn refresh_expiry_never_keeps_the_previous_tokens_end() {
        let new_rt = jwt_with_exp(1_900_000_000);
        let before = now_ms();
        let mut account = json!({
            "refresh_token": "old-rt",
            "refreshExpiresAt": 111_000i64,
        });

        // 1) 绝对到期时间优先。
        apply_refresh_token_fields(
            &mut account,
            &json!({"refreshToken": new_rt, "refreshExpiresAt": 1_700_000_000_000i64}),
        );
        assert_eq!(account["refresh_token"], new_rt);
        assert_eq!(account["refreshExpiresAt"], 1_700_000_000_000i64);

        // 2) 相对秒数换算。
        apply_refresh_token_fields(&mut account, &json!({"refreshExpiresIn": 3600}));
        let exp = account["refreshExpiresAt"].as_i64().unwrap();
        assert!(exp >= before + 3_600_000 && exp <= now_ms() + 3_600_000);

        // 3) 没给到期时间但返回 JWT refresh token：取自身 exp。
        apply_refresh_token_fields(
            &mut account,
            &json!({"refreshToken": jwt_with_exp(1_800_000_000)}),
        );
        assert_eq!(account["refreshExpiresAt"], 1_800_000_000_000i64);

        // 4) 没给到期时间且新 refresh token 不透明：移除旧值（视为未知）。
        apply_refresh_token_fields(&mut account, &json!({"refreshToken": "opaque-new"}));
        assert_eq!(account["refresh_token"], "opaque-new");
        assert!(
            account.get("refreshExpiresAt").is_none(),
            "不能用旧 refresh token 的到期时间冒充新 token 的: {account}"
        );

        // 5) 响应没返回 refresh token 也没给时间：保持原值不变。
        let mut same = json!({"refresh_token": "rt", "refreshExpiresAt": 222_000i64});
        apply_refresh_token_fields(&mut same, &json!({"accessToken": "at"}));
        assert_eq!(same["refresh_token"], "rt");
        assert_eq!(same["refreshExpiresAt"], 222_000);
    }
}
