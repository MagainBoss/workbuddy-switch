//! hook 信号消费：把 `~/.wb-switch/hook-events.jsonl` 里的 `Stop` / `FinalStop` payload
//! 变成限额台账条目。
//!
//! 数据流：hook 脚本 append payload（行级、O_APPEND）→ 本模块按**已读 offset** 逐行消费
//! （只有完整行才处理，写到一半的行留到下一轮）→ 识别限额文案（`QUOTA_MARKERS`）并取官方
//! 恢复时刻（`limits::parse_reset_at`）→ 归因（CLI：该 429 请求发出时该会话的进程启动时刻
//! 不早于 `state.json` 写入时刻即当前账号；WorkBuddy：登录态文件 / 会话表）→ 入账
//! （内存 + 落盘）→ 由宿主 emit `rate-limits-updated` 通知前端。
//!
//! 关键决定（实施时定的开放点）：
//! - **消费方式**：记 offset + 到 1 MB 轮转（`rename` 后再读旧 inode 的增量），不裁剪写入方
//!   正在追加的文件；轮转失败不动文件，宁可继续增长也不丢事件。
//! - **CLI 归因**：key 是**进程级快照**（切换只对新进程生效）。「活进程 key == 当前账号」
//!   是显式不变式（INV，见 `.trellis/spec/wb-switch-core/backend/rate-limit-ledger.md`）：
//!   手动切换先关进程再写 `state.json`，自动轮换只在没有存活会话时才切。因此归因只需
//!   「读当前账号 + 一个陈旧守卫」，判据是**该 429 请求自身的时刻**（`request_time_of`：
//!   文案尾部 `(requestId/sessionId)` 里的 UUIDv7 requestId，前 48 位 = 毫秒时刻）：
//!   取「请求时刻该会话的进程启动时刻」（`sessions/<pid>.json` 的 `startedAt`，兜底
//!   transcript 首行），`startedAt ≥ state.json mtime` → 当前账号；早于 mtime ⇒ INV 被破坏
//!   （有进程持旧 key）⇒ 丢弃 + 告警。用请求时刻而不是消费时刻，是为了挡住「会话恢复 /
//!   压缩时新进程重放上一轮（旧账号）的 429 文案」——`Stop` 的 `last_assistant_message`
//!   是「会话最后一条助手消息」，可以属于更早的一轮、更早的账号（2026-09-21 本机实证）。
//!   请求时刻取不到 / 不合理 / 快照取不到都丢弃：宁可少显示，不可显示错账号。
//! - **WorkBuddy 归因**：① 客户端登录态文件里的 uid → 账号库；② 兜底用会话 id 查 `sessions`
//!   表（与日志扫描同源）；都拿不到就丢弃（宁可少显示，不可显示错账号）。
//! - **轮询节奏**：1 秒一次 `stat`（未变则不做任何读取），hook 事件要求秒级可见；
//!   不引入 `notify` 依赖（本 crate 不新增依赖）。
//!
//! 事件 payload 不含账号 uid：CLI 的 key 归属由「429 请求时刻的进程快照」决定，WorkBuddy 由
//! 触发当轮的登录态决定，因此必须在事件到达时归因，不能延后。
//!
//! VS Code 内的 CodeBuddy 插件也读同一份 `~/.codebuddy/settings.json`、同样会触发 `Stop`，但它的
//! payload **没有** `last_assistant_message`（本机实测：只有 `session_id` / `transcript_path` /
//! `model` / `client` 等字段），拿不到限额文案与恢复时刻。因此插件来源不在这里入账（这些行会被
//! 正常消费并忽略），限流只能由 `limits.rs` 的插件日志扫描发现。

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::modules::account;
use crate::modules::config::{atomic_write, now_ms, store_dir};
use crate::modules::limits::{self, Resolved};
use crate::modules::rate_limit_hook;
use crate::modules::variant::WbVariant;

/// 后端状态文件名（offset + 已归因的限额条目）。
const STATE_FILE_NAME: &str = "rate_limit_state.json";

/// 消费到该字节数后轮转事件文件，避免无限增长（一次事件一行，常规使用远低于此）。
const COMPACT_AFTER_BYTES: u64 = 1024 * 1024;

/// watcher 轮询间隔：一次 `stat`，hook 事件要求秒级可见（AC1）。
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// 模型字段的未知哨兵值（与 IDE 解析同一套）：不得作为模型名展示。
const MODEL_SENTINELS: [&str; 3] = ["auto", "undefined", "null"];

// ---------------------------------------------------------------------------
// 状态
// ---------------------------------------------------------------------------

/// 一条已归因的限额事件（落盘形态）。
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredEntry {
    account_id: String,
    model: Option<String>,
    reset_at: i64,
    first_seen_at: i64,
    hit_count: u32,
}

/// 后端持有的状态：事件文件已读偏移 + 当前有效的限额条目。
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct State {
    offset: u64,
    /// 最近一次入账的 hook 限额事件时刻（诊断用）。
    last_event_at: Option<i64>,
    events: Vec<StoredEntry>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

pub fn state_path() -> PathBuf {
    store_dir().join(STATE_FILE_NAME)
}

fn load_state(path: &Path) -> State {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<State>(&text).ok())
        .unwrap_or_default()
}

fn save_state(path: &Path, state: &State) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    atomic_write(
        path,
        &serde_json::to_string_pretty(state).unwrap_or_default(),
    )
}

// ---------------------------------------------------------------------------
// payload 解析
// ---------------------------------------------------------------------------

/// hook payload 里本模块用到的字段（其余字段与版本差异一律忽略）。
///
/// 历史事件行可能带已废弃的 `_hookTs`（旧脚本写入的时刻锚）：它不在结构里，
/// `serde` 默认忽略未知字段，因此这些行照常消费。
#[derive(Deserialize)]
struct HookPayload {
    #[serde(default)]
    transcript_path: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    last_assistant_message: Option<String>,
}

/// 事件的客户端来源（由 `transcript_path` 前缀判定）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookSource {
    /// WorkBuddy 客户端（`~/.workbuddy` / `~/.workbuddy-ai`）。
    WorkBuddy(WbVariant),
}

/// 一行 payload 里识别出的限额事件（来源判定需要环境，见 `source_of`）。
struct QuotaEvent {
    transcript_path: String,
    session_id: Option<String>,
    model: Option<String>,
    reset_at: i64,
}

/// 一行 payload → 限额事件；非限额行、解析失败、缺恢复时刻统一返回 None（静默忽略）。
fn parse_quota_line(line: &str) -> Option<QuotaEvent> {
    let payload: HookPayload = serde_json::from_str(line.trim()).ok()?;
    // 限额文案在 `last_assistant_message` 里；`FinalStop` 等没有该字段的事件行直接忽略。
    let message = payload.last_assistant_message.as_deref()?;
    if !limits::QUOTA_MARKERS
        .iter()
        .any(|marker| message.contains(marker))
    {
        return None;
    }
    // 取不到官方恢复时刻就不是可入账的限额事件（不猜时间）。
    let reset_at = limits::parse_reset_at(message)?;
    // 模型直接采用**本次 payload** 的字段：它是 429 当轮客户端侧选定的模型，
    // 与失败请求同轮（不读 transcript 全文猜模型 —— 延迟消费时那段文本已经属于
    // 之后的轮次，会给出别的模型，2026-09-19 实证假 chip）。
    let model = payload
        .model
        .filter(|model| !MODEL_SENTINELS.contains(&model.as_str()))
        .filter(|model| !model.trim().is_empty());
    Some(QuotaEvent {
        transcript_path: payload.transcript_path?,
        session_id: payload.session_id,
        model,
        reset_at,
        // 请求时刻只从**文案本身**取：payload 的其它字段（如 `generation_id`）是「轮」的 id，
        // 会话恢复后指向新轮，用它判陈旧会漏判（见 research 文档的取舍）。
    })
}

/// 由 `transcript_path` 前缀判定来源；不匹配（IDE 路径、空路径、未知客户端）返回 None。
fn source_of(transcript_path: &str, roots: &[(PathBuf, HookSource)]) -> Option<HookSource> {
    let path = Path::new(transcript_path);
    roots
        .iter()
        .find(|(root, _)| path.starts_with(root))
        .map(|(_, source)| *source)
}

// ---------------------------------------------------------------------------
// 归因
// ---------------------------------------------------------------------------

/// 归因所需的路径与账号库（显式传入，单测不得触碰真实用户数据）。
struct IngestContext<'a> {
    events: PathBuf,
    state_path: PathBuf,
    accounts: Vec<Value>,
    /// transcript 路径前缀 → 来源。
    source_roots: Vec<(PathBuf, HookSource)>,
    /// 两档位的客户端登录态文件。
    auth_file_paths: Vec<(WbVariant, PathBuf)>,
    /// 兜底：会话 id → 账号 id（默认实现查 `sessions` 表）。
    session_lookup: &'a dyn Fn(WbVariant, &str) -> Option<String>,
}

impl IngestContext<'_> {
    /// 真实运行环境（读真实账号库与真实状态文件）。
    fn real() -> IngestContext<'static> {
        let source_roots = WbVariant::ALL
            .into_iter()
            .map(|variant| (variant.data_root(), HookSource::WorkBuddy(variant)))
            .collect();
        IngestContext {
            events: rate_limit_hook::events_path(),
            state_path: state_path(),
            accounts: account::load_accounts(),
            source_roots,
            auth_file_paths: WbVariant::ALL
                .into_iter()
                .map(|variant| (variant, crate::modules::auth_file::auth_file_path(variant)))
                .collect(),
            session_lookup: &session_account_lookup,
        }
    }
}

/// 默认的会话兜底查询：与日志扫描共用 `limits::account_by_session`。
fn session_account_lookup(variant: WbVariant, session_id: &str) -> Option<String> {
    let sessions = std::collections::BTreeSet::from([session_id.to_string()]);
    limits::account_by_session(variant, &sessions)
        .get(session_id)
        .cloned()
}

/// 账号库里按 uid 找账号 id（uid 在库内唯一，不按档位过滤）。
fn account_id_by_uid(accounts: &[Value], uid: &str) -> Option<String> {
    accounts
        .iter()
        .find(|acc| account::get_str(acc, "uid").as_deref() == Some(uid))
        .and_then(|acc| account::get_str(acc, "id"))
}

/// 客户端登录态文件里的 uid（`account.uid`，兼容根节点 `uid`）。
fn auth_file_uid(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let root: Value = serde_json::from_str(&text).ok()?;
    root.get("account")
        .and_then(|account| account.get("uid"))
        .and_then(Value::as_str)
        .or_else(|| root.get("uid").and_then(Value::as_str))
        .map(str::trim)
        .filter(|uid| !uid.is_empty())
        .map(str::to_string)
}

/// 归因：payload 不含账号 uid，只能靠客户端侧登录态判断。
///
/// - WorkBuddy：① 登录态文件 uid → 账号库；② 会话 id 查 `sessions` 表兜底；
/// - 拿不到 → 丢弃（宁可少显示，不可显示错账号）。
fn attribute(
    event: &QuotaEvent,
    source: HookSource,
    ctx: &IngestContext,
    now: i64,
) -> Option<String> {
    let HookSource::WorkBuddy(variant) = source;
    let _ = now;
    let uid = ctx
        .auth_file_paths
        .iter()
        .find(|(candidate, _)| *candidate == variant)
        .and_then(|(_, path)| auth_file_uid(path));
    if let Some(account_id) = uid.and_then(|uid| account_id_by_uid(&ctx.accounts, &uid)) {
        return Some(account_id);
    }
    (ctx.session_lookup)(variant, event.session_id.as_deref()?)
}

// ---------------------------------------------------------------------------
// 消费
// ---------------------------------------------------------------------------

/// 事件文件是否还有未消费的字节（一次 `stat`；watcher 与查询路径共用）。
fn has_pending_bytes(events: &Path, offset: u64) -> bool {
    std::fs::metadata(events)
        .map(|metadata| metadata.len() != offset)
        .unwrap_or(false)
}

/// 只取到最后一个换行为止的完整行；返回（行集合，已消费字节数）。
///
/// 写到一半的行必须留给下一轮：客户端可能在任意时刻 append，半行 JSON 解析不出任何东西，
/// 直接消费会把这一行吃掉。
fn complete_lines(bytes: &[u8]) -> (Vec<String>, u64) {
    let Some(last_newline) = bytes.iter().rposition(|byte| *byte == b'\n') else {
        return (Vec::new(), 0);
    };
    let consumed = (last_newline + 1) as u64;
    let mut text = String::from_utf8_lossy(&bytes[..last_newline]).into_owned();
    // Windows PowerShell 5.1 的 `Add-Content -Encoding UTF8` **创建文件时**会写 BOM：
    // 首行带 `\u{feff}` 前缀，serde_json 解析必失败 ⇒ hook 装好后的**第一个**限额事件
    // 会被静默丢弃（2026-09-18 本机实证）。只在文本开头剥一次，开销可忽略。
    if text.starts_with('\u{feff}') {
        text.remove(0);
    }
    let lines = text
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    (lines, consumed)
}

/// 把一批行入账到状态；返回是否新增了条目。
fn ingest_lines(ctx: &IngestContext, state: &mut State, lines: &[String], now: i64) -> bool {
    let mut added = false;
    for line in lines {
        let Some(event) = parse_quota_line(line) else {
            continue;
        };
        let Some(source) = source_of(&event.transcript_path, &ctx.source_roots) else {
            continue;
        };
        let Some(account_id) = attribute(&event, source, ctx, now) else {
            continue;
        };
        merge_entry(
            &mut state.events,
            StoredEntry {
                account_id,
                model: event.model.clone(),
                reset_at: event.reset_at,
                first_seen_at: now,
                hit_count: 1,
            },
        );
        added = true;
    }
    if added {
        state.last_event_at = Some(now);
    }
    added
}

/// 同一次事件（同账号 + 同模型 + 同恢复时刻）只保留一条，命中行数累加。
fn merge_entry(events: &mut Vec<StoredEntry>, entry: StoredEntry) {
    if let Some(existing) = events.iter_mut().find(|existing| {
        existing.account_id == entry.account_id
            && existing.model == entry.model
            && existing.reset_at == entry.reset_at
    }) {
        existing.hit_count += entry.hit_count;
        existing.first_seen_at = existing.first_seen_at.min(entry.first_seen_at);
        return;
    }
    events.push(entry);
}

/// 清掉已过官方恢复时刻的条目，并转成台账条目。
fn live_entries(state: &mut State, now: i64) -> Vec<Resolved> {
    state.events.retain(|entry| entry.reset_at > now);
    state
        .events
        .iter()
        .map(|entry| Resolved {
            account_id: entry.account_id.clone(),
            model: entry.model.clone(),
            reset_at: entry.reset_at,
            first_seen_at: entry.first_seen_at,
            hit_count: entry.hit_count,
        })
        .collect()
}

/// 消费新字节；返回 `None` 表示「没有新字节」，`Some(changed)` 表示已消费（changed = 有新条目）。
///
/// 偏移与条目一并持久化：进程重启后不重复入账，也不重放已消费的事件。
fn consume_with(ctx: &IngestContext, state: &mut State, now: i64) -> Option<bool> {
    let bytes = std::fs::read(&ctx.events).ok()?;
    // 文件被外部截断/替换（编辑器保存、用户手删）时从头再来一次：重复条目会被 merge 吞掉。
    let truncated = (bytes.len() as u64) < state.offset;
    if truncated {
        state.offset = 0;
        let _ = save_state(&ctx.state_path, state);
    }
    if (bytes.len() as u64) == state.offset {
        return None;
    }
    let (lines, consumed) = complete_lines(&bytes[state.offset as usize..]);
    let mut changed = false;
    if consumed > 0 {
        changed = ingest_lines(ctx, state, &lines, now);
        state.offset += consumed;
    }
    let rotated = compact_if_needed(ctx, state, now);
    state.events.retain(|entry| entry.reset_at > now);
    let _ = save_state(&ctx.state_path, state);
    Some(changed || rotated)
}

/// 消费到轮转阈值时轮转事件文件：改名后再读旧 inode 的尾部增量，最后删除。
///
/// 不裁剪写入方正在追加的文件：`rename` 是原子的，改名**之前**的 append 都落在旧 inode 里，
/// 会被这里重新读到；改名之后的 append 落在新文件里，由下一轮消费。失败就放弃本次轮转
/// （文件继续增长，不丢事件）。
fn compact_if_needed(ctx: &IngestContext, state: &mut State, now: i64) -> bool {
    if state.offset < COMPACT_AFTER_BYTES {
        return false;
    }
    // 还有未消费字节（例如末尾是写到一半的行）时不轮转，等下一轮读全。
    if has_pending_bytes(&ctx.events, state.offset) {
        return false;
    }
    let rotated = ctx.events.with_extension("jsonl.1");
    if std::fs::rename(&ctx.events, &rotated).is_err() {
        return false;
    }
    let Ok(bytes) = std::fs::read(&rotated) else {
        // 读不到就退回原名，保持「文件仍是事件源」的形态。
        let _ = std::fs::rename(&rotated, &ctx.events);
        return false;
    };
    let mut added = false;
    if (bytes.len() as u64) > state.offset {
        let (lines, _) = complete_lines(&bytes[state.offset as usize..]);
        added = ingest_lines(ctx, state, &lines, now);
    }
    let _ = std::fs::remove_file(&rotated);
    state.offset = 0;
    added
}

// ---------------------------------------------------------------------------
// 对外入口
// ---------------------------------------------------------------------------

/// 消费事件文件里的新事件；返回是否入账了新条目。
pub(crate) fn consume_pending() -> bool {
    let events = rate_limit_hook::events_path();
    let state_file = state_path();
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(|| load_state(&state_file));
    // 快速路径：一次 stat，没有新字节就直接返回（watcher 每秒走这里）。
    if !has_pending_bytes(&events, state.offset) {
        return false;
    }
    consume_with(&IngestContext::real(), state, now_ms()).unwrap_or(false)
}

/// 当前有效的 hook 条目（已归因；过期条目在这里清掉）。
///
/// 顺带消费一次待处理事件：即使 watcher 线程没跑（例如 webui 侧未启用），
/// 查询路径也能拿到最新状态。
pub(crate) fn hook_entries(now: i64) -> Vec<Resolved> {
    let _ = consume_pending();
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(|| load_state(&state_path()));
    live_entries(state, now)
}

/// 最近一次入账的 hook 限额事件时刻（诊断用）。
pub fn last_event_at() -> Option<i64> {
    {
        let guard = STATE.lock().unwrap();
        if let Some(state) = guard.as_ref() {
            return state.last_event_at;
        }
    }
    load_state(&state_path()).last_event_at
}

/// 启动 watcher：轮询事件文件，有新条目时回调（宿主据此 emit `rate-limits-updated`）。
///
/// 开关（`rate_limit_config.json`）只影响「是否通知前端」：信号照常入账，关闭期间
/// 发生的限额在重新打开开关后仍在（后端持有）。
pub fn spawn_watcher(emit: impl Fn() + Send + 'static) {
    std::thread::spawn(move || loop {
        if consume_pending() && rate_limit_enabled() {
            emit();
        }
        std::thread::sleep(POLL_INTERVAL);
    });
}

/// 限额监听开关（默认开启）。
pub(crate) fn rate_limit_enabled() -> bool {
    crate::modules::config::load_rate_limit_config()
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UID_A: &str = "f0ae9eeb-8476-4ef5-9a3e-1d6339d545da";

    /// 测试用时刻基准（2026-09-10）：晚于 requestId 时刻的合理下界（2024-01-01），
    /// 早于 fixture 文案里的恢复时刻，便于用 `T0 + 偏移` 构造先后关系。
    const T0: i64 = 1_789_000_000_000;

    /// 文案尾部身份段里的 sessionId（本模块不解析它，只要求形态与真实文案一致）。
    const QUOTA_SESSION_ID: &str = "01a0c392-24cf-7696-90d4-24785d3743ce";

    /// 默认 fixture 文案的官方恢复时刻原文（本机实测句式）。
    const QUOTA_RESET_TEXT: &str = "2026-09-17 17:59:27 UTC+8";

    fn quota_reset_message() -> String {
        format!(
            "429 您的使用量已超出频率限制，将在 {QUOTA_RESET_TEXT} 重置，您也可以切换其他模型继续使用。 (01a0c3baf1dc7cebb43642413d3ad593/{QUOTA_SESSION_ID})"
        )
    }

    /// 本机实测的 WorkBuddy payload 骨架（`Stop` 行，字段已替换）。
    ///
    fn stop_payload(session: &str, model: &str, transcript: &Path) -> String {
        json!({
            "session_id": session,
            "transcript_path": transcript.to_string_lossy(),
            "hook_event_name": "Stop",
            "model": model,
            "last_assistant_message": quota_reset_message(),
        })
        .to_string()
    }

    /// 非限额轮次（正常回答）的 payload。
    fn ok_payload(session: &str, transcript: &Path) -> String {
        json!({
            "session_id": session,
            "transcript_path": transcript.to_string_lossy(),
            "hook_event_name": "Stop",
            "model": "deepseek-v4.1-flash",
            "last_assistant_message": "已完成。",
        })
        .to_string()
    }

    /// 带废弃字段 `_hookTs` 的限额 payload（旧脚本写入的历史事件行形态）。
    ///
    /// 该字段已从消费端移除，但事件文件是 append-only 的：历史行必须照常消费。
    fn legacy_stop_payload_with_hook_ts(
        session: &str,
        model: &str,
        transcript: &Path,
        hook_ts: i64,
    ) -> String {
        json!({
            "session_id": session,
            "transcript_path": transcript.to_string_lossy(),
            "hook_event_name": "Stop",
            "model": model,
            "_hookTs": hook_ts,
            "last_assistant_message": quota_reset_message(),
        })
        .to_string()
    }

    fn absent_lookup(_variant: WbVariant, _session: &str) -> Option<String> {
        None
    }

    /// 临时环境：所有路径都在 tempdir 下，绝不触碰真实用户配置。
    struct Fixture {
        root: PathBuf,
    }

    /// 测试结束自动清理 tempdir：不清理的话每轮 cargo test 留 20+ 个残留目录
    /// （2026-09-18 实证 127 个，且目录名与事件文件形态酷似「沙箱写入」，误导过排查方向）。
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "wb-switch-events-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&root).expect("临时目录");
            Self { root }
        }

        fn events(&self) -> PathBuf {
            self.root.join("hook-events.jsonl")
        }

        fn state_file(&self) -> PathBuf {
            self.root.join("rate_limit_state.json")
        }

        fn auth_file(&self) -> PathBuf {
            self.root.join("workbuddy-desktop.info")
        }

        fn workbuddy_transcript(&self, session: &str) -> PathBuf {
            self.root
                .join(".workbuddy/projects")
                .join(format!("{session}.jsonl"))
        }

        fn context<'a>(
            &self,
            accounts: Vec<Value>,
            lookup: &'a dyn Fn(WbVariant, &str) -> Option<String>,
        ) -> IngestContext<'a> {
            let source_roots = vec![
                (
                    self.root.join(".workbuddy"),
                    HookSource::WorkBuddy(WbVariant::Cn),
                ),
                (
                    self.root.join(".workbuddy-ai"),
                    HookSource::WorkBuddy(WbVariant::Ai),
                ),
            ];
            IngestContext {
                events: self.events(),
                state_path: self.state_file(),
                accounts,
                source_roots,
                auth_file_paths: vec![
                    (WbVariant::Cn, self.auth_file()),
                    (WbVariant::Ai, self.root.join("workbuddy-desktop-ai.info")),
                ],
                session_lookup: lookup,
            }
        }

        fn append(&self, lines: &[String]) {
            let mut text = std::fs::read_to_string(self.events()).unwrap_or_default();
            for line in lines {
                text.push_str(line);
                text.push('\n');
            }
            std::fs::write(self.events(), text).expect("追加事件");
        }
    }

    #[test]
    fn parses_quota_lines_and_ignores_everything_else() {
        let transcript = Path::new("/x/.workbuddy/projects/s.jsonl");
        assert!(
            parse_quota_line(&ok_payload("s-1", transcript)).is_none(),
            "非限额轮次忽略"
        );
        assert!(parse_quota_line("{ not json").is_none(), "损坏行忽略");
        assert!(
            parse_quota_line(
                &json!({
                    "transcript_path": "/x/.workbuddy/projects/s.jsonl",
                    "last_assistant_message": "429 您的使用量已超出频率限制"
                })
                .to_string()
            )
            .is_none(),
            "只有文案没有恢复时刻 → 不入账"
        );
        assert!(
            parse_quota_line(
                &json!({ "last_assistant_message": "429 您的使用量已超出频率限制" }).to_string()
            )
            .is_none(),
            "缺 transcript_path → 不入账"
        );

        // 模型哨兵值不得作为模型名；文案没有身份段时 request_at 为空（归因侧会丢弃）。
        let event = parse_quota_line(
            &json!({
                "transcript_path": "/x/.workbuddy/projects/s.jsonl",
                "session_id": "s-1",
                "model": "auto",
                "last_assistant_message": "429 您的使用量已超出频率限制，将在 2026-09-17 17:59:27 UTC+8 重置"
            })
            .to_string(),
        )
        .expect("限额行");
        assert_eq!(event.model, None);
        assert_eq!(event.session_id.as_deref(), Some("s-1"));
        assert_eq!(event.reset_at, 1_789_639_167_000);

        let event = parse_quota_line(&stop_payload("s-1", "hy3", transcript)).expect("限额行");
        assert_eq!(event.model.as_deref(), Some("hy3"));
        assert_eq!(event.reset_at, 1_789_639_167_000);
    }

    #[test]
    fn source_is_decided_by_transcript_prefix() {
        let roots = vec![
            (
                PathBuf::from("/home/u/.workbuddy"),
                HookSource::WorkBuddy(WbVariant::Cn),
            ),
            (
                PathBuf::from("/home/u/.workbuddy-ai"),
                HookSource::WorkBuddy(WbVariant::Ai),
            ),
        ];
        assert_eq!(
            source_of("/home/u/.workbuddy/projects/p/s.jsonl", &roots),
            Some(HookSource::WorkBuddy(WbVariant::Cn))
        );
        assert_eq!(
            source_of("/home/u/.workbuddy-ai/projects/p/s.jsonl", &roots),
            Some(HookSource::WorkBuddy(WbVariant::Ai))
        );
        assert_eq!(
            source_of("/home/u/.codebuddy/projects/p/s.jsonl", &roots),
            None
        );
        assert_eq!(source_of("", &roots), None);
    }

    #[test]
    fn only_complete_lines_are_consumed() {
        let (lines, consumed) = complete_lines(b"{\"a\":1}\n{\"b\"");
        assert_eq!(lines, vec!["{\"a\":1}"]);
        assert_eq!(consumed, 8);
        // 一行都没有完整时不得消费任何字节。
        let (lines, consumed) = complete_lines(b"{\"a\"");
        assert!(lines.is_empty());
        assert_eq!(consumed, 0);
        // 空行忽略，但换行本身要计入已消费长度。
        let (lines, consumed) = complete_lines(b"\n\n{\"a\":1}\n");
        assert_eq!(lines, vec!["{\"a\":1}"]);
        assert_eq!(consumed, 10);
    }

    /// 事件文件首行带 UTF-8 BOM（Windows PowerShell 5.1 `Add-Content -Encoding UTF8`
    /// 建文件时的实测行为）不得吞掉第一个限额事件，也不得打乱按**字节**推进的消费偏移。
    #[test]
    fn utf8_bom_on_the_first_line_does_not_kill_the_first_event() {
        let fixture = Fixture::new();
        let accounts = vec![json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" })];
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A } }).to_string(),
        )
        .expect("登录态文件");
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts, &lookup);
        let session = "s-bom";
        std::fs::write(
            fixture.events(),
            format!(
                "\u{feff}{}\n",
                stop_payload(session, "hy3", &fixture.workbuddy_transcript(session))
            ),
        )
        .expect("带 BOM 的事件文件");

        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_000), Some(true));
        assert_eq!(state.events.len(), 1, "BOM 前缀不得让首行解析失败");
        assert_eq!(
            state.offset,
            std::fs::metadata(fixture.events()).expect("事件文件").len()
        );
        assert_eq!(state.events[0].account_id, "acc-wb");
    }

    /// 事件模型来自**当次 payload**：切到 B 后的首个请求被限（429 轮次没有响应行），
    /// 延迟消费期间会话又切到 C —— 事件必须仍记为 B。
    ///
    /// 回归 2026-09-20 审查反例：曾按 transcript 全文重判模型，会取到上一轮的 A
    /// （时间上界只截到「最新一条模型行」），把 payload 里正确的 B 覆盖掉。
    #[test]
    fn event_model_comes_from_the_current_payload_not_the_transcript() {
        let fixture = Fixture::new();
        let accounts = vec![json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" })];
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A } }).to_string(),
        )
        .expect("登录态文件");
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts, &lookup);
        let session = "s-switched";
        let transcript = fixture.workbuddy_transcript(session);
        std::fs::create_dir_all(transcript.parent().expect("父目录")).expect("transcript 目录");
        std::fs::write(
            &transcript,
            format!(
                "{}\n{}\n",
                json!({ "type": "message", "timestamp": 900_000, "providerData": { "model": "model-a" } }),
                json!({ "type": "message", "timestamp": 1_060_000, "providerData": { "model": "model-c" } })
            ),
        )
        .expect("写 transcript");
        std::fs::write(
            fixture.events(),
            format!("{}\n", stop_payload(session, "model-b", &transcript)),
        )
        .expect("事件文件");

        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_200_000), Some(true));
        assert_eq!(state.events.len(), 1);
        assert_eq!(state.events[0].model.as_deref(), Some("model-b"));
    }

    /// 旧脚本写入的事件行带已废弃字段 `_hookTs`：仍须照常消费（事件文件是 append-only 的）。
    #[test]
    fn legacy_events_with_the_retired_hook_ts_field_are_still_consumed() {
        let fixture = Fixture::new();
        let accounts = vec![json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" })];
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A } }).to_string(),
        )
        .expect("登录态文件");
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts, &lookup);
        let session = "s-legacy";
        std::fs::write(
            fixture.events(),
            format!(
                "{}\n",
                legacy_stop_payload_with_hook_ts(
                    session,
                    "hy3",
                    &fixture.workbuddy_transcript(session),
                    1_000_000
                )
            ),
        )
        .expect("事件文件");

        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_200_000), Some(true));
        assert_eq!(state.events.len(), 1);
        assert_eq!(state.events[0].model.as_deref(), Some("hy3"));
    }

    #[test]
    fn workbuddy_events_use_the_auth_file_uid_then_the_session_fallback() {
        let fixture = Fixture::new();
        // ① 登录态文件给了 uid → 直接命中账号库。
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A }, "auth": { "accessToken": "t" } }).to_string(),
        )
        .expect("登录态文件");
        let accounts = vec![
            json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" }),
            json!({ "id": "acc-session", "uid": "other-uid", "variant": "cn" }),
        ];
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts.clone(), &lookup);
        fixture.append(&[stop_payload(
            "s-wb",
            "hy3",
            &fixture.workbuddy_transcript("s-wb"),
        )]);
        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_000), Some(true));
        assert_eq!(state.events[0].account_id, "acc-wb");

        // ② 登录态文件缺失 → 会话兜底；③ 兜底也拿不到 → 丢弃。
        std::fs::remove_file(fixture.auth_file()).expect("移除登录态文件");
        let fallback = |variant: WbVariant, session: &str| {
            (variant == WbVariant::Cn && session == "s-fallback").then(|| "acc-session".to_string())
        };
        let ctx = fixture.context(accounts, &fallback);
        fixture.append(&[
            stop_payload(
                "s-fallback",
                "hy3",
                &fixture.workbuddy_transcript("s-fallback"),
            ),
            stop_payload(
                "s-unknown",
                "hy3",
                &fixture.workbuddy_transcript("s-unknown"),
            ),
        ]);
        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_000), Some(true));
        assert_eq!(state.events.len(), 1, "只有兜底命中的那条入账");
        assert_eq!(state.events[0].account_id, "acc-session");
    }

    #[test]
    fn entries_expire_at_their_reset_time() {
        let mut state = State {
            offset: 0,
            last_event_at: None,
            events: vec![StoredEntry {
                account_id: "a".to_string(),
                model: Some("hy3".to_string()),
                reset_at: 1_500,
                first_seen_at: 1_000,
                hit_count: 1,
            }],
        };
        assert_eq!(
            live_entries(&mut state, 1_400).len(),
            1,
            "未到恢复时刻仍保留"
        );
        assert!(
            live_entries(&mut state, 1_500).is_empty(),
            "到恢复时刻即清掉"
        );
    }

    #[test]
    fn truncated_events_file_resets_the_offset_without_duplicating_entries() {
        let fixture = Fixture::new();
        let accounts = vec![json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" })];
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A } }).to_string(),
        )
        .expect("登录态文件");
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts, &lookup);
        let session = "s-1";
        fixture.append(&[stop_payload(
            session,
            "hy3",
            &fixture.workbuddy_transcript(session),
        )]);
        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_000), Some(true));
        assert!(state.offset > 0);

        std::fs::write(fixture.events(), "").expect("清空事件文件");
        assert_eq!(consume_with(&ctx, &mut state, T0 + 2_000), None);
        assert_eq!(state.offset, 0);
        assert_eq!(state.events.len(), 1, "同一事件不得重复入账");
    }

    #[test]
    fn large_event_files_are_rotated_without_losing_the_tail() {
        let fixture = Fixture::new();
        let accounts = vec![json!({ "id": "acc-wb", "uid": UID_A, "variant": "cn" })];
        std::fs::write(
            fixture.auth_file(),
            json!({ "account": { "uid": UID_A } }).to_string(),
        )
        .expect("登录态文件");
        let lookup = absent_lookup;
        let ctx = fixture.context(accounts, &lookup);
        let session = "s-1";
        let payload = stop_payload(session, "hy3", &fixture.workbuddy_transcript(session));
        let filler = "x".repeat(COMPACT_AFTER_BYTES as usize);
        std::fs::write(fixture.events(), format!("{filler}\n{payload}\n")).expect("大事件文件");

        let mut state = State::default();
        assert_eq!(consume_with(&ctx, &mut state, T0 + 1_000), Some(true));
        assert_eq!(state.events.len(), 1);
        assert_eq!(state.offset, 0, "轮转后偏移归零");
        assert!(!fixture.events().exists(), "旧文件已轮转删除");
        assert!(!ctx.events.with_extension("jsonl.1").exists());
    }

    #[test]
    fn watcher_state_path_lives_in_the_store_directory() {
        assert!(state_path().ends_with(STATE_FILE_NAME));
    }
}
