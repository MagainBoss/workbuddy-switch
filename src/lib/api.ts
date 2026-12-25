import { invoke } from "@tauri-apps/api/core";
import type {
  AccountMeta,
  AccountRecord,
  AppNotification,
  AppStatus,
  CheckinConfig,
  CheckinLog,
  CheckinResult,
  CreditExpiry,
  CreditStatistics,
  DisplayField,
  TokenStatistics,
  ErrorLogKind,
  GithubConfig,
  ImportPreviewAccount,
  ImportResult,
  OAuthPollResult,
  OAuthStartResult,
  RateLimitConfig,
  RateLimitHookStatus,
  RateLimitsPayload,
  Session,
  SessionCopyReport,
  SessionLinksPreview,
  SessionSyncReport,
  SessionSyncSelection,
  SessionSyncMode,
  SessionGroupClient,
  SessionGroupList,
  SessionGroupDetail,
  SessionGroupPairPreview,
  SessionGroupActionReport,
  SwitchResult,
  TravelConfig,
  TravelStatus,
  UpdateInfo,
  UpdateSnapshot,
  VscodeExtStatus,
  VscodeExtSwitchResult,
  SessionGroupRepairReport,
  VscodeSessionList,
  VscodeSessionRef,
  WbVariant,
} from "./types";

/**
 * 桌面端 Tauri `invoke` 适配层：所有读写都走 Rust commands。
 */

export function isDesktop(): boolean {
  return true;
}

function requireCompanionDesktop(): void {
  // 桌面端专属能力，恒可用。
}

/**
 * 档位参数只在国际版时下发：缺省（国内版）保持改造前的请求体逐字一致，
 * Tauri 走 `invoke(cmd, undefined)`。
 */
function variantArgs(variant?: WbVariant): Record<string, unknown> | undefined {
  return variant === "ai" ? { variant } : undefined;
}

function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return invoke<T>(cmd, args);
}

// ---------------------------------------------------------------------------
// 状态 / 账号
// ---------------------------------------------------------------------------

/** 运行状态 / 当前账号 / 应用路径；`variant` 缺省为国内版。 */
export function getStatus(variant?: WbVariant): Promise<AppStatus> {
  return call("get_status", variantArgs(variant));
}

/** 返回全部档位的账号，由调用方按 `variant` 过滤。 */
export function getAccounts(): Promise<{ accounts: AccountMeta[] }> {
  return call("get_accounts");
}

export function getVscodeExtStatus(): Promise<VscodeExtStatus> {
  return call("get_vscode_ext_status");
}

/** 列出当前 WorkBuddy Code 插件账号可复制的会话（未安装/未登录时返回空列表）。 */
export function listVscodeSessions(): Promise<VscodeSessionList> {
  return call("list_vscode_sessions");
}

/**
 * 预览「当前 WorkBuddy Code 插件账号 → 目标账号」可同步的关联会话。
 *
 * 只读：`defaultChecked` 与 `availableModes` 是勾选权限的唯一来源，前端不得自行扩大。
 */
export function vscodeSessionLinksPreview(targetAccountId: string): Promise<SessionLinksPreview> {
  return call("vscode_session_links_preview", { targetAccountId });
}

/**
 * 切换 WorkBuddy Code 插件账号。
 *
 * `restart` 默认 true：VS Code 运行时由后端先优雅退出、写入后再重新打开；
 * 传 false 退回「请先完全退出 VS Code」的手动模式（不在编辑器中自动操作）。
 * `syncSelections` 与 WorkBuddy 侧同形；只传它（不传 `copySessions`）也能执行同步。
 */
export function switchVscodeExtAccount(
  accountId: string,
  restart = true,
  copySessions?: VscodeSessionRef[],
  syncSelections?: SessionSyncSelection[],
): Promise<VscodeExtSwitchResult> {
  return call("switch_vscode_ext_account", { accountId, restart, copySessions, syncSelections });
}

export function detectVscodeExtAccount(): Promise<{
  ok: boolean;
  found: boolean;
  matched?: boolean;
  accountId?: string;
  message?: string;
}> {
  return call("detect_vscode_ext_account");
}

export function deleteAccount(accountId: string): Promise<{ ok: boolean }> {
  return call("delete_account", { accountId });
}

/**
 * 更新账号本地展示字段（备注 / 显示选择）。
 * patch 只传需要改的项：`note`（字符串或 null 清空）、`displayField`。
 */
export function updateAccountDisplay(
  accountId: string,
  patch: { note?: string | null; displayField?: DisplayField },
): Promise<{ ok: boolean; account: AccountMeta }> {
  return call("update_account_display", { accountId, patch });
}

/** 发起登录：国内版为扫码授权，国际版为浏览器 Web 登录授权；`variant` 缺省为国内版（档位由后端记忆，轮询无需再传）。 */
export function oauthStart(variant?: WbVariant): Promise<OAuthStartResult> {
  return call("oauth_start", variantArgs(variant));
}

export function oauthStatus(loginId: string): Promise<OAuthPollResult> {
  return call("oauth_status", { loginId });
}

/** 导入本机当前登录态；`variant` 缺省为国内版（对应各自的登录态文件）。 */
export function importLocal(variant?: WbVariant): Promise<{ ok: boolean; account: AccountMeta }> {
  return call("import_local", variantArgs(variant));
}

export function exportAccounts(accountIds: string[]): Promise<{ ok: boolean; accounts: AccountRecord[] }> {
  return call("export_accounts", { accountIds });
}

/** 桌面端：把完整记录写入用户选择的路径（系统保存对话框产物）。 */
export function exportAccountsToPath(
  accountIds: string[],
  path: string,
): Promise<{ ok: boolean; path: string }> {
  return call("export_accounts_to_path", { accountIds, path });
}

export function previewImportAccounts(
  fileText: string,
): Promise<{ accounts: ImportPreviewAccount[]; total: number }> {
  return call("preview_import_accounts", { fileText });
}

export function importAccounts(fileText: string, indexes: number[]): Promise<ImportResult> {
  return call("import_accounts", { fileText, indexes });
}

export function switchAccount(args: {
  accountId: string;
  restart?: boolean;
  shareSessions?: boolean;
  copySessionIds?: string[];
  syncSelections?: SessionSyncSelection[];
}): Promise<SwitchResult> {
  return call("switch_account", args as unknown as Record<string, unknown>);
}

/** 当前登录态的会话列表；`variant` 缺省为国内版。 */
export function listSessions(variant?: WbVariant): Promise<{
  sessions: Session[];
  current: string | null;
}> {
  return call("list_sessions", variantArgs(variant));
}

/** 指定账号名下的会话列表（会话管理页的源账号视角）；账号不存在时后端返回明确错误。 */
export function listAccountSessions(accountId: string, client?: SessionGroupClient): Promise<{
  /** 插件侧会话没有 `cwd`（只有 `workspaceHash`）：调用方补齐默认值后再交给会话树。 */
  sessions: (Omit<Session, "cwd"> & { cwd?: string })[];
  current: string | null;
  variant?: WbVariant;
  /** 插件侧：插件数据仓根目录（`null` = 未找到目录，与「该账号无会话」区分）。 */
  dataRoot?: string | null;
  sourceUid?: string;
}> {
  return call("list_account_sessions", { accountId, ...(client ? { client } : {}) });
}

/** 把勾选会话复制到指定账号；返回 core 同形的复制报告（copied / alreadyLinked / errors）。 */
export function copySessions(
  targetAccountId: string,
  sessionIds: string[],
): Promise<SessionCopyReport & { variant?: WbVariant }> {
  return call("copy_sessions", { targetAccountId, sessionIds });
}

/**
 * 跨档把会话从**显式源账号**复制到**显式目标账号**（会话管理页用）。
 *
 * 与 `copySessions` 同形，只多一个 `sourceAccountId`：源可为国内版或国际版账号，
 * 不再要求源是当前登录账号；报告另带 `sourceVariant` / `targetVariant`。
 */
export function copySessionsCross(
  sourceAccountId: string,
  targetAccountId: string,
  sessionIds: string[],
): Promise<SessionCopyReport & { variant?: WbVariant }> {
  return call("copy_sessions_cross", { sourceAccountId, targetAccountId, sessionIds });
}

/**
 * 预览「当前账号 → 目标账号」可同步的关联会话（只读）。
 *
 * 默认勾选与可选模式都来自后端：前端只按 `defaultChecked` / `availableModes` 渲染，
 * 不自行扩大权限。`variant` 缺省由后端取目标账号自身档位。
 */
export function sessionLinksPreview(
  targetAccountId: string,
  variant?: WbVariant,
): Promise<SessionLinksPreview> {
  const args: Record<string, unknown> = { targetAccountId };
  if (variant === "ai") args.variant = variant;
  return call("session_links_preview", args);
}

/**
 * 预览「显式来源账号 → 显式目标账号」可同步的关联会话（只读；跨档支持）。
 *
 * 与 `sessionLinksPreview` 同形，多一个 `sourceAccountId`；成员内容按成员自身档位读取
 * （跨档组的源读源档、目标读目标档）。报告在跨档时带 `sourceVariant` / `targetVariant`。
 */
export function sessionLinksPreviewCross(
  sourceAccountId: string,
  targetAccountId: string,
): Promise<SessionLinksPreview> {
  return call("session_links_preview_cross", { sourceAccountId, targetAccountId });
}

/**
 * 把显式来源账号的新增同步到显式目标账号（跨档支持；会话管理页用）。
 *
 * `syncSelections` 与切号弹窗同形（含预览凭据，执行时后端逐项复核）；
 * 目标档客户端运行时会返回明确错误（不写半成品）。
 */
export function sessionSyncCross(
  sourceAccountId: string,
  targetAccountId: string,
  syncSelections: SessionSyncSelection[],
): Promise<SessionSyncReport> {
  return call("session_sync_cross", { sourceAccountId, targetAccountId, syncSelections });
}

export function listSessionGroups(client: SessionGroupClient, variantScope?: WbVariant): Promise<SessionGroupList> {
  return call("list_session_groups", { client, ...(variantScope ? { variantScope } : {}) });
}

export function getSessionGroup(client: SessionGroupClient, groupId: string, variantScope?: WbVariant): Promise<SessionGroupDetail> {
  return call("get_session_group", { client, groupId, ...(variantScope ? { variantScope } : {}) });
}

export function previewSessionGroupPair(args: {
  client: SessionGroupClient;
  groupId: string;
  sourceMemberId: string;
  targetMemberId: string;
  variantScope?: WbVariant;
}): Promise<SessionGroupPairPreview> {
  return call("preview_session_group_pair", args as unknown as Record<string, unknown>);
}

export function repairSessionGroupPair(args: {
  client: SessionGroupClient;
  groupId: string;
  sourceMemberId: string;
  targetMemberId: string;
  variantScope?: WbVariant;
}): Promise<SessionGroupRepairReport> {
  return call("repair_session_group_pair", args as unknown as Record<string, unknown>);
}

export function syncSessionGroupPair(args: {
  client: SessionGroupClient;
  groupId: string;
  sourceMemberId: string;
  targetMemberId: string;
  previewToken: string;
  mode: SessionSyncMode;
  variantScope?: WbVariant;
  /** 已获用户授权（确认框）时传 `true`：插件侧运行中允许关闭并重开 VS Code。 */
  restart?: boolean;
}): Promise<SessionGroupActionReport> {
  return call("sync_session_group_pair", args as unknown as Record<string, unknown>);
}

export function syncSessionGroupUnify(args: {
  client: "workbuddy" | "vscodeExt";
  groupId: string;
  sourceMemberId: string;
  targets: { targetMemberId: string; previewToken: string; mode: SessionSyncMode }[];
  /** 已获用户授权（确认框）时传 `true`：插件侧运行中允许关闭并重开 VS Code。 */
  restart?: boolean;
}): Promise<SessionGroupActionReport> {
  return call("sync_session_group_unify", args as unknown as Record<string, unknown>);
}

export function syncSessionGroupSafeBatch(client: SessionGroupClient, groupId: string, variantScope?: WbVariant, restart?: boolean): Promise<SessionGroupActionReport> {
  return call("sync_session_group_safe_batch", { client, groupId, ...(variantScope ? { variantScope } : {}), ...(restart ? { restart: true } : {}) });
}

export function addSessionGroupMember(args: {
  client: SessionGroupClient;
  groupId: string;
  sourceMemberId: string;
  targetAccountId: string;
  variantScope?: WbVariant;
  /** 已获用户授权（确认框）时传 `true`：插件侧运行中允许关闭并重开 VS Code。 */
  restart?: boolean;
}): Promise<{ status: "linked" | "alreadyLinked" | "copiedUnlinked" | "failed"; editorError?: string; restartedEditor?: boolean; /** 内容缺失 / 索引丢失而被跳过的会话。 */ skipped?: { id: string; error: string }[]; [key: string]: unknown }> {
  return call("add_session_group_member", args as unknown as Record<string, unknown>);
}

/** 插件：把来源账号的勾选会话复制到目标账号并登记关联（无现成组则新建关联组）。 */
export function copyLinkedSessions(args: {
  client: SessionGroupClient;
  sourceAccountId: string;
  targetAccountId: string;
  sessionIds: string[];
  /** 已获用户授权（确认框）时传 `true`：运行中允许关闭并重开 VS Code。 */
  restart?: boolean;
}): Promise<{ status: "linked" | "alreadyLinked" | "copiedUnlinked" | "failed"; editorError?: string; restartedEditor?: boolean; [key: string]: unknown }> {
  return call("copy_linked_sessions", args as unknown as Record<string, unknown>);
}

/** 预检：当前是否需要关闭 VS Code（运行中 且 目标账号含当前登录账号）；供前端决定是否先弹确认框。 */
export function vscodeRestartPrecheck(targetAccountIds: string[]): Promise<{ required: boolean; running: boolean }> {
  return call("vscode_restart_precheck", { targetAccountIds });
}

/**
 * 取消关联：把成员从会话组移除（只解除管理关系，不删除账号内的会话内容）。
 *
 * `groupRemoved` 表示移除后组内已无成员，该组已被删除。
 */
export function unlinkSessionGroupMember(args: {
  client: SessionGroupClient;
  groupId: string;
  memberId: string;
  variantScope?: WbVariant;
}): Promise<{ status: "removed" | "groupRemoved"; client: SessionGroupClient; groupId: string; memberId: string; remaining: number }> {
  return call("unlink_session_group_member", args as unknown as Record<string, unknown>);
}

/**
 * 删除会话组：组内所有成员一起解除关联（只解除管理关系，不删除账号内的会话内容）。
 */
export function deleteSessionGroup(args: {
  client: SessionGroupClient;
  groupId: string;
  variantScope?: WbVariant;
}): Promise<{ status: "groupRemoved"; client: SessionGroupClient; groupId: string; removed: number }> {
  return call("delete_session_group", args as unknown as Record<string, unknown>);
}

/** 后端持久化的悬浮栏启用状态；默认值由后端决定。 */
export function getCompanionEnabled(): Promise<boolean> {
  try {
    requireCompanionDesktop();
    return call("get_companion_enabled");
  } catch (error) {
    return Promise.reject(error);
  }
}

/** 返回后端确认的最终状态，不在前端单独持久化。 */
export function setCompanionEnabled(enabled: boolean): Promise<boolean> {
  try {
    requireCompanionDesktop();
    return call("set_companion_enabled", { enabled });
  } catch (error) {
    return Promise.reject(error);
  }
}

export function openCompanionSettings(): Promise<void> {
  try {
    requireCompanionDesktop();
    return call("open_companion_settings");
  } catch (error) {
    return Promise.reject(error);
  }
}

// ---------------------------------------------------------------------------
// 阶段 3：签到 + token 刷新
// ---------------------------------------------------------------------------

export async function getCheckinStatus(accountId: string): Promise<{
  ok: boolean;
  todayCheckedIn?: boolean;
  result?: string;
  reason?: string;
  error?: string;
  raw?: unknown;
  /** 该行所属档位（档位取账号自身）；缺省按国内版处理。 */
  variant?: WbVariant;
}> {
  return call("get_checkin_status", { accountId });
}

export function getCreditExpiry(accountId: string): Promise<CreditExpiry> {
  return call("get_credit_expiry", { accountId });
}

export function getCreditStatistics(refresh = false): Promise<CreditStatistics> {
  return call("get_credit_statistics", refresh ? { refresh: true } : undefined);
}

export function getTokenStatistics(days?: number): Promise<TokenStatistics> { return call("get_token_statistics", days ? { days } : undefined); }

/**
 * 模型限额台账：一次返回**全部账号**当前受限的模型与官方恢复时刻。
 *
 * 不传档位：扫描本身就是全局的（两档位各扫一遍）。后端把 hook 信号与日志扫描
 * 合并后返回，日志扫描按 5 分钟节流（`scannedAt` 是最近一次真实扫描时刻）。
 */
export function getRateLimits(): Promise<RateLimitsPayload> {
  return call("get_rate_limits");
}

/** 限额 hook 安装状态（脚本 + 三处客户端配置）。 */
export function getRateLimitHookStatus(): Promise<RateLimitHookStatus> {
  return call("get_rate_limit_hook_status");
}

/** 安装限额 hook（幂等、写前备份；返回安装后的状态）。 */
export function installRateLimitHook(): Promise<RateLimitHookStatus> {
  return call("install_rate_limit_hook");
}

/** 卸载限额 hook（移除注册条目并尽量逐字节还原配置）。 */
export function uninstallRateLimitHook(): Promise<RateLimitHookStatus> {
  return call("uninstall_rate_limit_hook");
}

/** 限额监听开关（关闭后不扫日志、不渲染限额 chip）。 */
export function getRateLimitConfig(): Promise<RateLimitConfig> {
  return call("get_rate_limit_config");
}

export function saveRateLimitConfig(config: RateLimitConfig): Promise<RateLimitConfig> {
  return call("save_rate_limit_config", {
    config: config as unknown as Record<string, unknown>,
  });
}

export function checkin(accountId: string): Promise<CheckinResult> {
  return call("checkin", { accountId });
}

/**
 * 批量签到：不传档位时覆盖全部档位；显式传入时只处理该档位。
 * 关闭自动签到的账号会被跳过，并逐账号返回 skipped 原因（设置页与托盘同样遵守）。
 * `respectWindow=true` 时遵守签到时间段：窗口外整轮返回 skipped /
 * `outside_checkin_window`，不发起任何签到请求（账号页「刷新并签到」专用）；
 * 缺省不下发该字段，保持设置页 / 托盘 / 旧客户端的立即签到语义。
 *
 * 这里**不能**用 `variantArgs`：`checkin_all` 的缺省语义是「全部档位」，国内版若
 * 缺省不传参，账号页在国内版 Tab 触发的批量签到会打到国际版账号。显式下发 `cn`
 * 与改造前等价（改造前账号库里只有国内版账号）。
 */
export function checkinAll(variant?: WbVariant, respectWindow?: boolean): Promise<{
  accounts: { accountId: string; email: string; result: string; error?: string; inactive?: boolean; reason?: string }[];
  status?: string;
  reason?: string;
}> {
  const args: Record<string, unknown> = variant ? { variant } : {};
  if (respectWindow === true) args.respectWindow = true;
  return call("checkin_all", args);
}

export function getAutoCheckinConfig(): Promise<CheckinConfig> {
  return call("get_auto_checkin_config");
}

export function saveAutoCheckinConfig(config: CheckinConfig): Promise<CheckinConfig> {
  return call("save_auto_checkin_config", {
    config: config as unknown as Record<string, unknown>,
  });
}

export function getCheckinLogs(): Promise<{ logs: CheckinLog[] }> {
  return call("get_checkin_logs");
}

export async function getTravelStatus(accountId: string): Promise<TravelStatus> {
  return call("get_travel_status", { accountId });
}

export function getAutoTravelConfig(): Promise<TravelConfig> {
  return call("get_auto_travel_config");
}

export function saveAutoTravelConfig(config: TravelConfig): Promise<TravelConfig> {
  return call("save_auto_travel_config", {
    config: config as unknown as Record<string, unknown>,
  });
}

export function refreshAccountToken(accountId: string): Promise<AccountMeta> {
  return call("refresh_account_token", { accountId });
}

// ---------------------------------------------------------------------------
// 阶段 4：自动更新
// ---------------------------------------------------------------------------

export function getGithubConfig(): Promise<GithubConfig> {
  return call("get_github_config");
}

export function saveGithubConfig(config: GithubConfig): Promise<GithubConfig> {
  return call("save_github_config", {
    config: config as unknown as Record<string, unknown>,
  });
}

export function checkUpdate(proxy?: string, force?: boolean): Promise<UpdateInfo> {
  return call("check_update", { proxy: proxy?.trim() || null, force: force ?? false });
}

export function relaunchApp(): Promise<void> {
  return call("relaunch_app");
}

// ---------------------------------------------------------------------------
// 统一更新服务（`update-state` 事件是阶段与进度的唯一来源）
// ---------------------------------------------------------------------------

/** 更新状态快照（前端首屏初始化；之后由 `update-state` 事件推送）。 */
export function updateState(): Promise<UpdateSnapshot> {
  return call("update_state");
}

/** 启动更新包下载（异步，立即返回；进度走 `update-state` 事件与托盘）。 */
export function updateDownload(): Promise<void> {
  return call<unknown>("update_download").then(() => undefined);
}

/** 安装已下载的更新包并重启（用户点「重启以完成升级」时调用）。 */
export function updateRestart(): Promise<void> {
  return call<unknown>("update_restart").then(() => undefined);
}

// ---------------------------------------------------------------------------
// 开机自启
// ---------------------------------------------------------------------------

/** 查询系统当前的开机自启注册状态。 */
export function getLaunchAtLoginEnabled(): Promise<boolean> {
  if (!isDesktop()) return Promise.resolve(false);
  return call("get_launch_at_login_enabled");
}

/** 注册 / 移除系统开机自启，返回回读后的权威状态。 */
export function setLaunchAtLoginEnabled(enabled: boolean): Promise<boolean> {
  if (!isDesktop()) return Promise.resolve(false);
  return call("set_launch_at_login_enabled", { enabled });
}

/** 把 Tauri command 抛出的错误统一为 Error。 */
export function asError(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return JSON.stringify(e ?? "未知错误");
}

// ---------------------------------------------------------------------------
// 通知存档（toast 事后可查）
// ---------------------------------------------------------------------------

/** 记录一条应用内提示（由 `lib/notify.ts` 统一调用；失败不影响提示本身）。 */
export function recordNotification(
  level: AppNotification["level"],
  title: string,
  description?: string,
): Promise<{ recorded: boolean }> {
  return call("record_notification", { level, title, description });
}

/** 读取最近的通知（新的在前，最多 100 条）。 */
export function listNotifications(): Promise<{ items: AppNotification[] }> {
  return call("list_notifications");
}

/** 清空通知存档。 */
export function clearNotifications(): Promise<{ cleared: boolean }> {
  return call("clear_notifications");
}

// ---------------------------------------------------------------------------
// 错误日志（前端崩溃 / 未捕获错误落盘，见 lib/error-report.ts）
// ---------------------------------------------------------------------------

/**
 * 上报一条错误到本地错误日志（落盘 `~/.wb-switch/error.log`）。
 */
export function logError(kind: ErrorLogKind, message: string, detail?: string): Promise<void> {
  return call<unknown>("log_error", { kind, message, detail: detail ?? null }).then(
    () => undefined,
  );
}

/** 错误日志文件路径（设置页展示）。 */
export function getErrorLogPath(): Promise<string> {
  return call<string>("get_error_log_path");
}

/** 在文件管理器中定位错误日志（日志尚未生成时由后端打开所在目录）。 */
export function revealErrorLog(): Promise<void> {
  return call<unknown>("reveal_error_log").then(() => undefined);
}
