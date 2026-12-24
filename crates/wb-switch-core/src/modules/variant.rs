//! WorkBuddy 档位（国内版 / 国际版）的单一事实来源。
//!
//! 档位差异（域名、登录态文件、应用身份、数据根、能力声明）只允许从这里取，
//! 其它模块不得再出现档位相关字面量。缺省档位为 `Cn`，历史数据零迁移。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::modules::config::{
    env_config_dir, home_dir, CHECKIN_API_PREFIX, WORKBUDDY_AI_CONFIG_DIR_ENV,
    WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX, WORKBUDDY_CONFIG_DIR_ENV, WORKBUDDY_PLATFORM,
};

/// 国际版 API 基址。
const AI_API_ENDPOINT: &str = "https://www.workbuddy.ai";
/// 国际版 OAuth `platform` 参数。
const AI_OAUTH_PLATFORM: &str = "workbuddy-ai";
/// 账号 / 响应 `domain` 判据：该后缀视为国际版。
const AI_DOMAIN_SUFFIX: &str = ".workbuddy.ai";
/// 国际版 billing 接口前缀（实测形态；国内版为 config 里的 `/v2/billing/meter`）。
const AI_BILLING_PREFIX: &str = "/billing/meter";

/// CodeBuddy 系产品域：国内版（客户端 `product.json` 的 internalDomain 成员）。
const CN_CODEBUDDY_DOMAIN: &str = "www.codebuddy.cn";
/// CodeBuddy 系产品域：国际版（客户端 `product.json` 的 externalDomain 成员）。
const AI_CODEBUDDY_DOMAIN: &str = "www.codebuddy.ai";

/// 客户端版本与 UA 组成（对照 Magpie WorkBuddy 插件 `SITES` 的 `app` / `appName` /
/// `electron` / `billingLanguage`，2026-12-21 插件 0.2.80）：
/// - 国内版 WorkBuddy 5.13.2，产品标识 `WorkBuddy`，计费接口语言 `zh`；
/// - 国际版 WorkBuddy AI 5.12.5，产品标识 `workbuddy-ai`，计费接口语言 `en`；
/// - 两档位 Electron 均为 37.10.3（Chrome 138.0.7204.251）。
const CN_CLIENT_APP_VERSION: &str = "5.13.2";
const AI_CLIENT_APP_VERSION: &str = "5.12.5";
const CN_APP_NAME: &str = "WorkBuddy";
const AI_APP_NAME: &str = "workbuddy-ai";
/// Electron `productName` 去掉空格后的名字（Chromium 写进 UA 的形态）。
const CN_ELECTRON_NAME: &str = "WorkBuddy";
const AI_ELECTRON_NAME: &str = "WorkBuddyAI";
const ELECTRON_CHROME_VERSION: &str = "138.0.7204.251";
const ELECTRON_VERSION: &str = "37.10.3";
const CN_BILLING_LANGUAGE: &str = "zh";
const AI_BILLING_LANGUAGE: &str = "en";

const CN_AUTH_FILE_NAME: &str = "workbuddy-desktop.info";
const AI_AUTH_FILE_NAME: &str = "workbuddy-desktop-ai.info";
const CN_DATA_ROOT: &str = ".workbuddy";
const AI_DATA_ROOT: &str = ".workbuddy-ai";

/// Windows 进程映像名（启动器 + 5.12.3 起版本化布局里的主进程 `-app.exe`）。
/// 顺序固定：第 0 项是安装根目录下的启动器（默认启动路径也用它）。
const CN_WINDOWS_IMAGES: [&str; 2] = ["WorkBuddy", "WorkBuddy-app"];
const AI_WINDOWS_IMAGES: [&str; 2] = ["WorkBuddyAI", "WorkBuddyAI-app"];
/// 5.12.3+ 版本化布局 `<安装根>/versions/<版本>/<name>-app.exe` 里的主进程映像名。
const CN_WINDOWS_APP_IMAGES: [&str; 1] = ["WorkBuddy-app"];
const AI_WINDOWS_APP_IMAGES: [&str; 1] = ["WorkBuddyAI-app"];
/// Windows 安装根目录名（`%LOCALAPPDATA%\Programs\<名>` 等处的目录名；与进程映像名区分）。
const CN_WINDOWS_INSTALL_DIRS: [&str; 1] = ["WorkBuddy"];
const AI_WINDOWS_INSTALL_DIRS: [&str; 1] = ["WorkBuddyAI"];

const CN_MACOS_APPS: [&str; 1] = ["WorkBuddy.app"];
const AI_MACOS_APPS: [&str; 1] = ["WorkBuddy AI.app"];
const CN_MACOS_BUNDLE_ID: &str = "com.tencent.workbuddy.mac";
const AI_MACOS_BUNDLE_ID: &str = "com.workbuddy.workbuddy-ai";

const CN_LINUX_APP: &str = "/usr/bin/workbuddy";
const AI_LINUX_APP: &str = "/usr/bin/workbuddy-ai";

/// 目标平台。登录态文件目录按平台分支；显式取值便于单测覆盖三平台。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 非当前平台的变体只在本模块单测中构造
pub(crate) enum HostOs {
    Macos,
    Windows,
    Linux,
}

impl HostOs {
    fn current() -> Self {
        #[cfg(target_os = "macos")]
        return Self::Macos;
        #[cfg(target_os = "windows")]
        return Self::Windows;
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        return Self::Linux;
    }
}

/// 注入 CodeBuddy 系目标（VS Code 扩展 / CN IDE / 国际版 IDE）前的产品域规范化。
///
/// WorkBuddy 客户端首次登录写下的 `www.workbuddy.{cn,ai}` 不在 CodeBuddy 客户端
/// `product.json` 的 internalDomain / externalDomain 列表里，扩展会把它归类为
/// `selfhosted`——该分支会读取「企业版端点」设置（`enterpriseEndpoint`），用户一旦配置
/// 就会把请求打到那个端点。这里只映射两个已知产品域；其它域（企业自建 / iOA /
/// cloudHosted / 已是 codebuddy 域）原样透传；空域按档位补产品默认域（避免国际版账号
/// 空域回落到国内默认端点）。WorkBuddy 桌面目标不经过这里，保持原域。
pub fn codebuddy_domain_for(domain: &str, variant: WbVariant) -> String {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return variant.codebuddy_domain().to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "www.workbuddy.cn" | "workbuddy.cn" => CN_CODEBUDDY_DOMAIN.to_string(),
        "www.workbuddy.ai" | "workbuddy.ai" => AI_CODEBUDDY_DOMAIN.to_string(),
        _ => trimmed.to_string(),
    }
}

/// 域名是否为国际版域（只认后缀，避免相似域名被误判）。
fn has_ai_domain_suffix(domain: &str) -> bool {
    domain
        .trim()
        .to_ascii_lowercase()
        .ends_with(AI_DOMAIN_SUFFIX)
}

/// WorkBuddy 档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WbVariant {
    /// 国内版。
    Cn,
    /// 国际版。
    Ai,
}

impl WbVariant {
    /// 全部档位（遍历入口，如按档位轮询/展示）。
    pub const ALL: [WbVariant; 2] = [WbVariant::Cn, WbVariant::Ai];

    /// 档位名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Ai => "ai",
        }
    }

    /// 解析档位字符串；未知/空/缺省一律回落国内版（向后兼容）。
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "ai" | "intl" | "global" => Self::Ai,
            _ => Self::Cn,
        }
    }

    /// 从账号记录判定档位：显式 `variant` 字段优先，其次 `domain` 后缀兜底。
    pub fn from_account(acc: &Value) -> Self {
        if let Some(raw) = acc.get("variant").and_then(Value::as_str).map(str::trim) {
            if !raw.is_empty() {
                return Self::parse(Some(raw));
            }
        }
        if has_ai_domain_suffix(acc.get("domain").and_then(Value::as_str).unwrap_or("")) {
            Self::Ai
        } else {
            Self::Cn
        }
    }

    /// 域名是否与本档位相符。
    ///
    /// 国际版期望 `.workbuddy.ai` 后缀，国内版期望非该后缀；空域名无法判定，
    /// 视为相符（由调用方按各自的兼容策略决定是否放行）。
    pub fn matches_domain(self, domain: &str) -> bool {
        let domain = domain.trim();
        if domain.is_empty() {
            return true;
        }
        match self {
            Self::Ai => has_ai_domain_suffix(domain),
            Self::Cn => !has_ai_domain_suffix(domain),
        }
    }

    // -----------------------------------------------------------------------
    // 网络
    // -----------------------------------------------------------------------

    /// API 基址。
    pub fn api_endpoint(self) -> &'static str {
        match self {
            Self::Cn => WORKBUDDY_API_ENDPOINT,
            Self::Ai => AI_API_ENDPOINT,
        }
    }

    /// 设备码流程接口前缀（两档位相同）。
    pub fn api_prefix(self) -> &'static str {
        WORKBUDDY_API_PREFIX
    }

    /// CodeBuddy 系目标的规范产品域（注入会话时使用）。
    pub fn codebuddy_domain(self) -> &'static str {
        match self {
            Self::Cn => CN_CODEBUDDY_DOMAIN,
            Self::Ai => AI_CODEBUDDY_DOMAIN,
        }
    }

    /// OAuth `platform` 参数。
    pub fn oauth_platform(self) -> &'static str {
        match self {
            Self::Cn => WORKBUDDY_PLATFORM,
            Self::Ai => AI_OAUTH_PLATFORM,
        }
    }

    /// 客户端版本号（对齐 Magpie WorkBuddy 插件 `SITES[].app`）。
    pub fn client_app_version(self) -> &'static str {
        match self {
            Self::Cn => CN_CLIENT_APP_VERSION,
            Self::Ai => AI_CLIENT_APP_VERSION,
        }
    }

    /// 客户端 `product.json` 的 `applicationName`（国内 `WorkBuddy` / 国际 `workbuddy-ai`）。
    pub fn client_app_name(self) -> &'static str {
        match self {
            Self::Cn => CN_APP_NAME,
            Self::Ai => AI_APP_NAME,
        }
    }

    /// 计费 / 资源读接口的 `Accept-Language`（插件 `SITES[].billingLanguage`）。
    pub fn billing_language(self) -> &'static str {
        match self {
            Self::Cn => CN_BILLING_LANGUAGE,
            Self::Ai => AI_BILLING_LANGUAGE,
        }
    }

    /// 账号域 / billing 接口的客户端 UA：`WorkBuddy/<app>`（插件 `call()` / `meterAsked()`）。
    pub fn client_user_agent(self) -> String {
        format!("WorkBuddy/{}", self.client_app_version())
    }

    /// 签到接口的 Electron UA（插件 `checkinAgent()`）。
    ///
    /// 5.12.0 起桌面端用 Electron 自身的 UA 发两个签到请求；Chromium 的 OS 文本只区分
    /// macOS 与其它平台（后者按 Windows 文本，与插件 `process.platform === "darwin"` 一致）。
    pub fn checkin_user_agent(self) -> String {
        self.checkin_user_agent_at(HostOs::current())
    }

    fn checkin_user_agent_at(self, os: HostOs) -> String {
        let os_text = match os {
            HostOs::Macos => "Macintosh; Intel Mac OS X 10_15_7",
            _ => "Windows NT 10.0; Win64; x64",
        };
        let app = self.client_app_version();
        let electron_name = match self {
            Self::Cn => CN_ELECTRON_NAME,
            Self::Ai => AI_ELECTRON_NAME,
        };
        // 桌面端在 Electron UA 里补 `<applicationName>/<app>`；两者同名（国内版）时只出现一次。
        let names = if electron_name.eq_ignore_ascii_case(self.client_app_name()) {
            format!("{electron_name}/{app}")
        } else {
            format!("{electron_name}/{app} {}/{app}", self.client_app_name())
        };
        format!(
            "Mozilla/5.0 ({os_text}) AppleWebKit/537.36 (KHTML, like Gecko) {names} \
             Chrome/{ELECTRON_CHROME_VERSION} Electron/{ELECTRON_VERSION} Safari/537.36"
        )
    }

    /// billing 接口路径候选（顺序即回落顺序）。
    ///
    /// 国内版只返回给定路径本身，与改造前逐字一致；国际版实测走
    /// `/billing/meter/...`，故先试去掉 `/v2` 的形态，再回落 `/v2/...`。
    /// **只有 HTTP 404 才允许换下一个候选**（401/10085/传输错误都不是路径问题）。
    pub fn billing_paths(self, path: &str) -> Vec<String> {
        match self {
            Self::Cn => vec![path.to_string()],
            Self::Ai => {
                let primary = path
                    .strip_prefix(CHECKIN_API_PREFIX)
                    .map(|rest| format!("{AI_BILLING_PREFIX}{rest}"))
                    .unwrap_or_else(|| path.to_string());
                let fallback = format!("/v2{primary}");
                if fallback == primary {
                    vec![primary]
                } else {
                    vec![primary, fallback]
                }
            }
        }
    }

    /// 签到接口路径候选（suffix 形如 `/daily-checkin`）。
    ///
    /// 两档位的签到都直接走 `/v2/billing/meter/...`（对齐官方 App 与 Magpie 插件；
    /// 国际版自 5.12.5 / 2026-12-15 起开放，同样使用 `/v2` 前缀）。国际版保留
    /// `/billing/meter/...` 作为 404 兼容回落。
    pub fn checkin_paths(self, suffix: &str) -> Vec<String> {
        let primary = format!("{CHECKIN_API_PREFIX}{suffix}");
        match self {
            Self::Cn => vec![primary],
            Self::Ai => vec![primary, format!("{AI_BILLING_PREFIX}{suffix}")],
        }
    }

    // -----------------------------------------------------------------------
    // 本地
    // -----------------------------------------------------------------------
    /// 官方登录态文件路径（当前客户端实际在读的那一份）。
    ///
    /// WorkBuddy 5.13 起客户端把登录态从 `.../CodeBuddyExtension/Data/Public/auth`
    /// 迁到 `<数据根>/auth`（CN 5.13.0 实证），在新目录留下 `.migrated` 标记，此后
    /// **不再读旧位置**。国际版 5.12.5 的 daemon 仍通过 `FilePathService.sharedDataPath`
    /// 读写 `CodeBuddyExtension/Data/Public/auth`，不会迁移到 `.workbuddy-ai/auth`；
    /// 因此 AI 档位只有在出现 `.migrated` 标记后才切到新位置，散落在新目录的残留文件
    ///（旧版本本工具误写、或其它工具生成）不能遮住旧位置的真实登录态。
    pub fn auth_file_path(self) -> PathBuf {
        let modern = self.auth_file_path_modern();
        let legacy = self.auth_file_path_legacy();
        resolve_active_auth_file_path_for(self, &modern, &legacy)
    }

    /// 5.13+ 的登录态文件：`<数据根>/auth/<文件名>`（与客户端 `resolveAuthStorageDirectory` 一致）。
    pub fn auth_file_path_modern(self) -> PathBuf {
        self.data_root().join("auth").join(self.auth_file_name())
    }

    /// 5.12 及更早的旧位置：`.../CodeBuddyExtension/Data/Public/auth/<文件名>`。
    pub fn auth_file_path_legacy(self) -> PathBuf {
        self.legacy_auth_file_path_at(&home_dir(), HostOs::current())
    }

    fn legacy_auth_file_path_at(self, home: &Path, os: HostOs) -> PathBuf {
        let dir = match os {
            HostOs::Macos => "Library/Application Support/CodeBuddyExtension/Data/Public/auth",
            HostOs::Windows => "AppData/Local/CodeBuddyExtension/Data/Public/auth",
            HostOs::Linux => ".local/share/CodeBuddyExtension/Data/Public/auth",
        };
        home.join(dir).join(self.auth_file_name())
    }

    /// 切换写回的目标文件集合（不含备份）。
    ///
    /// - 客户端已留下 `.migrated` 标记 → 只写新位置；
    /// - 国际版尚无迁移标记 → 只写旧位置（AI 5.12.5 的 daemon 固定读旧位置，
    ///   写新位置会让用户看到「切换成功但账号未变」）；
    /// - 国内版已迁到新位置 → 只写新位置；只有旧位置有登录态 → 只写旧位置；
    /// - 国内版两处都没有（从未登录 / 全新安装）→ 新旧都写，客户端只会读它认的那一份。
    pub fn auth_file_write_targets(self) -> Vec<PathBuf> {
        auth_file_write_targets_for_variant(
            self,
            &self.auth_file_path_modern(),
            &self.auth_file_path_legacy(),
        )
    }

    /// 登录态文件名。
    fn auth_file_name(self) -> &'static str {
        match self {
            Self::Cn => CN_AUTH_FILE_NAME,
            Self::Ai => AI_AUTH_FILE_NAME,
        }
    }

    /// 切换前备份文件名（两档位可区分，避免同名互相覆盖）。
    pub fn backup_file_name(self, ts: &str) -> String {
        let stem = self.auth_file_name().trim_end_matches(".info");
        format!("{stem}.{ts}.info")
    }

    /// 客户端数据根。
    ///
    /// 国内版支持 `WORKBUDDY_CONFIG_DIR` 重定向（与 Magpie / 官方客户端一致）；
    /// 国际版支持自己的 `WORKBUDDY_AI_CONFIG_DIR`，**故意不读** `WORKBUDDY_CONFIG_DIR`
    /// ——否则会写进国内版的数据目录。未设置时分别固定 `~/.workbuddy` / `~/.workbuddy-ai`。
    pub fn data_root(self) -> PathBuf {
        match self {
            Self::Cn => env_config_dir(WORKBUDDY_CONFIG_DIR_ENV)
                .unwrap_or_else(|| home_dir().join(CN_DATA_ROOT)),
            Self::Ai => env_config_dir(WORKBUDDY_AI_CONFIG_DIR_ENV)
                .unwrap_or_else(|| home_dir().join(AI_DATA_ROOT)),
        }
    }

    /// exe 路径缓存的分键（与档位名同形，独立方法便于将来单独演进盘上格式）。
    pub fn exe_cache_key(self) -> &'static str {
        self.as_str()
    }

    // -----------------------------------------------------------------------
    // 应用身份
    // -----------------------------------------------------------------------

    /// Windows 进程映像名（精确等价匹配，忽略 `.exe` 与大小写）。
    ///
    /// 含 5.12.3+/5.13 版本化布局的 `-app.exe` 主进程：启动器 `WorkBuddy.exe` 拉起后退出，
    /// 实际常驻的是 `versions/<版本>/WorkBuddy-app.exe`（国际版 `WorkBuddyAI-app.exe`）。
    pub fn windows_image_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_WINDOWS_IMAGES,
            Self::Ai => &AI_WINDOWS_IMAGES,
        }
    }

    /// 5.12.3+ 版本化目录里的主进程映像名（`versions/<版本>/<名>-app.exe`）。
    pub fn windows_app_image_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_WINDOWS_APP_IMAGES,
            Self::Ai => &AI_WINDOWS_APP_IMAGES,
        }
    }

    /// Windows 安装根目录名（`%LOCALAPPDATA%\Programs\<目录名>` 等）。
    pub fn windows_install_dir_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_WINDOWS_INSTALL_DIRS,
            Self::Ai => &AI_WINDOWS_INSTALL_DIRS,
        }
    }

    /// Windows 根启动器文件名（如 `WorkBuddy.exe`）：启动与默认回落路径用它。
    pub fn windows_launcher_exe_name(self) -> String {
        format!("{}.exe", self.windows_image_names()[0])
    }

    /// macOS app 名（候选目录与进程模式的主名）。
    pub fn macos_app_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_MACOS_APPS,
            Self::Ai => &AI_MACOS_APPS,
        }
    }

    /// macOS 优雅退出用的 bundle id。
    pub fn macos_bundle_id(self) -> &'static str {
        match self {
            Self::Cn => CN_MACOS_BUNDLE_ID,
            Self::Ai => AI_MACOS_BUNDLE_ID,
        }
    }

    /// macOS app 路径探测全失败时的回落路径。
    pub fn macos_default_app_path(self) -> PathBuf {
        Path::new("/Applications").join(self.macos_app_names()[0])
    }

    /// Linux 默认可执行文件路径。
    pub fn linux_app_path(self) -> PathBuf {
        PathBuf::from(match self {
            Self::Cn => CN_LINUX_APP,
            Self::Ai => AI_LINUX_APP,
        })
    }

    /// Linux 进程查询模式。
    pub fn linux_process_pattern(self) -> &'static str {
        match self {
            Self::Cn => "workbuddy",
            Self::Ai => "workbuddy-ai",
        }
    }

    // -----------------------------------------------------------------------
    // 能力声明
    // -----------------------------------------------------------------------

    /// 成长中心（派猫猫旅行）仅国内版开放。
    pub fn supports_travel(self) -> bool {
        matches!(self, Self::Cn)
    }

    /// 该档位是否支持签到，**同时门控请求与待签到集合**。
    ///
    /// 两档位均支持：国际版 WorkBuddy AI 自 5.12.5（2026-12-15）起开放每日签到，
    /// 接口与国内版同构（`/v2/billing/meter/*`，见 `checkin_paths`）。
    pub fn supports_checkin(self) -> bool {
        matches!(self, Self::Cn | Self::Ai)
    }

    /// 是否支持切换时复制会话（能力探测，见 `session::session_copy_supported_at`）。
    ///
    /// 不能按档位写死：国际版数据根与国内版**不同构**（实测无 `projects/`），
    /// 必须探测数据根的实际能力（design D6）。
    pub fn supports_session_copy(self) -> bool {
        crate::modules::session::session_copy_supported_at(&self.data_root())
    }
}

/// 认证文件同名前缀的标记路径：`<文件名>.info` → `<文件名>.info<suffix>`。
///
/// 标记是追加后缀而不是替换扩展名（官方 `workbuddy-desktop.info.logged-out` /
/// `.info.migrated`）。
pub fn auth_marker_path(auth_path: &Path, suffix: &str) -> PathBuf {
    let mut marker = auth_path.as_os_str().to_os_string();
    marker.push(suffix);
    PathBuf::from(marker)
}

/// WorkBuddy 退出标记路径：标记存在时客户端无视 `.info` 当作未登录，切换写入后须清理。
pub fn auth_logout_marker_path(auth_path: &Path) -> PathBuf {
    auth_marker_path(auth_path, ".logged-out")
}

/// WorkBuddy 5.13 把凭据从旧目录复制到 `<数据根>/auth` 时留下的迁移标记路径。
pub fn auth_migrated_marker_path(auth_path: &Path) -> PathBuf {
    auth_marker_path(auth_path, ".migrated")
}

/// 新位置是否已有客户端产生的状态：登录文件、退出标记或迁移标记任一存在。
///
/// 只看这些文件而不是「新目录存在」：避免空的/残留的新目录在 5.12 客户端上遮住
/// 旧位置里的真登录态（cc-switch #10428 的真机口径）。
pub fn auth_path_is_modern(modern_path: &Path) -> bool {
    modern_path.is_file()
        || auth_logout_marker_path(modern_path).exists()
        || auth_migrated_marker_path(modern_path).exists()
}

/// 解析当前生效的认证文件：按档位判定客户端是否已迁到新位置，否则回落旧位置。
///
/// 共同规则：`.migrated` 迁移标记存在 → 新位置（客户端已明确迁移，旧位置只剩陈迹）。
/// 国内版 5.13+ 还会按新位置是否已有登录文件 / 退出标记切换；国际版 5.12.5 的
/// daemon 固定使用旧位置，**不**因为新位置有残留 `.info` 就切换，避免切到客户端
/// 根本不读的文件上。
pub fn resolve_active_auth_file_path_for(
    variant: WbVariant,
    modern_path: &Path,
    legacy_path: &Path,
) -> PathBuf {
    if auth_path_is_modern_for(variant, modern_path) {
        modern_path.to_path_buf()
    } else {
        legacy_path.to_path_buf()
    }
}

/// 档位感知的「客户端正在使用新位置」判定。
pub fn auth_path_is_modern_for(variant: WbVariant, modern_path: &Path) -> bool {
    if auth_migrated_marker_path(modern_path).exists() {
        return true;
    }
    match variant {
        WbVariant::Cn => auth_path_is_modern(modern_path),
        // 国际版 5.12.5 未启用 `<数据根>/auth` 迁移；新目录里的残留文件不算客户端状态。
        WbVariant::Ai => false,
    }
}

/// 切换写回的目标集合（口径见 [`WbVariant::auth_file_write_targets`]）。
pub fn auth_file_write_targets_for_variant(
    variant: WbVariant,
    modern_path: &Path,
    legacy_path: &Path,
) -> Vec<PathBuf> {
    if auth_migrated_marker_path(modern_path).exists() {
        return vec![modern_path.to_path_buf()];
    }
    if variant == WbVariant::Ai {
        // 国际版 5.12.5 只读旧位置；不要凭空写现代位置（残留的现代文件反而会误导
        // 旧版本本工具或其它工具判定生效路径）。
        return vec![legacy_path.to_path_buf()];
    }
    if auth_path_is_modern(modern_path) {
        vec![modern_path.to_path_buf()]
    } else if legacy_path.is_file() || auth_logout_marker_path(legacy_path).exists() {
        vec![legacy_path.to_path_buf()]
    } else {
        // 两处都没状态：客户端版本未知（可能是首次登录的旧版，也可能是全新装的 5.13），
        // 两份都写，客户端只会读它认的那一份。
        vec![modern_path.to_path_buf(), legacy_path.to_path_buf()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_is_backward_compatible() {
        assert_eq!(WbVariant::parse(None), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("   ")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("cn")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some(" CN ")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("unknown")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("ai")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("AI")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("intl")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("global")), WbVariant::Ai);
    }

    #[test]
    fn from_account_prefers_explicit_field_then_domain() {
        assert_eq!(WbVariant::from_account(&json!({})), WbVariant::Cn);
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.codebuddy.cn"})),
            WbVariant::Cn
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "ai"})),
            WbVariant::Ai
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "cn", "domain": "www.workbuddy.ai"})),
            WbVariant::Cn,
            "显式字段优先于域名兜底"
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "  ", "domain": "www.workbuddy.ai"})),
            WbVariant::Ai,
            "字段为空时回落域名判定"
        );
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.workbuddy.ai"})),
            WbVariant::Ai
        );
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.workbuddy.ai.evil.com"})),
            WbVariant::Cn,
            "只认后缀，不允许相似域名误判"
        );
    }

    #[test]
    fn serde_round_trip_uses_lowercase_names() {
        assert_eq!(serde_json::to_string(&WbVariant::Cn).unwrap(), "\"cn\"");
        assert_eq!(serde_json::to_string(&WbVariant::Ai).unwrap(), "\"ai\"");
        assert_eq!(
            serde_json::from_str::<WbVariant>("\"ai\"").unwrap(),
            WbVariant::Ai
        );
        assert_eq!(WbVariant::ALL.map(|v| v.as_str()), ["cn", "ai"]);
    }

    #[test]
    fn auth_file_path_covers_three_platforms() {
        let home = Path::new("/home/tester");
        // 比较 Path 而非 to_string_lossy：Windows 的 Path::join 产出 `\` 分隔符，
        // 写死正斜杠的字符串断言会在 Windows 上失败——分隔符不是被测行为的一部分。
        let cn = WbVariant::Cn.legacy_auth_file_path_at(home, HostOs::Macos);
        assert_eq!(
            cn,
            home.join("Library/Application Support/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );
        let cn_win = WbVariant::Cn.legacy_auth_file_path_at(home, HostOs::Windows);
        assert_eq!(
            cn_win,
            home.join("AppData/Local/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );
        let cn_linux = WbVariant::Cn.legacy_auth_file_path_at(home, HostOs::Linux);
        assert_eq!(
            cn_linux,
            home.join(".local/share/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );

        for os in [HostOs::Macos, HostOs::Windows, HostOs::Linux] {
            let ai = WbVariant::Ai.legacy_auth_file_path_at(home, os);
            assert!(
                ai.to_string_lossy().ends_with("workbuddy-desktop-ai.info"),
                "国际版文件名: {ai:?}"
            );
            assert_eq!(
                ai.parent(),
                WbVariant::Cn.legacy_auth_file_path_at(home, os).parent(),
                "两档位旧位置同目录不同文件"
            );
        }
    }

    /// 旧位置保持改造前逐字一致；5.13 新位置是 `<数据根>/auth/<文件名>`，两档位互不串档。
    #[test]
    fn current_platform_auth_paths_keep_cn_default_and_modern_layout() {
        #[cfg(target_os = "macos")]
        let legacy = home_dir()
            .join("Library/Application Support/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info");
        #[cfg(target_os = "windows")]
        let legacy = home_dir()
            .join("AppData/Local/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info");
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let legacy = home_dir()
            .join(".local/share/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info");

        assert_eq!(WbVariant::Cn.auth_file_path_legacy(), legacy);
        assert_ne!(
            WbVariant::Cn.auth_file_path_legacy(),
            WbVariant::Ai.auth_file_path_legacy()
        );

        let cn_modern = WbVariant::Cn.auth_file_path_modern();
        assert_eq!(
            cn_modern,
            WbVariant::Cn
                .data_root()
                .join("auth")
                .join("workbuddy-desktop.info")
        );
        let ai_modern = WbVariant::Ai.auth_file_path_modern();
        assert_eq!(
            ai_modern,
            WbVariant::Ai
                .data_root()
                .join("auth")
                .join("workbuddy-desktop-ai.info")
        );
        assert_ne!(cn_modern, ai_modern);
    }

    /// 5.13 迁移判定：新位置有登录文件 / 退出标记 / 迁移标记 → 用新位置；否则旧位置。
    /// 写入目标：已迁移只写新位置；只有旧位置有状态只写旧位置；两处都空则两份都写。
    #[test]
    fn auth_path_resolution_follows_5_13_migration_markers() {
        let root = std::env::temp_dir().join(format!(
            "wb-switch-variant-auth-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let modern_dir = root.join(".workbuddy").join("auth");
        let legacy_dir = root.join("CodeBuddyExtension").join("auth");
        std::fs::create_dir_all(&modern_dir).unwrap();
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let modern = modern_dir.join("workbuddy-desktop.info");
        let legacy = legacy_dir.join("workbuddy-desktop.info");

        // 两处都没有状态：写目标两份都覆盖（客户端版本未知），读仍认旧位置。
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            legacy
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![modern.clone(), legacy.clone()]
        );

        // 只有旧位置有登录文件：保持 5.12 行为，只写旧位置。
        std::fs::write(&legacy, b"{}").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            legacy
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![legacy.clone()]
        );

        // 旧位置只有退出标记（5.12 用户主动登出）：仍认旧位置，不能凭空建新位置文件。
        std::fs::remove_file(&legacy).unwrap();
        std::fs::write(auth_logout_marker_path(&legacy), "logged-out").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            legacy
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![legacy.clone()]
        );
        std::fs::remove_file(auth_logout_marker_path(&legacy)).unwrap();

        // 新目录存在但没有任何客户端状态（空目录）：不得遮住旧位置。
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            legacy
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![modern.clone(), legacy.clone()]
        );

        // 5.13 迁移标记（仅标记，尚未写入登录文件）：按新位置处理。
        std::fs::write(auth_migrated_marker_path(&modern), "{}").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            modern,
            "迁移标记说明客户端已是 5.13+，应读写新位置"
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![modern.clone()]
        );
        assert_eq!(
            auth_migrated_marker_path(&modern),
            modern_dir.join("workbuddy-desktop.info.migrated"),
            "迁移标记名是完整文件名追加 .migrated"
        );

        // 新位置有退出标记（5.13 用户主动登出）：也只认新位置。
        std::fs::remove_file(auth_migrated_marker_path(&modern)).unwrap();
        std::fs::write(auth_logout_marker_path(&modern), "logged-out").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            modern
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![modern.clone()]
        );
        std::fs::remove_file(auth_logout_marker_path(&modern)).unwrap();

        // 新位置有登录文件：正常迁移后的日常状态。
        std::fs::write(&modern, b"{}").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Cn, &modern, &legacy),
            modern
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Cn, &modern, &legacy),
            vec![modern.clone()]
        );
        assert_eq!(
            auth_logout_marker_path(&modern),
            modern_dir.join("workbuddy-desktop.info.logged-out"),
            "退出标记名是完整文件名追加 .logged-out"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 国际版 5.12.5 的 daemon 仍读写旧位置；新目录里的残留 `.info`（旧版本本工具误写）
    /// 不得遮住旧位置的真实登录态，也不能把切换写回导向新位置。
    #[test]
    fn ai_ignores_stray_modern_file_without_migrated_marker() {
        let root = std::env::temp_dir().join(format!(
            "wb-switch-variant-ai-auth-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let modern_dir = root.join(".workbuddy-ai").join("auth");
        let legacy_dir = root.join("CodeBuddyExtension").join("auth");
        std::fs::create_dir_all(&modern_dir).unwrap();
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let modern = modern_dir.join("workbuddy-desktop-ai.info");
        let legacy = legacy_dir.join("workbuddy-desktop-ai.info");

        // 旧位置真实存在 + 新位置残留文件，无 .migrated：读写都必须留在旧位置。
        std::fs::write(&legacy, b"{\"account\":{\"uid\":\"ai-legacy\"}}").unwrap();
        std::fs::write(&modern, b"{\"account\":{\"uid\":\"ai-stray\"}}").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Ai, &modern, &legacy),
            legacy,
            "AI 5.12.5 只读旧位置，残留的现代文件不能遮住它"
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Ai, &modern, &legacy),
            vec![legacy.clone()],
            "AI 切换只写旧位置，不能继续写客户端不读的现代文件"
        );

        // 旧位置不存在时，AI 仍以旧位置为读写目标（客户端固定读旧位置）。
        std::fs::remove_file(&legacy).unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Ai, &modern, &legacy),
            legacy
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Ai, &modern, &legacy),
            vec![legacy.clone()]
        );

        // 未来国际版 5.13+ 留下迁移标记后，切到新位置并只写新位置。
        std::fs::write(auth_migrated_marker_path(&modern), "{}").unwrap();
        assert_eq!(
            resolve_active_auth_file_path_for(WbVariant::Ai, &modern, &legacy),
            modern
        );
        assert_eq!(
            auth_file_write_targets_for_variant(WbVariant::Ai, &modern, &legacy),
            vec![modern.clone()]
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_file_names_are_distinguishable() {
        let cn = WbVariant::Cn.backup_file_name("2026-09-15T00-00-00Z");
        let ai = WbVariant::Ai.backup_file_name("2026-09-15T00-00-00Z");
        assert_eq!(cn, "workbuddy-desktop.2026-09-15T00-00-00Z.info");
        assert_eq!(ai, "workbuddy-desktop-ai.2026-09-15T00-00-00Z.info");
        assert_ne!(cn, ai);
    }

    #[test]
    fn data_root_and_cache_keys_are_distinguishable() {
        assert!(WbVariant::Cn.data_root().ends_with(CN_DATA_ROOT));
        assert!(WbVariant::Ai.data_root().ends_with(AI_DATA_ROOT));
        assert_ne!(WbVariant::Cn.data_root(), WbVariant::Ai.data_root());
        assert_eq!(WbVariant::Cn.exe_cache_key(), "cn");
        assert_eq!(WbVariant::Ai.exe_cache_key(), "ai");
    }

    #[test]
    fn network_and_identity_differ_by_variant() {
        assert_eq!(WbVariant::Cn.api_endpoint(), "https://www.codebuddy.cn");
        assert_eq!(WbVariant::Ai.api_endpoint(), "https://www.workbuddy.ai");
        assert_eq!(WbVariant::Cn.api_prefix(), "/v2/plugin");
        assert_eq!(WbVariant::Ai.api_prefix(), "/v2/plugin");
        assert_eq!(WbVariant::Cn.oauth_platform(), "workbuddy");
        assert_eq!(WbVariant::Ai.oauth_platform(), "workbuddy-ai");

        assert_eq!(
            WbVariant::Cn.windows_image_names(),
            ["WorkBuddy", "WorkBuddy-app"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.windows_image_names(),
            ["WorkBuddyAI", "WorkBuddyAI-app"].as_slice()
        );
        assert_eq!(
            WbVariant::Cn.windows_app_image_names(),
            ["WorkBuddy-app"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.windows_app_image_names(),
            ["WorkBuddyAI-app"].as_slice()
        );
        assert_eq!(
            WbVariant::Cn.windows_install_dir_names(),
            ["WorkBuddy"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.windows_install_dir_names(),
            ["WorkBuddyAI"].as_slice()
        );
        assert_eq!(WbVariant::Cn.windows_launcher_exe_name(), "WorkBuddy.exe");
        assert_eq!(WbVariant::Ai.windows_launcher_exe_name(), "WorkBuddyAI.exe");
        assert_eq!(
            WbVariant::Cn.macos_app_names(),
            ["WorkBuddy.app"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.macos_app_names(),
            ["WorkBuddy AI.app"].as_slice()
        );
        assert_eq!(WbVariant::Cn.macos_bundle_id(), "com.tencent.workbuddy.mac");
        assert_eq!(
            WbVariant::Ai.macos_bundle_id(),
            "com.workbuddy.workbuddy-ai"
        );
        // 断言父目录与文件名，而不是整串字符串：Windows 上 join 产出 `\`。
        let cn_app = WbVariant::Cn.macos_default_app_path();
        assert_eq!(cn_app.parent(), Some(Path::new("/Applications")));
        assert_eq!(cn_app.file_name().unwrap(), "WorkBuddy.app");
        let ai_app = WbVariant::Ai.macos_default_app_path();
        assert_eq!(ai_app.parent(), Some(Path::new("/Applications")));
        assert_eq!(ai_app.file_name().unwrap(), "WorkBuddy AI.app");
    }

    #[test]
    fn client_identity_and_user_agents_match_workbuddy_plugin() {
        assert_eq!(WbVariant::Cn.client_app_version(), "5.13.2");
        assert_eq!(WbVariant::Ai.client_app_version(), "5.12.5");
        assert_eq!(WbVariant::Cn.client_app_name(), "WorkBuddy");
        assert_eq!(WbVariant::Ai.client_app_name(), "workbuddy-ai");
        assert_eq!(WbVariant::Cn.client_user_agent(), "WorkBuddy/5.13.2");
        assert_eq!(WbVariant::Ai.client_user_agent(), "WorkBuddy/5.12.5");
        assert_eq!(WbVariant::Cn.billing_language(), "zh");
        assert_eq!(WbVariant::Ai.billing_language(), "en");

        // 插件 checkinAgent()：5.12.0 起签到请求带 Electron UA；国内版 applicationName 与
        // Electron 名同为 WorkBuddy（只出现一次），国际版两个名字都出现。
        assert_eq!(
            WbVariant::Cn.checkin_user_agent_at(HostOs::Macos),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
             (KHTML, like Gecko) WorkBuddy/5.13.2 Chrome/138.0.7204.251 Electron/37.10.3 \
             Safari/537.36"
        );
        assert_eq!(
            WbVariant::Ai.checkin_user_agent_at(HostOs::Windows),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5 \
             Chrome/138.0.7204.251 Electron/37.10.3 Safari/537.36"
        );
        // 插件里只有 darwin 用 Mac 文本，其余平台（含 Linux）都用 Windows 文本。
        assert_eq!(
            WbVariant::Cn.checkin_user_agent_at(HostOs::Linux),
            WbVariant::Cn.checkin_user_agent_at(HostOs::Windows)
        );
        assert!(WbVariant::Cn
            .checkin_user_agent()
            .contains("WorkBuddy/5.13.2 Chrome/"));
        assert!(WbVariant::Ai
            .checkin_user_agent()
            .contains("WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5 Chrome/"));
    }

    #[test]
    fn capability_declarations() {
        assert!(WbVariant::Cn.supports_travel());
        assert!(!WbVariant::Ai.supports_travel());
        // 两档位均支持签到（国际版自 5.12.5 / 2026-12-15 起开放）。
        assert!(WbVariant::Cn.supports_checkin());
        assert!(WbVariant::Ai.supports_checkin());
    }

    #[test]
    fn checkin_paths_prefer_v2_for_both_variants() {
        assert_eq!(
            WbVariant::Cn.checkin_paths("/daily-checkin"),
            vec!["/v2/billing/meter/daily-checkin"]
        );
        assert_eq!(
            WbVariant::Ai.checkin_paths("/daily-checkin"),
            vec![
                "/v2/billing/meter/daily-checkin",
                "/billing/meter/daily-checkin"
            ]
        );
        assert_eq!(
            WbVariant::Ai.checkin_paths("/checkin-activity-status"),
            vec![
                "/v2/billing/meter/checkin-activity-status",
                "/billing/meter/checkin-activity-status"
            ]
        );
    }

    #[test]
    fn billing_paths_keep_cn_single_and_order_ai_fallback() {
        // 国内版：与改造前逐字一致，只有一个候选。
        assert_eq!(
            WbVariant::Cn.billing_paths("/v2/billing/meter/daily-checkin"),
            vec!["/v2/billing/meter/daily-checkin"]
        );
        assert_eq!(
            WbVariant::Cn.billing_paths("/billing/meter/get-user-resource-summary"),
            vec!["/billing/meter/get-user-resource-summary"]
        );

        // 国际版：先 /billing/meter/...，404 才回落 /v2/billing/meter/...
        assert_eq!(
            WbVariant::Ai.billing_paths("/v2/billing/meter/daily-checkin"),
            vec![
                "/billing/meter/daily-checkin",
                "/v2/billing/meter/daily-checkin"
            ]
        );
        assert_eq!(
            WbVariant::Ai.billing_paths("/billing/meter/get-user-resource-summary"),
            vec![
                "/billing/meter/get-user-resource-summary",
                "/v2/billing/meter/get-user-resource-summary"
            ]
        );
    }

    #[test]
    fn matches_domain_rejects_cross_variant_responses() {
        assert!(WbVariant::Ai.matches_domain("www.workbuddy.ai"));
        assert!(WbVariant::Ai.matches_domain(" WWW.WORKBUDDY.AI "));
        assert!(!WbVariant::Ai.matches_domain("www.codebuddy.cn"));
        assert!(!WbVariant::Ai.matches_domain("www.workbuddy.ai.evil.com"));

        assert!(WbVariant::Cn.matches_domain("www.codebuddy.cn"));
        assert!(WbVariant::Cn.matches_domain("www.workbuddy.cn"));
        assert!(!WbVariant::Cn.matches_domain("www.workbuddy.ai"));

        // 空域名无法判定：不阻断（由调用方决定兼容策略）。
        assert!(WbVariant::Cn.matches_domain(""));
        assert!(WbVariant::Ai.matches_domain("   "));
    }

    #[test]
    fn codebuddy_domain_normalizes_workbuddy_product_domains() {
        // WorkBuddy 产品域 → 对应 CodeBuddy 产品域（带不带 www 都映射）。
        assert_eq!(
            codebuddy_domain_for("www.workbuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("workbuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("WWW.WORKBUDDY.AI", WbVariant::Ai),
            "www.codebuddy.ai"
        );

        // 已是 CodeBuddy 域 / 企业自建域 / iOA 域 → 原样透传（不改客户私有部署）。
        assert_eq!(
            codebuddy_domain_for("www.codebuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("corp.example.com", WbVariant::Cn),
            "corp.example.com"
        );
        assert_eq!(
            codebuddy_domain_for("tencent.sso.codebuddy.cn", WbVariant::Cn),
            "tencent.sso.codebuddy.cn"
        );

        // 空域 / 纯空白 → 按档位补产品默认域。
        assert_eq!(codebuddy_domain_for("", WbVariant::Cn), "www.codebuddy.cn");
        assert_eq!(
            codebuddy_domain_for("   ", WbVariant::Ai),
            "www.codebuddy.ai"
        );
    }
}
