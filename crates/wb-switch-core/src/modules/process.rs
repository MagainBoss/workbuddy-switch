//! 进程控制：检测、关闭、启动 WorkBuddy。
//!
//! 对照 server.py `is_workbuddy_running` / `_wait_process_gone` /
//! `close_workbuddy` / `launch_workbuddy`。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::modules::auth_file;
use crate::modules::config;
use crate::modules::variant::WbVariant;

/// 创建子进程命令。Windows 上加 CREATE_NO_WINDOW，避免每次执行 tasklist/powershell
/// 等控制台命令时闪出 cmd 黑窗口（GUI 应用卡顿/跳动的主因）。
pub(crate) fn cmd_builder(program: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(program);
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c
}

/// 运行命令并等待退出，超时则 kill 并返回 None（对应 Python `subprocess.run(timeout=...)`）。
///
/// 注意：stdout/stderr 必须与等待并发读取——先等退出再读会在输出超过
/// 64KB 管道缓冲时死锁（`ps -axo` 全量输出在进程多的机器上很容易超过），
/// 子进程写满阻塞永不退出，最终被超时 kill 并返回 None。
pub(crate) fn run_cmd_timeout(program: &str, args: &[&str], timeout_secs: u64) -> Option<Output> {
    let mut child = cmd_builder(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut status = None;
    while status.is_none() {
        match child.try_wait() {
            Ok(Some(s)) => status = Some(s),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // 管道随进程退出关闭，读线程随即结束。
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
    let out = out_reader.join().unwrap_or_default();
    let err = err_reader.join().unwrap_or_default();
    Some(Output {
        status: status.unwrap(),
        stdout: out,
        stderr: err,
    })
}

fn image_stem(name: &str) -> &str {
    let name = name.trim();
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        name[..name.len() - 4].trim()
    } else {
        name
    }
}

/// Windows 路径可能含 `\`；在非 Windows 上 `Path::file_name` 不会按 `\` 切分。
fn image_name_from_path_str(s: &str) -> &str {
    s.rsplit(['\\', '/']).next().unwrap_or(s).trim()
}

/// 本工具自身的映像名（忽略 .exe、大小写）。
pub(crate) fn is_self_image_name(name: &str) -> bool {
    let stem = image_stem(image_name_from_path_str(name));
    stem.eq_ignore_ascii_case("workbuddy-switch") || stem.eq_ignore_ascii_case("wb-switch")
}

/// 精确匹配本档位的 WorkBuddy 映像，禁止子串命中其它档位或 workbuddy-switch。
fn is_workbuddy_image_name(name: &str, variant: WbVariant) -> bool {
    let stem = image_stem(image_name_from_path_str(name));
    variant
        .windows_image_names()
        .iter()
        .any(|candidate| stem.eq_ignore_ascii_case(candidate))
}

/// 本档位的 Windows 可执行文件名。
fn windows_exe_names(variant: WbVariant) -> Vec<String> {
    variant
        .windows_image_names()
        .iter()
        .map(|name| format!("{name}.exe"))
        .collect()
}

pub(crate) fn is_crashpad_helper_name(name: &str) -> bool {
    image_name_from_path_str(name)
        .to_ascii_lowercase()
        .contains("crashpad_handler")
}

/// 解析卸载项 DisplayIcon：去掉引号和可选的 `,0` 图标索引。
pub(crate) fn parse_windows_display_icon(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let path = if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            rest[..end].trim()
        } else {
            rest.trim().trim_matches('"').trim()
        }
    } else {
        s.trim_matches('"').trim()
    };
    let path = if let Some((p, idx)) = path.rsplit_once(',') {
        if idx.trim().parse::<i32>().is_ok() {
            p.trim().trim_matches('"').trim()
        } else {
            path
        }
    } else {
        path
    };
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

fn windows_path(parts: &[&str]) -> PathBuf {
    PathBuf::from(parts.join("\\"))
}

/// Windows 安装根目录候选（不访问文件系统，便于非 Windows 单测）。
///
/// 与 exe 文件名解耦：5.13+ 的 `versions/<版本>/<name>-app.exe` 位于安装根下的子目录，
/// 而安装根目录名仍是 `WorkBuddy` / `WorkBuddyAI`，不能拿进程映像名当目录名枚举。
fn windows_install_root_strings(
    local_appdata: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    username: Option<&str>,
    drives: &[char],
    variant: WbVariant,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: String| {
        if !out.iter().any(|e| e == &p) {
            out.push(p);
        }
    };
    let dirs = variant.windows_install_dir_names();

    if let Some(local) = local_appdata.map(str::trim).filter(|s| !s.is_empty()) {
        for dir in dirs {
            push(format!("{local}\\Programs\\{dir}"));
        }
    }
    if let Some(pf) = program_files.map(str::trim).filter(|s| !s.is_empty()) {
        for dir in dirs {
            push(format!("{pf}\\{dir}"));
        }
    }
    if let Some(pf86) = program_files_x86.map(str::trim).filter(|s| !s.is_empty()) {
        for dir in dirs {
            push(format!("{pf86}\\{dir}"));
        }
    }

    let user = username.map(str::trim).filter(|s| !s.is_empty());
    for drive in drives {
        let letter = drive.to_ascii_uppercase();
        if !letter.is_ascii_alphabetic() {
            continue;
        }
        let root = format!("{letter}:");
        if let Some(user) = user {
            for dir in dirs {
                push(format!(
                    "{root}\\Users\\{user}\\AppData\\Local\\Programs\\{dir}"
                ));
            }
        }
        for dir in dirs {
            push(format!("{root}\\Program Files\\{dir}"));
        }
    }
    out
}

/// 环境变量默认目录 + 盘符扫描候选（不访问文件系统，便于非 Windows 单测）。
fn windows_fallback_exe_candidates(
    local_appdata: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    username: Option<&str>,
    drives: &[char],
    variant: WbVariant,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.iter().any(|e| e == &p) {
            out.push(p);
        }
    };
    let exes = windows_exe_names(variant);
    for root in windows_install_root_strings(
        local_appdata,
        program_files,
        program_files_x86,
        username,
        drives,
        variant,
    ) {
        for exe in &exes {
            push(PathBuf::from(format!("{root}\\{exe}")));
        }
    }
    out
}

/// 5.12.3+ 版本化布局：`<根>\versions\<版本>\<name>-app.exe` → 根启动器候选
/// `<根>\<launcher>.exe` 的字符串（纯字符串运算，不查文件系统，跨平台可测）。
///
/// 启动器 `WorkBuddy.exe` / `WorkBuddyAI.exe` 在 5.12+ 只是拉起版本化主进程的 stub；
/// 停止与进程判活要认 `-app.exe`，启动则优先回到根启动器。
pub(crate) fn windows_launcher_candidate_for(exe_path: &str, variant: WbVariant) -> Option<String> {
    let sep = if exe_path.contains('\\') { '\\' } else { '/' };
    let sep_s = sep.to_string();
    let parts: Vec<&str> = exe_path.split(['\\', '/']).collect();
    let n = parts.len();
    if n < 4 || parts[n - 1].is_empty() || parts[n - 2].is_empty() {
        return None;
    }
    if !parts[n - 3].eq_ignore_ascii_case("versions") {
        return None;
    }
    let file_stem = image_stem(parts[n - 1]);
    if !variant
        .windows_app_image_names()
        .iter()
        .any(|candidate| file_stem.eq_ignore_ascii_case(candidate))
    {
        return None;
    }
    let root = parts[..n - 3].join(&sep_s);
    if root.is_empty() {
        return None;
    }
    Some(format!(
        "{root}{sep}{}",
        variant.windows_launcher_exe_name()
    ))
}

/// 若 exe 是版本化目录里的 `-app.exe` 且根启动器存在，改用根启动器（启动器负责版本
/// 激活与单例逻辑，直接起 `-app.exe` 会绕开它）；否则原样返回。
fn prefer_windows_launcher_for(exe: &Path, variant: WbVariant) -> PathBuf {
    if let Some(candidate) = windows_launcher_candidate_for(&exe.to_string_lossy(), variant) {
        let launcher = PathBuf::from(candidate);
        if launcher.is_file() {
            return launcher;
        }
    }
    exe.to_path_buf()
}

/// 扫描安装根 `versions/*` 下的 `-app.exe`（按版本号降序，同版本里各映像名都保留）。
fn windows_versioned_app_exe_candidates(variant: WbVariant) -> Vec<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok();
    let pf = std::env::var("PROGRAMFILES").ok();
    let pf86 = std::env::var("PROGRAMFILES(X86)").ok();
    let user = std::env::var("USERNAME").ok();
    let drives = existing_windows_drives();
    let roots = windows_install_root_strings(
        local.as_deref(),
        pf.as_deref(),
        pf86.as_deref(),
        user.as_deref(),
        &drives,
        variant,
    );
    let version_key = |path: &Path| -> Vec<u64> {
        path.file_name()
            .map(|name| {
                name.to_string_lossy()
                    .split(['.', '-', '_'])
                    .filter_map(|part| part.parse::<u64>().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for root in roots {
        let versions_dir = Path::new(&root).join("versions");
        let Ok(entries) = std::fs::read_dir(&versions_dir) else {
            continue;
        };
        let mut version_dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        version_dirs.sort_by_key(|path| std::cmp::Reverse(version_key(path)));
        for dir in version_dirs {
            for image in variant.windows_app_image_names() {
                let candidate = dir.join(format!("{image}.exe"));
                if candidate.is_file() {
                    out.push(candidate);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsProcessRow {
    pub(crate) pid: u32,
    pub(crate) name: String,
    pub(crate) exe_path: Option<PathBuf>,
}

fn parse_simple_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in line.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

pub(crate) fn parse_tasklist_csv(stdout: &str) -> Vec<WindowsProcessRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with("INFO:") {
                return None;
            }
            let cols = parse_simple_csv_line(line);
            let name = cols.first()?.trim().to_string();
            if name.is_empty() {
                return None;
            }
            let pid = cols.get(1)?.trim().parse::<u32>().ok()?;
            Some(WindowsProcessRow {
                pid,
                name,
                exe_path: None,
            })
        })
        .collect()
}

pub(crate) fn parse_windows_process_rows(stdout: &str) -> Vec<WindowsProcessRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let mut parts = line.splitn(3, '|');
            let pid = parts.next()?.trim().parse::<u32>().ok()?;
            let name = parts.next().unwrap_or("").trim().to_string();
            let path_s = parts.next().unwrap_or("").trim();
            let exe_path = if path_s.is_empty() {
                None
            } else {
                Some(PathBuf::from(path_s))
            };
            Some(WindowsProcessRow {
                pid,
                name,
                exe_path,
            })
        })
        .collect()
}

fn keep_windows_workbuddy_row(row: &WindowsProcessRow, variant: WbVariant) -> bool {
    let path_s = row
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_name = image_name_from_path_str(&path_s);
    if is_self_image_name(&row.name) || is_self_image_name(file_name) {
        return false;
    }
    if is_crashpad_helper_name(&row.name) || is_crashpad_helper_name(file_name) {
        return false;
    }
    is_workbuddy_image_name(&row.name, variant) || is_workbuddy_image_name(file_name, variant)
}

fn filter_windows_workbuddy_rows(
    rows: &[WindowsProcessRow],
    variant: WbVariant,
) -> Vec<WindowsProcessRow> {
    let mut out = Vec::new();
    for row in rows {
        if !keep_windows_workbuddy_row(row, variant) {
            continue;
        }
        if out.iter().any(|r: &WindowsProcessRow| r.pid == row.pid) {
            continue;
        }
        out.push(row.clone());
    }
    out
}

fn parse_windows_registry_path_lines(stdout: &str, variant: WbVariant) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Some(parsed) = parse_windows_display_icon(line) else {
            continue;
        };
        let name = image_name_from_path_str(&parsed);
        if is_self_image_name(name) {
            continue;
        }
        if !name.is_empty() && !is_workbuddy_image_name(name, variant) {
            continue;
        }
        let pb = PathBuf::from(parsed);
        if !out.iter().any(|e| e == &pb) {
            out.push(pb);
        }
    }
    out
}

/// 路径最后一段必须是本档位的 WorkBuddy 映像名（忽略 .exe）。
fn is_workbuddy_exe_file_name(path: &Path, variant: WbVariant) -> bool {
    let owned = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| image_name_from_path_str(&path.to_string_lossy()).to_string());
    is_workbuddy_image_name(&owned, variant)
}

fn is_existing_workbuddy_exe(path: &Path, variant: WbVariant) -> bool {
    path.is_file() && is_workbuddy_exe_file_name(path, variant)
}

/// 记住已存在的 exe；缓存已是同一路径则不重复写。
fn persist_workbuddy_exe(path: &Path, variant: WbVariant) {
    if !is_existing_workbuddy_exe(path, variant) {
        return;
    }
    if config::load_workbuddy_exe_cache(variant).as_deref() == Some(path) {
        return;
    }
    let _ = config::save_workbuddy_exe_cache(variant, path);
}

/// Windows：执行 PowerShell 并取 stdout。
pub(crate) fn ps_output(script: &str, timeout_secs: u64) -> Option<String> {
    let out = run_cmd_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        timeout_secs,
    )?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

/// 按映像名枚举进程，保留「查不了」与「没有进程」的区别。
///
/// `None` = tasklist 本身未启动或超时（无法判定），`Some(vec![])` = 确实没有命中。
/// 调用方需要先做一次便宜的「有没有在跑」判断、再决定要不要起 PowerShell 时用它：
/// 把失败当成「没有在跑」会让状态判断在 tasklist 抖动时误报。
pub(crate) fn windows_tasklist_image_rows_checked(image: &str) -> Option<Vec<WindowsProcessRow>> {
    let filter = format!("IMAGENAME eq {image}");
    let out = run_cmd_timeout("tasklist", &["/FI", &filter, "/FO", "CSV", "/NH"], 5)?;
    Some(parse_tasklist_csv(&String::from_utf8_lossy(&out.stdout)))
}

pub(crate) fn windows_tasklist_image_rows(image: &str) -> Vec<WindowsProcessRow> {
    windows_tasklist_image_rows_checked(image).unwrap_or_default()
}

/// 精确映像名收集本档位 WorkBuddy PID，排除本工具、自身 PID 与 crashpad。
fn windows_workbuddy_process_rows(variant: WbVariant) -> Vec<WindowsProcessRow> {
    let self_pid = std::process::id();
    let mut rows = Vec::new();
    for exe in windows_exe_names(variant) {
        rows.extend(windows_tasklist_image_rows(&exe));
    }
    filter_windows_workbuddy_rows(&rows, variant)
        .into_iter()
        .filter(|r| r.pid != self_pid)
        .collect()
}

/// 关停 Electron 应用时的优雅窗口（`taskkill /T` 等价 WM_CLOSE 之后等多久再 `/F`）。
///
/// 实测 WorkBuddy / CodeBuddy 这类客户端要么 1s 内正常退出，要么「关窗进托盘」根本不
/// 响应 WM_CLOSE；旧的 8s 前者纯属多等、后者是白等。3s 足够覆盖正常退出路径。
pub(crate) const WINDOWS_GRACEFUL_CLOSE_WINDOW: Duration = Duration::from_secs(3);

/// 一次 tasklist 取全量 PID 集合；`None` 表示本轮查询失败（无法判定）。
///
/// 不能用「按 PID 逐个查」：一次 `tasklist /FI "PID eq N"` 实测约 236ms，
/// Electron 应用常态是一二十个同映像名进程，一轮轮询就是数秒——这是切号
/// 「关闭 WorkBuddy / VS Code」阶段耗时的主要来源。
fn windows_running_pid_snapshot() -> Option<Vec<u32>> {
    let out = run_cmd_timeout("tasklist", &["/FO", "CSV", "/NH"], 5)?;
    Some(
        parse_tasklist_csv(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .map(|row| row.pid)
            .collect(),
    )
}

pub(crate) fn wait_windows_pids_gone(pids: &[u32], timeout: Duration) -> Vec<u32> {
    if pids.is_empty() {
        return Vec::new();
    }
    let deadline = Instant::now() + timeout;
    loop {
        let alive: Vec<u32> = match windows_running_pid_snapshot() {
            Some(running) => pids
                .iter()
                .copied()
                .filter(|pid| running.contains(pid))
                .collect(),
            // 查询失败/超时：无法判定就按「仍存活」保守等待，不提前收尾。
            None => pids.to_vec(),
        };
        if alive.is_empty() || Instant::now() >= deadline {
            return alive;
        }
        // 单轮固定开销 = 一次 tasklist（实测约 0.4s），轮询间隔不必再等 500ms。
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub(crate) fn existing_windows_drives() -> Vec<char> {
    ('A'..='Z')
        .filter(|c| Path::new(&format!(r"{c}:\")).exists())
        .collect()
}

/// 便宜的「本档位 WorkBuddy 是否在跑」预判。
///
/// `Some(false)` = 确认没有任何本档位进程；`Some(true)` = 有；
/// `None` = tasklist 查不了（不能当成「没在跑」）。
fn windows_workbuddy_running_hint(variant: WbVariant) -> Option<bool> {
    for exe in windows_exe_names(variant) {
        let rows = windows_tasklist_image_rows_checked(&exe)?;
        if !filter_windows_workbuddy_rows(&rows, variant).is_empty() {
            return Some(true);
        }
    }
    Some(false)
}

fn windows_running_workbuddy_exe(variant: WbVariant) -> Option<PathBuf> {
    // 没在跑就没人可问，直接跳过 PowerShell：每次新起 powershell.exe 冷启动
    // 0.5–1.5s，这条路径在切号「启动」阶段被同步等待。tasklist 自己失败（None）
    // 时仍走原探测，不把「查不了」当成「没在跑」。
    if windows_workbuddy_running_hint(variant) == Some(false) {
        return None;
    }

    let names = variant.windows_image_names().join(",");
    let script = format!(
        "Get-Process -Name {names} -ErrorAction SilentlyContinue | \
         ForEach-Object {{ $p = ''; try {{ $p = $_.Path }} catch {{}}; '{{0}}|{{1}}|{{2}}' -f $_.Id, $_.ProcessName, $p }}"
    );
    let stdout = ps_output(&script, 5)?;
    for row in filter_windows_workbuddy_rows(&parse_windows_process_rows(&stdout), variant) {
        if let Some(p) = row.exe_path {
            if is_existing_workbuddy_exe(&p, variant) {
                return Some(p);
            }
        }
    }
    None
}

/// 注册表探测脚本模板：`__APP_EXE_NAMES__` 替换为 `'X.exe','Y.exe'`，
/// `__DISPLAY_MATCH__` 替换为本档位映像名正则（Uninstall 项过滤）。
const WINDOWS_REGISTRY_PROBE_TEMPLATE: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$appNames = @(__APP_EXE_NAMES__)
$appHives = @(
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths'
)
foreach ($hive in $appHives) {
  foreach ($n in $appNames) {
    $key = Join-Path $hive $n
    $props = Get-ItemProperty -LiteralPath $key
    if ($props) {
      $def = $props.'(default)'
      if ($def) { $out += [string]$def }
      if ($props.Path) { $out += [string](Join-Path $props.Path $n) }
    }
  }
}
$unHives = @(
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($hive in $unHives) {
  Get-ChildItem -LiteralPath $hive | ForEach-Object {
    $dn = $_.GetValue('DisplayName')
    if (-not $dn) { return }
    $dnl = [string]$dn
    if ($dnl -match 'workbuddy-switch|wb-switch') { return }
    if ($dnl -notmatch '__DISPLAY_MATCH__') { return }
    $icon = $_.GetValue('DisplayIcon')
    if ($icon) { $out += [string]$icon }
    $loc = $_.GetValue('InstallLocation')
    if ($loc) {
      foreach ($e in @(__APP_EXE_NAMES__)) { $out += [string](Join-Path $loc $e) }
    }
  }
}
$out | ForEach-Object { $_ }
"#;

/// Uninstall 项的 DisplayName 匹配正则（按档位隔离）。
///
/// 实机注册表：国内版为 `WorkBuddy 5.12.3`，国际版为 `WorkBuddy AI 5.12.5`
///（带空格，且 InstallLocation 可能为空）。不能直接用进程映像名拼正则：
/// `WorkBuddy` 会误命中 `WorkBuddy AI ...`，而 `WorkBuddyAI` 匹配不到带空格的名字。
fn windows_uninstall_display_match(variant: WbVariant) -> &'static str {
    match variant {
        WbVariant::Cn => r"^WorkBuddy(?!\s*AI\b)(\s+.*)?$",
        WbVariant::Ai => r"^WorkBuddy\s*AI\b.*$",
    }
}

/// 注册表探测脚本（App Paths + Uninstall，含 WOW6432Node）。
/// 按档位替换映像名与 DisplayName 匹配模式，避免跨档位互相发现。
fn windows_registry_probe_script(variant: WbVariant) -> String {
    let quoted_exes: Vec<String> = windows_exe_names(variant)
        .iter()
        .map(|name| format!("'{name}'"))
        .collect();
    let app_names = quoted_exes.join(",");
    let display_match = windows_uninstall_display_match(variant);
    WINDOWS_REGISTRY_PROBE_TEMPLATE
        .replace("__APP_EXE_NAMES__", &app_names)
        .replace("__DISPLAY_MATCH__", display_match)
}

fn windows_registry_exe_candidates(variant: WbVariant) -> Vec<PathBuf> {
    let Some(stdout) = ps_output(&windows_registry_probe_script(variant), 8) else {
        return Vec::new();
    };
    parse_windows_registry_path_lines(&stdout, variant)
}

/// Windows：动态查找 WorkBuddy 可执行文件路径（启动用）。
///
/// 顺序：运行中进程 Path → 上次成功路径缓存 → 注册表 App Paths / Uninstall
/// （含 WOW6432Node、DisplayIcon）→ `<安装根>/versions/<最新版本>/<name>-app.exe`
/// → LOCALAPPDATA/Program Files 与各盘符常见目录。
/// 命中且文件存在则写入缓存；缓存指向丢失文件则丢弃。
/// 若命中项是 5.12.3+ 版本化布局里的 `-app.exe`，优先换成同安装根下的根启动器。
pub fn windows_workbuddy_exe_path(variant: WbVariant) -> Option<PathBuf> {
    if let Some(p) = windows_running_workbuddy_exe(variant) {
        let p = prefer_windows_launcher_for(&p, variant);
        persist_workbuddy_exe(&p, variant);
        return Some(p);
    }

    if let Some(cached) = config::load_workbuddy_exe_cache(variant) {
        if is_existing_workbuddy_exe(&cached, variant) {
            let preferred = prefer_windows_launcher_for(&cached, variant);
            if preferred != cached {
                persist_workbuddy_exe(&preferred, variant);
            }
            return Some(preferred);
        }
        config::clear_workbuddy_exe_cache(variant);
    }

    for p in windows_registry_exe_candidates(variant) {
        if is_existing_workbuddy_exe(&p, variant) {
            let p = prefer_windows_launcher_for(&p, variant);
            persist_workbuddy_exe(&p, variant);
            return Some(p);
        }
    }

    for p in windows_versioned_app_exe_candidates(variant) {
        if is_existing_workbuddy_exe(&p, variant) {
            let p = prefer_windows_launcher_for(&p, variant);
            persist_workbuddy_exe(&p, variant);
            return Some(p);
        }
    }

    let local = std::env::var("LOCALAPPDATA").ok();
    let pf = std::env::var("PROGRAMFILES").ok();
    let pf86 = std::env::var("PROGRAMFILES(X86)").ok();
    let user = std::env::var("USERNAME").ok();
    let drives = existing_windows_drives();
    let candidates = windows_fallback_exe_candidates(
        local.as_deref(),
        pf.as_deref(),
        pf86.as_deref(),
        user.as_deref(),
        &drives,
        variant,
    );
    for p in candidates {
        if is_existing_workbuddy_exe(&p, variant) {
            let p = prefer_windows_launcher_for(&p, variant);
            persist_workbuddy_exe(&p, variant);
            return Some(p);
        }
    }
    None
}

/// Windows 默认安装路径（探测全失败时的回落，供启动失败文案写出尝试路径）。
pub fn windows_default_app_path(variant: WbVariant) -> PathBuf {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let dir = variant.windows_install_dir_names()[0];
    let exe = variant.windows_launcher_exe_name();
    windows_path(&[&local, "Programs", dir, &exe])
}

/// WorkBuddy 是否在运行（按档位判定，两档位互不命中）。
pub fn is_workbuddy_running(variant: WbVariant) -> bool {
    !windows_workbuddy_process_rows(variant).is_empty()
}

/// 轮询等待 WorkBuddy 进程全部退出，返回是否已退出。对照 `_wait_process_gone`。
pub fn wait_process_gone(variant: WbVariant, timeout_secs: f64) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
    while Instant::now() < deadline {
        if !is_workbuddy_running(variant) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    !is_workbuddy_running(variant)
}

/// 关闭 WorkBuddy：优雅退出 → 超时后强杀 → 确认进程消失。对照 `close_workbuddy`。
pub fn close_workbuddy(variant: WbVariant, timeout_secs: i64) -> Result<(), String> {
    close_workbuddy_windows(variant, timeout_secs)
}

/// 先对目标 PID `taskkill /PID /T`（无 /F），超时再 `/F`；按 PID 等待，不按名称子串。
fn close_workbuddy_windows(variant: WbVariant, timeout_secs: i64) -> Result<(), String> {
    let rows = windows_workbuddy_process_rows(variant);
    if rows.is_empty() {
        return Ok(());
    }
    let pids: Vec<u32> = rows.iter().map(|r| r.pid).collect();
    for pid in &pids {
        let pid_s = pid.to_string();
        let _ = run_cmd_timeout("taskkill", &["/PID", &pid_s, "/T"], 10);
    }

    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
    let graceful_budget = WINDOWS_GRACEFUL_CLOSE_WINDOW.min(timeout);
    let remaining = wait_windows_pids_gone(&pids, graceful_budget);
    if remaining.is_empty() {
        return Ok(());
    }

    for pid in &remaining {
        let pid_s = pid.to_string();
        let _ = run_cmd_timeout("taskkill", &["/PID", &pid_s, "/T", "/F"], 10);
    }
    let rest = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_secs(1));
    let leftover = wait_windows_pids_gone(&remaining, rest);
    if leftover.is_empty() {
        return Ok(());
    }
    Err("WorkBuddy 进程无法关闭，请手动结束 WorkBuddy/CodeBuddy 进程".to_string())
}

/// 启动 WorkBuddy。失败返回可读错误。对照 `launch_workbuddy`。
pub fn launch_workbuddy(variant: WbVariant, progress: Option<&dyn Fn(&str)>) -> Result<(), String> {
    let _ = progress;
    let app = auth_file::workbuddy_app_path(variant);
    let default_exe = windows_exe_names(variant)[0].clone();
    let exe = if app
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        app.clone()
    } else {
        app.join(default_exe)
    };
    if !exe.exists() {
        return Err(format!(
            "未找到 WorkBuddy 程序（尝试路径: {}）。请在 Windows 上打开 WorkBuddy 后重试。",
            exe.display()
        ));
    }
    persist_workbuddy_exe(&exe, variant);
    cmd_builder(&exe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动 WorkBuddy 失败: {e}（路径: {}）", exe.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_image_names_are_detected() {
        assert!(is_self_image_name("workbuddy-switch"));
        assert!(is_self_image_name("workbuddy-switch.exe"));
        assert!(is_self_image_name("WB-SWITCH.EXE"));
        assert!(is_self_image_name("wb-switch"));
        assert!(is_self_image_name(r"C:\apps\workbuddy-switch.exe"));
        assert!(!is_self_image_name("WorkBuddy.exe"));
        assert!(!is_self_image_name("WorkBuddy"));
        assert!(!is_self_image_name("CodeBuddy.exe"));
    }

    #[test]
    fn workbuddy_image_name_is_exact_not_substring() {
        assert!(is_workbuddy_image_name("WorkBuddy.exe", WbVariant::Cn));
        assert!(is_workbuddy_image_name("workbuddy", WbVariant::Cn));
        assert!(!is_workbuddy_image_name("CodeBuddy.exe", WbVariant::Cn));
        assert!(!is_workbuddy_image_name("CODEBUDDY", WbVariant::Cn));
        assert!(!is_workbuddy_image_name(
            "workbuddy-switch.exe",
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_image_name("wb-switch", WbVariant::Cn));
        assert!(!is_workbuddy_image_name(
            "WorkBuddy Helper.exe",
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_image_name("MyWorkBuddy.exe", WbVariant::Cn));
        // 5.12.3+/5.13 的版本化主进程名与启动器同属本档位；附属进程不得误命中。
        assert!(is_workbuddy_image_name("WorkBuddy-app.exe", WbVariant::Cn));
        assert!(is_workbuddy_image_name("workbuddy-app", WbVariant::Cn));
        assert!(is_workbuddy_image_name(
            "WorkBuddyAI-app.exe",
            WbVariant::Ai
        ));
        assert!(is_workbuddy_image_name("workbuddyai-app", WbVariant::Ai));
        assert!(!is_workbuddy_image_name(
            "WorkBuddyUpdateService.exe",
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_image_name(
            "WorkBuddyShareTarget.exe",
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_image_name(
            "WorkBuddyAIUpdateService.exe",
            WbVariant::Ai
        ));
        assert!(is_workbuddy_exe_file_name(
            Path::new("WorkBuddy.exe"),
            WbVariant::Cn
        ));
        assert!(is_workbuddy_exe_file_name(
            Path::new(r"D:\Program Files (x86)\WorkBuddy\versions\5.13.1\WorkBuddy-app.exe"),
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_exe_file_name(
            Path::new(r"D:\Program Files\WorkBuddyAI\versions\5.12.5\WorkBuddyAI-app.exe"),
            WbVariant::Cn
        ));
        assert!(is_workbuddy_exe_file_name(
            Path::new(r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe"),
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_exe_file_name(
            Path::new("workbuddy-switch.exe"),
            WbVariant::Cn
        ));
        assert!(!is_workbuddy_exe_file_name(
            Path::new("Uninstall.exe"),
            WbVariant::Cn
        ));
    }

    /// 两档位映像名必须互斥：跨档位命中会误杀另一版客户端。
    #[test]
    fn variant_image_names_never_cross_match() {
        assert!(is_workbuddy_image_name("WorkBuddyAI.exe", WbVariant::Ai));
        assert!(is_workbuddy_image_name("workbuddyai", WbVariant::Ai));
        assert!(
            !is_workbuddy_image_name("WorkBuddy.exe", WbVariant::Ai),
            "国内版主程序不得命中国际版判定"
        );
        assert!(!is_workbuddy_image_name("CodeBuddy.exe", WbVariant::Ai));

        assert!(
            !is_workbuddy_image_name("WorkBuddyAI.exe", WbVariant::Cn),
            "国际版主程序不得命中国内版判定"
        );
        assert!(
            !is_workbuddy_image_name("WorkBuddyAI-app.exe", WbVariant::Cn),
            "国际版版本化主进程不得命中国内版判定"
        );
        assert!(
            !is_workbuddy_image_name("WorkBuddy-app.exe", WbVariant::Ai),
            "国内版版本化主进程不得命中国际版判定"
        );
        assert!(!is_workbuddy_image_name("workbuddyai", WbVariant::Cn));

        for variant in WbVariant::ALL {
            for name in [
                "workbuddy-switch.exe",
                "wb-switch",
                "WB-SWITCH.EXE",
                "WorkBuddySwitch.exe",
            ] {
                assert!(
                    !is_workbuddy_image_name(name, variant),
                    "{name} 不得命中 {variant:?}"
                );
            }
        }

        assert_eq!(
            windows_exe_names(WbVariant::Ai),
            vec![
                "WorkBuddyAI.exe".to_string(),
                "WorkBuddyAI-app.exe".to_string()
            ]
        );
        assert_eq!(
            windows_exe_names(WbVariant::Cn),
            vec!["WorkBuddy.exe".to_string(), "WorkBuddy-app.exe".to_string()]
        );
    }

    #[test]
    fn ai_process_rows_do_not_swallow_cn_processes() {
        let stdout = "\
1001|WorkBuddyAI|D:\\Users\\Zhou\\AppData\\Local\\Programs\\WorkBuddyAI\\WorkBuddyAI.exe
1002|WorkBuddy|D:\\Users\\Zhou\\AppData\\Local\\Programs\\WorkBuddy\\WorkBuddy.exe
1003|workbuddy-switch|C:\\apps\\workbuddy-switch.exe
1004|WorkBuddyAI-app|D:\\Program Files\\WorkBuddyAI\\versions\\5.12.5\\WorkBuddyAI-app.exe
1005|WorkBuddy-app|D:\\Program Files (x86)\\WorkBuddy\\versions\\5.13.1\\WorkBuddy-app.exe
1006|WorkBuddyUpdateService|D:\\Program Files (x86)\\WorkBuddy\\WorkBuddyUpdateService.exe
";
        let rows = parse_windows_process_rows(stdout);
        let ai: Vec<u32> = filter_windows_workbuddy_rows(&rows, WbVariant::Ai)
            .iter()
            .map(|r| r.pid)
            .collect();
        let cn: Vec<u32> = filter_windows_workbuddy_rows(&rows, WbVariant::Cn)
            .iter()
            .map(|r| r.pid)
            .collect();
        assert_eq!(ai, vec![1001, 1004]);
        assert_eq!(cn, vec![1002, 1005]);
    }

    #[test]
    fn registry_probe_script_is_variant_scoped() {
        let ai = windows_registry_probe_script(WbVariant::Ai);
        assert!(ai.contains("@('WorkBuddyAI.exe','WorkBuddyAI-app.exe')"));
        assert!(ai.contains(r"-notmatch '^WorkBuddy\s*AI\b.*$'"));
        assert!(ai.contains("workbuddy-switch|wb-switch"), "自排除保留");

        let cn = windows_registry_probe_script(WbVariant::Cn);
        assert!(cn.contains("@('WorkBuddy.exe','WorkBuddy-app.exe')"));
        assert!(cn.contains(r"-notmatch '^WorkBuddy(?!\s*AI\b)(\s+.*)?$'"));
        assert!(!cn.contains("CodeBuddy.exe"));
    }

    #[test]
    fn parse_display_icon_strips_quotes_and_index() {
        assert_eq!(
            parse_windows_display_icon(
                r#""D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe,0""#
            ),
            Some(r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe".to_string())
        );
        assert_eq!(
            parse_windows_display_icon(
                r#""D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe",0"#
            ),
            Some(r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe".to_string())
        );
        assert_eq!(
            parse_windows_display_icon(r"C:\Program Files\WorkBuddy\WorkBuddy.exe"),
            Some(r"C:\Program Files\WorkBuddy\WorkBuddy.exe".to_string())
        );
        assert_eq!(parse_windows_display_icon("  "), None);
    }

    #[test]
    fn fallback_candidates_include_d_drive_for_zhou() {
        let cands = windows_fallback_exe_candidates(
            Some(r"C:\Users\Zhou\AppData\Local"),
            Some(r"C:\Program Files"),
            Some(r"C:\Program Files (x86)"),
            Some("Zhou"),
            &['C', 'D'],
            WbVariant::Cn,
        );
        let want = r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe";
        assert!(
            cands.iter().any(|p| p.to_string_lossy() == want),
            "missing {want} in {cands:?}"
        );
        let d_pf = r"D:\Program Files\WorkBuddy\WorkBuddy.exe";
        assert!(
            cands.iter().any(|p| p.to_string_lossy() == d_pf),
            "missing {d_pf} in {cands:?}"
        );
        let local_default = r"C:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe";
        assert!(
            cands.iter().any(|p| p.to_string_lossy() == local_default),
            "missing {local_default} in {cands:?}"
        );
        // 安装目录名不能被进程映像名污染（不存在 `Programs\WorkBuddy-app\` 这种目录）。
        assert!(
            cands
                .iter()
                .all(|p| !p.to_string_lossy().contains("Programs\\WorkBuddy-app\\")),
            "安装目录误用了 -app 映像名: {cands:?}"
        );
    }

    /// 5.12.3+ 版本化布局：`versions\<版本>\<name>-app.exe` 的启动回落应指向根启动器。
    #[test]
    fn versioned_app_exe_maps_back_to_root_launcher() {
        assert_eq!(
            windows_launcher_candidate_for(
                r"D:\Program Files (x86)\WorkBuddy\versions\5.13.1\WorkBuddy-app.exe",
                WbVariant::Cn
            ),
            Some(r"D:\Program Files (x86)\WorkBuddy\WorkBuddy.exe".to_string())
        );
        assert_eq!(
            windows_launcher_candidate_for(
                r"D:\Program Files\WorkBuddyAI\versions\5.12.5\WorkBuddyAI-app.exe",
                WbVariant::Ai
            ),
            Some(r"D:\Program Files\WorkBuddyAI\WorkBuddyAI.exe".to_string())
        );
        // 跨档位 / 非版本化路径 / 非 -app 文件都不改写。
        assert_eq!(
            windows_launcher_candidate_for(
                r"D:\Program Files\WorkBuddyAI\versions\5.12.5\WorkBuddyAI-app.exe",
                WbVariant::Cn
            ),
            None
        );
        assert_eq!(
            windows_launcher_candidate_for(
                r"D:\Program Files (x86)\WorkBuddy\WorkBuddy.exe",
                WbVariant::Cn
            ),
            None
        );
        assert_eq!(
            windows_launcher_candidate_for(
                r"D:\Program Files (x86)\WorkBuddy\versions\5.13.1\WorkBuddy.exe",
                WbVariant::Cn
            ),
            None
        );
        assert_eq!(
            windows_launcher_candidate_for("WorkBuddy-app.exe", WbVariant::Cn),
            None
        );
    }

    #[test]
    fn ai_fallback_candidates_stay_within_variant() {
        let cands = windows_fallback_exe_candidates(
            Some(r"C:\Users\Zhou\AppData\Local"),
            None,
            None,
            Some("Zhou"),
            &['D'],
            WbVariant::Ai,
        );
        let s: Vec<String> = cands
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert!(
            s.contains(
                &r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddyAI\WorkBuddyAI.exe".to_string()
            ),
            "missing AI candidate in {s:?}"
        );
        assert!(
            s.iter().all(|p| !p.contains("WorkBuddy.exe")),
            "国际版候选不得出现国内版程序名: {s:?}"
        );
    }

    #[test]
    fn process_rows_drop_self_and_crashpad() {
        let stdout = "\
1001|workbuddy-switch|C:\\apps\\workbuddy-switch.exe
1002|wb-switch|
1003|WorkBuddy|D:\\Users\\Zhou\\AppData\\Local\\Programs\\WorkBuddy\\WorkBuddy.exe
1004|crashpad_handler|C:\\x\\crashpad_handler.exe
1005|CodeBuddy|
1006|WorkBuddy Helper|
";
        let kept =
            filter_windows_workbuddy_rows(&parse_windows_process_rows(stdout), WbVariant::Cn);
        let pids: Vec<u32> = kept.iter().map(|r| r.pid).collect();
        assert_eq!(pids, vec![1003]);
    }

    #[test]
    fn only_switcher_process_is_not_workbuddy_running() {
        let stdout = "4400|workbuddy-switch.exe|C:\\Users\\Zhou\\AppData\\Local\\Programs\\wb-switch\\workbuddy-switch.exe\n";
        let kept =
            filter_windows_workbuddy_rows(&parse_windows_process_rows(stdout), WbVariant::Cn);
        assert!(kept.is_empty());
        assert!(
            filter_windows_workbuddy_rows(&parse_windows_process_rows(stdout), WbVariant::Ai)
                .is_empty()
        );

        let csv = "\
\"workbuddy-switch.exe\",\"4400\",\"Console\",\"1\",\"10,000 K\"
\"wb-switch.exe\",\"4401\",\"Console\",\"1\",\"8,000 K\"
";
        let kept = filter_windows_workbuddy_rows(&parse_tasklist_csv(csv), WbVariant::Cn);
        assert!(kept.is_empty());
    }

    /// 存活判定改成「每轮一次全量 tasklist」后仍需满足两条：
    /// 仍存活的 PID 报 alive（不能提前收尾），已退出的 PID 收敛为空。
    #[test]
    fn wait_windows_pids_gone_distinguishes_alive_and_exited() {
        let me = std::process::id();
        assert_eq!(
            wait_windows_pids_gone(&[me], Duration::from_millis(300)),
            vec![me],
            "自身进程必须被判为仍存活"
        );

        let mut child = cmd_builder("cmd")
            .args(["/C", "exit", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动 cmd 失败");
        let pid = child.id();
        let _ = child.wait();
        assert!(
            wait_windows_pids_gone(&[pid], Duration::from_secs(3)).is_empty(),
            "已退出并被回收的 PID 必须收敛为空"
        );
    }

    #[test]
    fn tasklist_csv_keeps_exact_workbuddy_image() {
        let csv = "\
\"WorkBuddy.exe\",\"1234\",\"Console\",\"1\",\"50,123 K\"
\"workbuddy-switch.exe\",\"4400\",\"Console\",\"1\",\"10,000 K\"
INFO: No tasks are running which match the specified criteria.
";
        let kept = filter_windows_workbuddy_rows(&parse_tasklist_csv(csv), WbVariant::Cn);
        assert_eq!(kept.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![1234]);
    }

    #[test]
    fn registry_lines_parse_display_icon_and_skip_self() {
        let stdout = r#"
"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe,0"
C:\Users\Zhou\AppData\Local\Programs\workbuddy-switch\workbuddy-switch.exe
D:\Program Files\WorkBuddy\Uninstall.exe
D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe
"#;
        let paths = parse_windows_registry_path_lines(stdout, WbVariant::Cn);
        let s: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            s,
            vec![r"D:\Users\Zhou\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe".to_string(),]
        );
        assert!(parse_windows_registry_path_lines(stdout, WbVariant::Ai).is_empty());
    }

    // ------------------------------------------------------------------
    // Windows 注册表探测：合成 HKCU 项（windows-latest 真机取证）
    //
    // 本机是 macOS，注册表 + PowerShell 这条链路只能在 Windows 上运行验证。
    // 只调用候选层 `windows_registry_exe_candidates`，不碰
    // `windows_workbuddy_exe_path`（后者会写 ~/.wb-switch 缓存、污染开发机）。
    // Uninstall 子键带 pid，写入前先删同名键。App Paths 必须用真实 exe 名
    // （探测脚本按这个名字查找），不是 pid 键；覆盖前先读出原默认值，清理时写回。
    // 夹具 Drop 无条件清理（断言 panic 也会执行）。
    // ------------------------------------------------------------------

    const TEST_UNINSTALL_ROOT: &str = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const TEST_APP_PATHS_ROOT: &str = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

    /// 本组用例每个都要多次启动 PowerShell/reg.exe；CI（windows-latest）上并发
    /// 启动会互相挤占，曾出现 8s/15s 超时的假失败（同代码重跑即过）。与
    /// cli_auth_sync_e2e 的 ENV_LOCK 同一思路：组内用例串行执行。
    static REGISTRY_PROBE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 执行 reg.exe（best-effort，清理路径用：失败不 panic）。
    fn reg_try(args: &[&str]) {
        let _ = run_cmd_timeout("reg.exe", args, 15);
    }

    /// 执行 reg.exe 并断言成功（写入路径用）。
    fn reg_run(args: &[&str]) {
        let out = run_cmd_timeout("reg.exe", args, 15).expect("reg.exe 未能启动或超时");
        assert!(
            out.status.success(),
            "reg {args:?} 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    fn app_paths_key(exe_name: &str) -> String {
        format!(r"{TEST_APP_PATHS_ROOT}\{exe_name}")
    }

    /// 读取 App Paths 默认值，供清理时恢复。
    ///
    /// 键不存在或默认值为空 → `None`（后续可以新建）。
    /// powershell 没启动或超时则 panic：不能把读取失败当成「没有原值」再删键。
    fn read_app_paths_default(exe_name: &str) -> Option<String> {
        let script = format!(
            "$ErrorActionPreference = 'SilentlyContinue'; \
             $p = Get-ItemProperty -LiteralPath 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe_name}'; \
             if ($null -eq $p) {{ 'MISSING' }} \
             elseif ($null -eq $p.'(default)' -or [string]$p.'(default)' -eq '') {{ 'NODEFAULT' }} \
             else {{ 'VALUE:' + [string]$p.'(default)' }}"
        );
        let out = ps_output(&script, 60)
            .expect("读取 App Paths 原默认值失败（powershell 60s 未返回），中止以避免误删现有键");
        let value = out.trim();
        if value == "MISSING" || value == "NODEFAULT" {
            return None;
        }
        let Some(raw) = value.strip_prefix("VALUE:") else {
            panic!("读取 App Paths 原默认值得到无法识别的输出，中止以避免误删现有键: {value:?}");
        };
        if raw.is_empty() {
            None
        } else {
            Some(raw.to_string())
        }
    }

    /// 测试专用注册表探测：与生产同链路，但超时放宽到 60s 并在超时时显式失败。
    ///
    /// 生产侧 8s 是给真实用户的等待兜底，不因 CI 放宽；测试侧把「超时」与
    /// 「探测为空」区分开，避免把环境抖动误报成功能回归（曾出现候选=[] 的假失败）。
    fn probe_candidates_for_test(variant: WbVariant) -> Vec<PathBuf> {
        let Some(stdout) = ps_output(&windows_registry_probe_script(variant), 60) else {
            panic!("注册表探测 PowerShell 60s 未返回，无法判定功能是否正常");
        };
        parse_windows_registry_path_lines(&stdout, variant)
    }

    /// 合成注册表项 + 临时目录的 RAII 夹具：Drop 时无条件清理。
    struct RegistryProbeFixture {
        /// 合成目录（temp_dir 下的自定义子目录，不在任何扫描白名单内）。
        dir: PathBuf,
        /// 清理时整键删除的键（Uninstall 合成项）。
        keys: Vec<String>,
        /// 清理时恢复原默认值的 App Paths 键：(exe 名, 原默认值)。
        app_paths: Vec<(String, Option<String>)>,
        cleaned: bool,
    }

    impl RegistryProbeFixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wb-switch-registry-probe-{tag}-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("创建合成目录失败");
            Self {
                dir,
                keys: Vec::new(),
                app_paths: Vec::new(),
                cleaned: false,
            }
        }

        fn subdir(&self, name: &str) -> PathBuf {
            let d = self.dir.join(name);
            std::fs::create_dir_all(&d).expect("创建合成子目录失败");
            d
        }

        /// 在合成目录下放一个空 exe。
        fn stub_exe(&self, dir: &Path, file_name: &str) -> PathBuf {
            let p = dir.join(file_name);
            std::fs::write(&p, b"").expect("创建合成 exe 失败");
            p
        }

        /// 写 Uninstall 合成项（先登记后写入：写入中途失败也会被清理）。
        fn write_uninstall(&mut self, key: &str, display_name: &str, display_icon: &str) {
            self.keys.push(key.to_string());
            reg_try(&["delete", key, "/f"]); // 重复运行时先清同名键
            reg_run(&[
                "add",
                key,
                "/v",
                "DisplayName",
                "/t",
                "REG_SZ",
                "/d",
                display_name,
                "/f",
            ]);
            reg_run(&[
                "add",
                key,
                "/v",
                "DisplayIcon",
                "/t",
                "REG_SZ",
                "/d",
                display_icon,
                "/f",
            ]);
        }

        /// 写 App Paths 合成项（默认值 = exe 路径）；原默认值登记待恢复。
        fn write_app_paths(&mut self, exe_name: &str, target: &str) {
            let prev = read_app_paths_default(exe_name);
            self.app_paths.push((exe_name.to_string(), prev));
            let key = app_paths_key(exe_name);
            reg_try(&["delete", key.as_str(), "/f"]); // 重复运行时先清同名键
            reg_run(&[
                "add",
                key.as_str(),
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                target,
                "/f",
            ]);
        }

        fn cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            for key in &self.keys {
                reg_try(&["delete", key.as_str(), "/f"]);
            }
            // 开发机可能真装了 WorkBuddy：App Paths 键不能一删了之，恢复原默认值。
            // 已知限制：只恢复默认值，原键若还带 `Path` 等值会被一并丢弃（CI 无真实安装，
            // 不受影响；开发机影响面为 App Paths 的按名解析，主程序仍可由默认值启动）。
            for (exe_name, prev) in &self.app_paths {
                let key = app_paths_key(exe_name);
                reg_try(&["delete", key.as_str(), "/f"]);
                if let Some(value) = prev {
                    reg_try(&[
                        "add",
                        key.as_str(),
                        "/ve",
                        "/t",
                        "REG_SZ",
                        "/d",
                        value.as_str(),
                        "/f",
                    ]);
                }
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }

        /// 显式清理后重新探测：合成路径必须彻底消失（清理有效性的自检）。
        fn cleanup_and_verify(&mut self, variants: &[WbVariant]) {
            self.cleanup();
            for variant in variants {
                let after = probe_candidates_for_test(*variant);
                assert!(
                    !after.iter().any(|p| p.starts_with(&self.dir)),
                    "清理后仍能探测到合成路径（{variant:?}）: {after:?}"
                );
            }
        }
    }

    impl Drop for RegistryProbeFixture {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// Uninstall 分支：DisplayName 命中档位匹配、DisplayIcon 指向自定义目录 exe
    /// （带 `,0` 图标索引形态）。
    #[test]
    fn windows_registry_probe_resolves_custom_dir_uninstall_entry() {
        let _guard = REGISTRY_PROBE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut fx = RegistryProbeFixture::new("uninstall");
        let exe = fx.stub_exe(&fx.dir, "WorkBuddy.exe");
        let key = format!(
            r"{TEST_UNINSTALL_ROOT}\wb-switch-probe-uninstall-{}",
            std::process::id()
        );
        fx.write_uninstall(&key, "WorkBuddy", &format!("\"{}\",0", exe.display()));

        let cands = probe_candidates_for_test(WbVariant::Cn);
        assert!(
            cands.iter().any(|p| p == &exe),
            "Uninstall DisplayIcon 未解析出自定义目录 exe（期望 {}）: 候选={cands:?}",
            exe.display()
        );

        fx.cleanup_and_verify(&[WbVariant::Cn]);
    }

    /// App Paths 分支：默认值指向自定义目录 exe。
    #[test]
    fn windows_registry_probe_resolves_custom_dir_app_paths_entry() {
        let _guard = REGISTRY_PROBE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut fx = RegistryProbeFixture::new("app-paths");
        let exe = fx.stub_exe(&fx.dir, "WorkBuddy.exe");
        fx.write_app_paths("WorkBuddy.exe", &exe.to_string_lossy());

        let cands = probe_candidates_for_test(WbVariant::Cn);
        assert!(
            cands.iter().any(|p| p == &exe),
            "App Paths 默认值未解析出自定义目录 exe（期望 {}）: 候选={cands:?}",
            exe.display()
        );

        fx.cleanup_and_verify(&[WbVariant::Cn]);
    }

    /// 档位隔离：CN/AI 合成项并存时互不串档。
    #[test]
    fn windows_registry_probe_isolates_variants() {
        let _guard = REGISTRY_PROBE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut fx = RegistryProbeFixture::new("variants");
        let cn_dir = fx.subdir("cn");
        let ai_dir = fx.subdir("ai");
        let cn_exe = fx.stub_exe(&cn_dir, "WorkBuddy.exe");
        let ai_exe = fx.stub_exe(&ai_dir, "WorkBuddyAI.exe");

        let pid = std::process::id();
        fx.write_uninstall(
            &format!(r"{TEST_UNINSTALL_ROOT}\wb-switch-probe-cn-{pid}"),
            "WorkBuddy",
            &format!("\"{}\",0", cn_exe.display()),
        );
        fx.write_uninstall(
            &format!(r"{TEST_UNINSTALL_ROOT}\wb-switch-probe-ai-{pid}"),
            "WorkBuddyAI",
            &format!("\"{}\",0", ai_exe.display()),
        );
        fx.write_app_paths("WorkBuddyAI.exe", &ai_exe.to_string_lossy());

        let cn = probe_candidates_for_test(WbVariant::Cn);
        assert!(
            cn.iter().any(|p| p == &cn_exe),
            "CN 未解析出自定义目录 exe: 候选={cn:?}"
        );
        assert!(
            !cn.iter().any(|p| p.starts_with(&ai_dir)),
            "CN 档位串到国际版合成目录: 候选={cn:?}"
        );

        let ai = probe_candidates_for_test(WbVariant::Ai);
        assert!(
            ai.iter().any(|p| p == &ai_exe),
            "AI 未解析出自定义目录 exe: 候选={ai:?}"
        );
        assert!(
            !ai.iter().any(|p| p.starts_with(&cn_dir)),
            "AI 档位串到国内版合成目录: 候选={ai:?}"
        );

        fx.cleanup_and_verify(&WbVariant::ALL);
    }

    /// 自排除：指向 workbuddy-switch.exe 的条目不得被命中。
    #[test]
    fn windows_registry_probe_excludes_self_entries() {
        let _guard = REGISTRY_PROBE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut fx = RegistryProbeFixture::new("self");
        let self_exe = fx.stub_exe(&fx.dir, "workbuddy-switch.exe");
        let real_exe = fx.stub_exe(&fx.dir, "WorkBuddy.exe");

        let pid = std::process::id();
        // DisplayName 故意写成档位名：确保条目被探测脚本输出，由解析层的自排除拦截。
        fx.write_uninstall(
            &format!(r"{TEST_UNINSTALL_ROOT}\wb-switch-probe-self-{pid}"),
            "WorkBuddy",
            &self_exe.to_string_lossy(),
        );
        fx.write_uninstall(
            &format!(r"{TEST_UNINSTALL_ROOT}\wb-switch-probe-real-{pid}"),
            "WorkBuddy",
            &real_exe.to_string_lossy(),
        );

        let cn = probe_candidates_for_test(WbVariant::Cn);
        assert!(
            cn.iter().any(|p| p == &real_exe),
            "对照组条目未被命中，无法证明探测链路工作: 候选={cn:?}"
        );
        assert!(
            !cn.iter().any(|p| p == &self_exe),
            "自排除失效，命中 workbuddy-switch.exe: 候选={cn:?}"
        );

        fx.cleanup_and_verify(&[WbVariant::Cn]);
    }
}
