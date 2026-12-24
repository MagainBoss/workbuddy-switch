//! WorkBuddy 会话完整包：工作区归属、会话附属文件、会话级旁路状态与辅助表。
//!
//! WorkBuddy 的一个会话不止 `sessions` 一行与 `{cid}.jsonl`：
//! - `projects/<workspace>/<cid>.file-rollback.ndjson` 与 `<cid>/`（tool-results / subagents）
//! - `workspace/sessions/<cid>/`（文件回滚快照）、`file-history/<cid>/`
//! - `changes-index/<cid>.json`、`changes-detail/<cid>/`、`artifact-index/<cid>.json`
//! - `file-tree-manifests/<cid>.json`、`user-display/<cid>.json`
//! - `spaces` / `space_folders`（按账号隔离的工作区）与 `sessions.space_id`
//! - `session_usage` / `session_turn_interruptions` / `session_model_switch_events`
//!
//! 本模块只负责「完整包的读写与工作区绑定」；备份生命周期与阶段推进由
//! `session.rs` 统一编排。

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::modules::config::now_ms;
use crate::modules::session::{column_exists, table_exists, SessionPaths};
use crate::modules::session_backup;
use crate::modules::session_link::full_digest_of;

// ---------------------------------------------------------------------------
// 正文内嵌路径改写
// ---------------------------------------------------------------------------

/// 把路径转为 JSON 字符串内部形态（去掉首尾引号）。
fn json_escape_path(text: &str) -> String {
    serde_json::to_string(text)
        .unwrap_or_else(|_| format!("\"{text}\""))
        .trim_matches('"')
        .to_string()
}

/// 路径在 JSONL 文本里可能出现 4 种形态：
/// - 原始单反斜杠经 JSON 转义（每级 2 个 `\`）
/// - WorkBuddy 实际写出的双反斜杠再经 JSON 转义（每级 4 个 `\`）
/// - 正斜杠单写 / 双写。
fn path_variants(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy();
    let mut single = String::with_capacity(raw.len());
    let mut last_sep = false;
    for ch in raw.chars() {
        if ch == '/' || ch == '\\' {
            if !last_sep {
                single.push('\\');
                last_sep = true;
            }
        } else {
            single.push(ch);
            last_sep = false;
        }
    }
    while single.ends_with('\\') && single.len() > 1 {
        single.pop();
    }
    let forward = single.replace('\\', "/");
    let double_bs = single.replace('\\', "\\\\");
    let double_fwd = forward.replace('/', "//");
    let mut variants = vec![
        json_escape_path(&double_bs),
        json_escape_path(&single),
        double_fwd,
        forward,
    ];
    variants.sort_by(|a, b| b.len().cmp(&a.len()));
    variants
}

/// ASCII 大小写不敏感替换（Windows 路径大小写可能不同）。
fn replace_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.is_empty() {
        return haystack.to_string();
    }
    let hay = haystack.as_bytes();
    let nd = needle.as_bytes();
    if nd.len() > hay.len() {
        return haystack.to_string();
    }
    let hay_lower: Vec<u8> = hay.iter().map(|b| b.to_ascii_lowercase()).collect();
    let nd_lower: Vec<u8> = nd.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0usize;
    let mut index = 0usize;
    let mut matched = false;
    while index + nd.len() <= hay.len() {
        if hay_lower[index..index + nd.len()] == nd_lower[..] {
            out.push_str(&haystack[last..index]);
            out.push_str(replacement);
            index += nd.len();
            last = index;
            matched = true;
        } else {
            index += 1;
        }
    }
    if !matched {
        return haystack.to_string();
    }
    out.push_str(&haystack[last..]);
    out
}

fn replace_path_pair(text: &str, source: &Path, target: &Path) -> String {
    let source_variants = path_variants(source);
    let target_variants = path_variants(target);
    let mut out = text.to_string();
    let count = source_variants.len().min(target_variants.len());
    // variants 已按长度降序：先替换长形态（4 个反斜杠）避免被短形态截断。
    for index in 0..count {
        out = replace_ci(&out, &source_variants[index], &target_variants[index]);
    }
    out
}

/// 改写正文或附属文本中的会话 id 与绝对路径：
/// - 会话目录 `<...>/projects/<dir>/<source_cid>` → `<...>/projects/<target_dir>/<target_cid>`
/// - 项目目录前缀跨档时同步改写
/// - 其余位置出现的 source_cid（消息引用、团队名等）统一替换为 target_cid。
pub(crate) fn rewrite_session_text(
    text: &str,
    source_body: &Path,
    source_cid: &str,
    target_body: &Path,
    target_cid: &str,
) -> String {
    let source_dir = source_body
        .parent()
        .map(|parent| parent.join(source_cid))
        .unwrap_or_else(|| PathBuf::from(source_cid));
    let target_dir = target_body
        .parent()
        .map(|parent| parent.join(target_cid))
        .unwrap_or_else(|| PathBuf::from(target_cid));
    let mut out = replace_path_pair(text, &source_dir, &target_dir);
    if let (Some(source_project), Some(target_project)) =
        (source_body.parent(), target_body.parent())
    {
        out = replace_path_pair(&out, source_project, target_project);
    }
    if source_cid != target_cid {
        out = out.replace(source_cid, target_cid);
    }
    out
}

// ---------------------------------------------------------------------------
// 会话级旁路文件（完整包）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleKind {
    SessionDir,
    RollbackFile,
    WorkspaceSession,
    FileHistory,
    ChangesIndex,
    ChangesDetail,
    ArtifactIndex,
    FileTreeManifest,
    UserDisplay,
}

pub(crate) const BUNDLE_KINDS: [BundleKind; 9] = [
    BundleKind::SessionDir,
    BundleKind::RollbackFile,
    BundleKind::WorkspaceSession,
    BundleKind::FileHistory,
    BundleKind::ChangesIndex,
    BundleKind::ChangesDetail,
    BundleKind::ArtifactIndex,
    BundleKind::FileTreeManifest,
    BundleKind::UserDisplay,
];

impl BundleKind {
    pub(crate) fn key(self) -> &'static str {
        match self {
            BundleKind::SessionDir => "sessionDir",
            BundleKind::RollbackFile => "rollbackFile",
            BundleKind::WorkspaceSession => "workspaceSession",
            BundleKind::FileHistory => "fileHistory",
            BundleKind::ChangesIndex => "changesIndex",
            BundleKind::ChangesDetail => "changesDetail",
            BundleKind::ArtifactIndex => "artifactIndex",
            BundleKind::FileTreeManifest => "fileTreeManifest",
            BundleKind::UserDisplay => "userDisplay",
        }
    }

    pub(crate) fn from_key(key: &str) -> Option<Self> {
        BUNDLE_KINDS.iter().copied().find(|kind| kind.key() == key)
    }

    fn is_dir(self) -> bool {
        matches!(
            self,
            BundleKind::SessionDir
                | BundleKind::WorkspaceSession
                | BundleKind::FileHistory
                | BundleKind::ChangesDetail
        )
    }

    /// 旁路内容是否需要改写会话 id / 绝对路径。
    fn rewrites_text(self) -> bool {
        !matches!(self, BundleKind::WorkspaceSession | BundleKind::FileHistory)
    }

    pub(crate) fn path_for(self, paths: &SessionPaths, cid: &str, body_path: &Path) -> PathBuf {
        match self {
            BundleKind::SessionDir => body_path
                .parent()
                .map(|parent| parent.join(cid))
                .unwrap_or_else(|| PathBuf::from(cid)),
            BundleKind::RollbackFile => {
                let name = format!("{cid}.file-rollback.ndjson");
                body_path
                    .parent()
                    .map(|parent| parent.join(name))
                    .unwrap_or_else(|| PathBuf::from(cid))
            }
            BundleKind::WorkspaceSession => {
                paths.data_root.join("workspace").join("sessions").join(cid)
            }
            BundleKind::FileHistory => paths.data_root.join("file-history").join(cid),
            BundleKind::ChangesIndex => paths
                .data_root
                .join("changes-index")
                .join(format!("{cid}.json")),
            BundleKind::ChangesDetail => paths.data_root.join("changes-detail").join(cid),
            BundleKind::ArtifactIndex => paths
                .data_root
                .join("artifact-index")
                .join(format!("{cid}.json")),
            BundleKind::FileTreeManifest => paths
                .data_root
                .join("file-tree-manifests")
                .join(format!("{cid}.json")),
            BundleKind::UserDisplay => paths
                .data_root
                .join("user-display")
                .join(format!("{cid}.json")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BundleStagedFile {
    pub relative: String,
    pub staged_file: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BundleBackupFile {
    pub relative: String,
    pub backup_file: String,
    pub digest: String,
    pub size: u64,
}

/// 单个旁路产物在同步前的备份与本次待写入内容（均只记录备份目录内位置）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BundleArtifactBackup {
    pub kind: String,
    #[serde(default)]
    pub incoming: Vec<BundleStagedFile>,
    #[serde(default)]
    pub original: Vec<BundleBackupFile>,
}

fn relative_files(root: &Path, is_dir: bool) -> Result<Vec<(String, PathBuf)>, String> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    if !is_dir {
        let meta = std::fs::symlink_metadata(root)
            .map_err(|error| format!("附属文件无法读取（{}）：{error}", root.display()))?;
        if meta.file_type().is_symlink() {
            return Err("附属数据包含符号链接，已停止操作".to_string());
        }
        if !meta.is_file() {
            return Err(format!("附属路径不是普通文件：{}", root.display()));
        }
        return Ok(vec![(String::new(), root.to_path_buf())]);
    }
    let mut files = Vec::new();
    walk_files(root, root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn walk_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|error| format!("附属目录无法读取（{}）：{error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("附属目录枚举失败：{error}"))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|error| format!("附属路径无法读取（{}）：{error}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err("附属数据包含符号链接，已停止操作".to_string());
        }
        if meta.is_dir() {
            walk_files(root, &path, out)?;
        } else if meta.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "附属路径不在根目录内".to_string())?;
            let text = relative
                .components()
                .map(|component| component.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            out.push((text, path));
        }
    }
    Ok(())
}

fn join_relative(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for part in relative.split('/').filter(|part| !part.is_empty()) {
        path.push(part);
    }
    path
}

fn transform_artifact_bytes(
    kind: BundleKind,
    bytes: Vec<u8>,
    source_body: &Path,
    source_cid: &str,
    target_body: &Path,
    target_cid: &str,
) -> Vec<u8> {
    if !kind.rewrites_text() {
        return bytes;
    }
    match std::str::from_utf8(&bytes) {
        Ok(text) if !text.contains('\0') => {
            rewrite_session_text(text, source_body, source_cid, target_body, target_cid)
                .into_bytes()
        }
        _ => bytes,
    }
}

fn remove_path_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_file() {
                std::fs::remove_file(path)
                    .map_err(|error| format!("旧附属文件删除失败（{}）：{error}", path.display()))
            } else if meta.is_dir() {
                std::fs::remove_dir_all(path)
                    .map_err(|error| format!("旧附属目录删除失败（{}）：{error}", path.display()))
            } else {
                Ok(())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("附属路径无法读取（{}）：{error}", path.display())),
    }
}

fn create_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("附属目录创建失败（{}）：{error}", parent.display()))?;
    }
    Ok(())
}

/// 复制会话完整包到目标；目标同名附属路径会先清理（支持恢复重放）。
pub(crate) fn copy_bundle(
    source_paths: &SessionPaths,
    source_body: &Path,
    source_cid: &str,
    target_paths: &SessionPaths,
    target_body: &Path,
    target_cid: &str,
) -> Result<Vec<String>, String> {
    let mut copied = Vec::new();
    for kind in BUNDLE_KINDS {
        let source_root = kind.path_for(source_paths, source_cid, source_body);
        let target_root = kind.path_for(target_paths, target_cid, target_body);
        remove_path_if_exists(&target_root)?;
        let files = relative_files(&source_root, kind.is_dir())?;
        if files.is_empty() {
            continue;
        }
        if kind.is_dir() {
            std::fs::create_dir_all(&target_root).map_err(|error| {
                format!("附属目录创建失败（{}）：{error}", target_root.display())
            })?;
        }
        for (relative, source_file) in files {
            let bytes = std::fs::read(&source_file).map_err(|error| {
                format!("附属文件读取失败（{}）：{error}", source_file.display())
            })?;
            let bytes = transform_artifact_bytes(
                kind,
                bytes,
                source_body,
                source_cid,
                target_body,
                target_cid,
            );
            let destination = if kind.is_dir() {
                join_relative(&target_root, &relative)
            } else {
                target_root.clone()
            };
            create_parent(&destination)?;
            session_backup::durable_write(&destination, &bytes).map_err(|error| {
                format!("附属文件保存失败（{}）：{error}", destination.display())
            })?;
        }
        copied.push(kind.key().to_string());
    }
    Ok(copied)
}

fn validated_backup_member(dir: &Path, relative: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(relative);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("备份清单记录了不合法的附属文件路径".to_string());
    }
    Ok(dir.join(path))
}

/// 同步前：把来源待写入的附属文件与目标现有附属文件都落到备份目录。
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_bundle(
    source_paths: &SessionPaths,
    source_body: &Path,
    source_cid: &str,
    target_paths: &SessionPaths,
    target_body: &Path,
    target_cid: &str,
    backup_dir: &Path,
) -> Result<Vec<BundleArtifactBackup>, String> {
    let mut entries = Vec::new();
    for kind in BUNDLE_KINDS {
        let source_root = kind.path_for(source_paths, source_cid, source_body);
        let target_root = kind.path_for(target_paths, target_cid, target_body);
        let source_files = relative_files(&source_root, kind.is_dir())?;
        let target_files = relative_files(&target_root, kind.is_dir())?;
        if source_files.is_empty() && target_files.is_empty() {
            continue;
        }
        let mut entry = BundleArtifactBackup {
            kind: kind.key().to_string(),
            incoming: Vec::new(),
            original: Vec::new(),
        };
        for (index, (relative, source_file)) in source_files.iter().enumerate() {
            let bytes = std::fs::read(source_file).map_err(|error| {
                format!("附属文件读取失败（{}）：{error}", source_file.display())
            })?;
            let bytes = transform_artifact_bytes(
                kind,
                bytes,
                source_body,
                source_cid,
                target_body,
                target_cid,
            );
            let digest = full_digest_of(&bytes);
            let safe_name = if relative.is_empty() {
                "file".to_string()
            } else {
                relative.clone()
            };
            let staged_file = format!("bundle/incoming/{}/{index}-{}", kind.key(), safe_name);
            let staged_path = backup_dir.join(&staged_file);
            create_parent(&staged_path)?;
            session_backup::durable_write(&staged_path, &bytes)
                .map_err(|error| format!("待写入附属文件备份失败：{error}"))?;
            let read_back = std::fs::read(&staged_path)
                .map_err(|error| format!("待写入附属文件回读失败：{error}"))?;
            if full_digest_of(&read_back) != digest {
                return Err("待写入附属文件备份保存后核验不一致，未按备份成功处理".to_string());
            }
            entry.incoming.push(BundleStagedFile {
                relative: relative.clone(),
                staged_file,
                digest,
                size: bytes.len() as u64,
            });
        }
        for (index, (relative, target_file)) in target_files.iter().enumerate() {
            let bytes = std::fs::read(target_file).map_err(|error| {
                format!("目标附属文件读取失败（{}）：{error}", target_file.display())
            })?;
            let digest = full_digest_of(&bytes);
            let safe_name = if relative.is_empty() {
                "file".to_string()
            } else {
                relative.clone()
            };
            let backup_file = format!("bundle/original/{}/{index}-{}", kind.key(), safe_name);
            let backup_path = backup_dir.join(&backup_file);
            create_parent(&backup_path)?;
            session_backup::durable_write(&backup_path, &bytes)
                .map_err(|error| format!("目标附属文件备份失败：{error}"))?;
            entry.original.push(BundleBackupFile {
                relative: relative.clone(),
                backup_file,
                digest,
                size: bytes.len() as u64,
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

pub(crate) fn verify_bundle_backup(
    backup_dir: &Path,
    entries: &[BundleArtifactBackup],
) -> Result<(), String> {
    for entry in entries {
        for incoming in &entry.incoming {
            let path = validated_backup_member(backup_dir, &incoming.staged_file)?;
            let bytes =
                std::fs::read(&path).map_err(|error| format!("待写入附属文件备份缺失：{error}"))?;
            if full_digest_of(&bytes) != incoming.digest {
                return Err(format!("待写入附属文件备份摘要不一致（{}）", entry.kind));
            }
        }
        for original in &entry.original {
            let path = validated_backup_member(backup_dir, &original.backup_file)?;
            let bytes =
                std::fs::read(&path).map_err(|error| format!("目标附属文件备份缺失：{error}"))?;
            if full_digest_of(&bytes) != original.digest {
                return Err(format!("目标附属文件备份摘要不一致（{}）", entry.kind));
            }
        }
    }
    Ok(())
}

fn apply_bundle_files(
    paths: &SessionPaths,
    backup_dir: &Path,
    target_body: &Path,
    target_cid: &str,
    entries: &[BundleArtifactBackup],
    use_original: bool,
) -> Result<(), String> {
    for entry in entries {
        let kind = BundleKind::from_key(&entry.kind)
            .ok_or_else(|| format!("备份清单包含未知附属类型：{}", entry.kind))?;
        let target_root = kind.path_for(paths, target_cid, target_body);
        remove_path_if_exists(&target_root)?;
        if kind.is_dir() {
            std::fs::create_dir_all(&target_root).map_err(|error| {
                format!("附属目录创建失败（{}）：{error}", target_root.display())
            })?;
        }
        if use_original {
            for original in &entry.original {
                let source = validated_backup_member(backup_dir, &original.backup_file)?;
                let bytes = std::fs::read(&source)
                    .map_err(|error| format!("备份附属文件读取失败：{error}"))?;
                if full_digest_of(&bytes) != original.digest {
                    return Err("备份附属文件摘要不一致，已停止恢复".to_string());
                }
                let destination = if kind.is_dir() {
                    join_relative(&target_root, &original.relative)
                } else {
                    target_root.clone()
                };
                create_parent(&destination)?;
                session_backup::durable_write(&destination, &bytes).map_err(|error| {
                    format!("目标附属文件恢复失败（{}）：{error}", destination.display())
                })?;
            }
        } else {
            for incoming in &entry.incoming {
                let source = validated_backup_member(backup_dir, &incoming.staged_file)?;
                let bytes = std::fs::read(&source)
                    .map_err(|error| format!("待写入附属文件备份读取失败：{error}"))?;
                if full_digest_of(&bytes) != incoming.digest {
                    return Err("待写入附属文件与备份清单不一致，已停止保存".to_string());
                }
                let destination = if kind.is_dir() {
                    join_relative(&target_root, &incoming.relative)
                } else {
                    target_root.clone()
                };
                create_parent(&destination)?;
                session_backup::durable_write(&destination, &bytes).map_err(|error| {
                    format!("附属文件保存失败（{}）：{error}", destination.display())
                })?;
                let read_back = std::fs::read(&destination)
                    .map_err(|error| format!("附属文件保存后回读失败：{error}"))?;
                if full_digest_of(&read_back) != incoming.digest {
                    return Err("附属文件保存后校验不一致，未按成功处理".to_string());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn apply_bundle(
    paths: &SessionPaths,
    backup_dir: &Path,
    target_body: &Path,
    target_cid: &str,
    entries: &[BundleArtifactBackup],
) -> Result<(), String> {
    apply_bundle_files(paths, backup_dir, target_body, target_cid, entries, false)
}

pub(crate) fn restore_bundle(
    paths: &SessionPaths,
    backup_dir: &Path,
    target_body: &Path,
    target_cid: &str,
    entries: &[BundleArtifactBackup],
) -> Result<(), String> {
    apply_bundle_files(paths, backup_dir, target_body, target_cid, entries, true)
}

/// 仅备份目标现有附属文件（修复操作使用，备份保留在独立目录供人工核对）。
pub(crate) fn backup_bundle_originals(
    paths: &SessionPaths,
    target_body: &Path,
    target_cid: &str,
    backup_dir: &Path,
) -> Result<Vec<BundleArtifactBackup>, String> {
    let mut entries = Vec::new();
    for kind in BUNDLE_KINDS {
        let target_root = kind.path_for(paths, target_cid, target_body);
        let target_files = relative_files(&target_root, kind.is_dir())?;
        if target_files.is_empty() {
            continue;
        }
        let mut entry = BundleArtifactBackup {
            kind: kind.key().to_string(),
            incoming: Vec::new(),
            original: Vec::new(),
        };
        for (index, (relative, target_file)) in target_files.iter().enumerate() {
            let bytes = std::fs::read(target_file).map_err(|error| {
                format!("目标附属文件读取失败（{}）：{error}", target_file.display())
            })?;
            let digest = full_digest_of(&bytes);
            let safe_name = if relative.is_empty() {
                "file".to_string()
            } else {
                relative.clone()
            };
            let backup_file = format!("bundle/original/{}/{index}-{}", kind.key(), safe_name);
            let backup_path = backup_dir.join(&backup_file);
            create_parent(&backup_path)?;
            session_backup::durable_write(&backup_path, &bytes)
                .map_err(|error| format!("目标附属文件备份失败：{error}"))?;
            entry.original.push(BundleBackupFile {
                relative: relative.clone(),
                backup_file,
                digest,
                size: bytes.len() as u64,
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// 比较来源（按目标 cid 改写后）与目标现有附属文件，返回缺失/不一致的附属类型。
pub(crate) fn bundle_issues(
    source_paths: &SessionPaths,
    source_body: &Path,
    source_cid: &str,
    target_paths: &SessionPaths,
    target_body: &Path,
    target_cid: &str,
) -> Vec<String> {
    let mut issues = Vec::new();
    for kind in BUNDLE_KINDS {
        let source_root = kind.path_for(source_paths, source_cid, source_body);
        let target_root = kind.path_for(target_paths, target_cid, target_body);
        let source_files = match relative_files(&source_root, kind.is_dir()) {
            Ok(files) => files,
            Err(_) => {
                issues.push(kind.key().to_string());
                continue;
            }
        };
        let target_files = match relative_files(&target_root, kind.is_dir()) {
            Ok(files) => files,
            Err(_) => {
                issues.push(kind.key().to_string());
                continue;
            }
        };
        if source_files.is_empty() && target_files.is_empty() {
            continue;
        }
        let source_rel: Vec<&str> = source_files.iter().map(|(rel, _)| rel.as_str()).collect();
        let target_rel: Vec<&str> = target_files.iter().map(|(rel, _)| rel.as_str()).collect();
        if source_rel != target_rel {
            issues.push(kind.key().to_string());
            continue;
        }
        let mut mismatch = false;
        for ((relative, source_file), (_, target_file)) in
            source_files.iter().zip(target_files.iter())
        {
            let source_bytes = match std::fs::read(source_file) {
                Ok(bytes) => bytes,
                Err(_) => {
                    mismatch = true;
                    break;
                }
            };
            let source_bytes = transform_artifact_bytes(
                kind,
                source_bytes,
                source_body,
                source_cid,
                target_body,
                target_cid,
            );
            let target_bytes = match std::fs::read(target_file) {
                Ok(bytes) => bytes,
                Err(_) => {
                    mismatch = true;
                    break;
                }
            };
            if full_digest_of(&source_bytes) != full_digest_of(&target_bytes) {
                mismatch = true;
                let _ = relative;
                break;
            }
        }
        if mismatch {
            issues.push(kind.key().to_string());
        }
    }
    issues
}

// ---------------------------------------------------------------------------
// 数据库行与工作区绑定
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum DbScalar {
    Null,
    Int(i64),
    Real(String),
    Text(String),
}

impl DbScalar {
    fn from_sql(value: rusqlite::types::Value) -> Result<Self, String> {
        match value {
            rusqlite::types::Value::Null => Ok(DbScalar::Null),
            rusqlite::types::Value::Integer(number) => Ok(DbScalar::Int(number)),
            rusqlite::types::Value::Real(number) => Ok(DbScalar::Real(number.to_string())),
            rusqlite::types::Value::Text(text) => Ok(DbScalar::Text(text)),
            rusqlite::types::Value::Blob(_) => Err("数据库行包含不支持的二进制列".to_string()),
        }
    }

    fn to_sql(&self) -> rusqlite::types::Value {
        match self {
            DbScalar::Null => rusqlite::types::Value::Null,
            DbScalar::Int(number) => rusqlite::types::Value::Integer(*number),
            DbScalar::Real(number) => {
                rusqlite::types::Value::Real(number.parse::<f64>().unwrap_or(0.0))
            }
            DbScalar::Text(text) => rusqlite::types::Value::Text(text.clone()),
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            DbScalar::Int(number) => Some(*number),
            _ => None,
        }
    }

    fn as_text(&self) -> Option<&str> {
        match self {
            DbScalar::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DbRow {
    pub values: BTreeMap<String, DbScalar>,
}

impl DbRow {
    fn text(&self, column: &str) -> Option<&str> {
        self.values.get(column).and_then(DbScalar::as_text)
    }

    fn int(&self, column: &str) -> Option<i64> {
        self.values.get(column).and_then(DbScalar::as_i64)
    }
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let stmt = conn
        .prepare(&format!("SELECT * FROM \"{table}\" LIMIT 0"))
        .map_err(|error| format!("数据表 {table} 无法读取：{error}"))?;
    Ok(stmt.column_names().iter().map(|s| s.to_string()).collect())
}

fn query_rows<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<DbRow>, String> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|error| format!("数据查询失败：{error}"))?;
    let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt
        .query(params)
        .map_err(|error| format!("数据查询失败：{error}"))?;
    let mut result = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| format!("数据读取失败：{error}"))?
    {
        let mut values = BTreeMap::new();
        for (index, column) in columns.iter().enumerate() {
            let value = row
                .get::<_, rusqlite::types::Value>(index)
                .map_err(|error| format!("数据读取失败：{error}"))?;
            values.insert(column.clone(), DbScalar::from_sql(value)?);
        }
        result.push(DbRow { values });
    }
    Ok(result)
}

fn insert_row(
    conn: &Connection,
    table: &str,
    row: &DbRow,
    overrides: &[(&str, DbScalar)],
    conflict: &str,
) -> Result<usize, String> {
    let target_columns = table_columns(conn, table)?;
    let mut columns = Vec::new();
    let mut params = Vec::new();
    for column in &target_columns {
        let override_value = overrides
            .iter()
            .find(|(name, _)| *name == column.as_str())
            .map(|(_, value)| value.clone());
        let value = match override_value {
            Some(value) => value,
            None => match row.values.get(column) {
                Some(value) => value.clone(),
                None => continue,
            },
        };
        columns.push(format!("\"{column}\""));
        params.push(value.to_sql());
    }
    if columns.is_empty() {
        return Err(format!("目标数据表 {table} 没有可写入的列"));
    }
    let placeholders = columns.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let sql = format!(
        "INSERT {conflict} INTO \"{table}\" ({}) VALUES ({placeholders})",
        columns.join(", ")
    );
    conn.execute(&sql, rusqlite::params_from_iter(params.iter()))
        .map_err(|error| format!("写入数据表 {table} 失败：{error}"))
}

fn normalize_folder_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut collapsed = String::with_capacity(replaced.len());
    let mut previous_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !previous_slash {
                collapsed.push('/');
            }
            previous_slash = true;
        } else {
            collapsed.push(ch);
            previous_slash = false;
        }
    }
    collapsed.trim_end_matches('/').to_ascii_lowercase()
}

fn space_paths(space: &DbRow, folders: &[DbRow]) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for column in ["primary_folder_path", "create_folder_path"] {
        if let Some(value) = space.text(column) {
            if !value.trim().is_empty() {
                paths.insert(normalize_folder_path(value));
            }
        }
    }
    for folder in folders {
        if let Some(path) = folder.text("path") {
            if !path.trim().is_empty() {
                paths.insert(normalize_folder_path(path));
            }
        }
    }
    paths
}

fn space_is_active(space: &DbRow) -> bool {
    if let Some(status) = space.text("status") {
        if status != "active" {
            return false;
        }
    }
    if let Some(deleted_at) = space.int("deleted_at") {
        if deleted_at >= 0 {
            return false;
        }
    }
    true
}

/// 工作区绑定决策（可序列化进同步清单，恢复时按同一方案重放）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
pub(crate) enum SpaceBinding {
    /// 保持会话行原值（无工作区表、临时会话或源工作区无法解析时）。
    Unchanged,
    /// 目标账号已有等价工作区，直接复用。
    Existing {
        #[serde(rename = "targetSpaceId")]
        target_space_id: String,
    },
    /// 目标账号没有等价工作区：按源空间克隆一个新空间（id 在规划时预分配）。
    Create {
        #[serde(rename = "spaceId")]
        space_id: String,
        space: DbRow,
        folders: Vec<DbRow>,
    },
    /// 源空间已失效：清空 space_id，避免指向不存在的空间被客户端隐藏。
    Clear,
}

pub(crate) fn read_space_id(conn: &Connection, cid: &str) -> Result<Option<String>, String> {
    if !table_exists(conn, "sessions") || !column_exists(conn, "sessions", "space_id") {
        return Ok(None);
    }
    let value: Option<Option<String>> = conn
        .query_row(
            "SELECT space_id FROM sessions WHERE id = ?1",
            [cid],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("会话工作区读取失败：{error}"))?;
    Ok(value.flatten())
}

pub(crate) fn resolve_space_binding(
    source_conn: &Connection,
    source_cid: &str,
    source_uid: &str,
    target_conn: &Connection,
    target_uid: &str,
    clear_invalid_source: bool,
) -> Result<SpaceBinding, String> {
    if !table_exists(source_conn, "spaces")
        || !table_exists(target_conn, "spaces")
        || !column_exists(source_conn, "sessions", "space_id")
    {
        return Ok(SpaceBinding::Unchanged);
    }
    let source_space_id = match read_space_id(source_conn, source_cid)? {
        Some(id) if !id.trim().is_empty() && id.trim() != "-1" => id,
        _ => return Ok(SpaceBinding::Unchanged),
    };
    if column_exists(source_conn, "sessions", "is_playground") {
        let playground: Option<Option<i64>> = source_conn
            .query_row(
                "SELECT is_playground FROM sessions WHERE id = ?1",
                [source_cid],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| format!("会话工作区读取失败：{error}"))?;
        if playground.flatten().unwrap_or(0) != 0 {
            return Ok(SpaceBinding::Unchanged);
        }
    }
    let source_space = query_rows(
        source_conn,
        "SELECT * FROM spaces WHERE id = ?1 LIMIT 1",
        [source_space_id.as_str()],
    )?
    .into_iter()
    .next()
    .filter(|space| space.text("user_id") == Some(source_uid.as_ref()) && space_is_active(space));
    let Some(source_space) = source_space else {
        return Ok(if clear_invalid_source {
            SpaceBinding::Clear
        } else {
            SpaceBinding::Unchanged
        });
    };
    let source_folders = if table_exists(source_conn, "space_folders") {
        query_rows(
            source_conn,
            "SELECT * FROM space_folders WHERE space_id = ?1",
            [source_space_id.as_str()],
        )?
    } else {
        Vec::new()
    };
    let source_paths = space_paths(&source_space, &source_folders);

    // 目标账号按路径查找同名工作区。
    let mut clause = String::from("user_id = ?1");
    if column_exists(target_conn, "spaces", "status") {
        clause.push_str(" AND status = 'active'");
    }
    if column_exists(target_conn, "spaces", "deleted_at") {
        clause.push_str(" AND (deleted_at IS NULL OR deleted_at < 0)");
    }
    let target_spaces = query_rows(
        target_conn,
        &format!("SELECT * FROM spaces WHERE {clause}"),
        [target_uid],
    )?;
    for target_space in target_spaces {
        let Some(target_id) = target_space.text("id") else {
            continue;
        };
        if target_id.trim().is_empty() {
            continue;
        }
        let target_folders = if table_exists(target_conn, "space_folders") {
            query_rows(
                target_conn,
                "SELECT * FROM space_folders WHERE space_id = ?1",
                [target_id],
            )?
        } else {
            Vec::new()
        };
        let target_paths = space_paths(&target_space, &target_folders);
        if !source_paths.is_empty() && !source_paths.is_disjoint(&target_paths) {
            return Ok(SpaceBinding::Existing {
                target_space_id: target_id.to_string(),
            });
        }
    }

    let new_space_id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let mut space = source_space;
    for (column, value) in [
        ("id", DbScalar::Text(new_space_id.clone())),
        ("user_id", DbScalar::Text(target_uid.to_string())),
        ("created_at", DbScalar::Int(now)),
        ("updated_at", DbScalar::Int(now)),
        ("deleted_at", DbScalar::Int(-1)),
        ("status", DbScalar::Text("active".to_string())),
    ] {
        if space.values.contains_key(column) || column == "id" || column == "user_id" {
            space.values.insert(column.to_string(), value);
        }
    }
    let folders = source_folders
        .into_iter()
        .map(|mut folder| {
            folder
                .values
                .insert("space_id".to_string(), DbScalar::Text(new_space_id.clone()));
            folder
        })
        .collect();
    Ok(SpaceBinding::Create {
        space_id: new_space_id,
        space,
        folders,
    })
}

/// 在目标库准备好空间行，返回会话应写入的 `space_id`（Unchanged/Clear 为 None）。
fn prepare_space_rows(
    conn: &Connection,
    target_uid: &str,
    binding: &SpaceBinding,
) -> Result<Option<String>, String> {
    match binding {
        SpaceBinding::Unchanged | SpaceBinding::Clear => Ok(None),
        SpaceBinding::Existing { target_space_id } => {
            let rows = query_rows(
                conn,
                "SELECT * FROM spaces WHERE id = ?1 LIMIT 1",
                [target_space_id.as_str()],
            )?;
            let valid = rows.first().is_some_and(|space| {
                space.text("user_id") == Some(target_uid) && space_is_active(space)
            });
            if !valid {
                return Err("目标账号的工作区已不存在或已删除，已停止保存".to_string());
            }
            Ok(Some(target_space_id.clone()))
        }
        SpaceBinding::Create {
            space_id,
            space,
            folders,
        } => {
            insert_row(
                conn,
                "spaces",
                space,
                &[("id", DbScalar::Text(space_id.clone()))],
                "OR IGNORE",
            )?;
            if table_exists(conn, "space_folders") {
                for folder in folders {
                    insert_row(
                        conn,
                        "space_folders",
                        folder,
                        &[("space_id", DbScalar::Text(space_id.clone()))],
                        "OR IGNORE",
                    )?;
                }
            }
            Ok(Some(space_id.clone()))
        }
    }
}

/// 把工作区绑定应用到目标会话行（需要目标表存在 `space_id` 列）。
pub(crate) fn apply_space_binding(
    conn: &Connection,
    target_uid: &str,
    target_cid: &str,
    binding: &SpaceBinding,
) -> Result<Option<String>, String> {
    if matches!(binding, SpaceBinding::Unchanged) {
        return Ok(None);
    }
    if !column_exists(conn, "sessions", "space_id") {
        return Ok(None);
    }
    let new_value = match binding {
        SpaceBinding::Unchanged => return Ok(None),
        SpaceBinding::Clear => DbScalar::Null,
        _ => DbScalar::Text(
            prepare_space_rows(conn, target_uid, binding)?
                .ok_or_else(|| "工作区绑定失败：缺少目标空间 id".to_string())?,
        ),
    };
    let changed = conn
        .execute(
            "UPDATE sessions SET space_id = ?1 WHERE id = ?2 AND user_id = ?3 \
             AND (deleted_at IS NULL OR deleted_at < 0)",
            rusqlite::params![new_value.to_sql(), target_cid, target_uid],
        )
        .map_err(|error| format!("会话工作区更新失败：{error}"))?;
    if changed != 1 {
        return Err("会话工作区更新失败：目标会话记录不存在、归属异常或已删除".to_string());
    }
    Ok(match new_value {
        DbScalar::Text(id) => Some(id),
        _ => None,
    })
}

/// 目录/文件复制前的目标空间检查：目标已有目标账号自己的等价空间返回 true。
pub(crate) fn target_space_ready(
    source_conn: &Connection,
    source_cid: &str,
    source_uid: &str,
    target_conn: &Connection,
    target_uid: &str,
    target_cid: &str,
) -> Result<bool, String> {
    let binding = resolve_space_binding(
        source_conn,
        source_cid,
        source_uid,
        target_conn,
        target_uid,
        true,
    )?;
    match binding {
        SpaceBinding::Unchanged => Ok(true),
        SpaceBinding::Clear => {
            let current = read_space_id(target_conn, target_cid)?;
            Ok(current
                .as_deref()
                .map(str::trim)
                .map_or(true, |value| value.is_empty() || value == "-1"))
        }
        SpaceBinding::Existing { target_space_id } => {
            let current = read_space_id(target_conn, target_cid)?;
            Ok(current.as_deref() == Some(target_space_id.as_str()))
        }
        SpaceBinding::Create { .. } => Ok(false),
    }
}

// ---------------------------------------------------------------------------
// 每会话辅助表（session_usage / interruptions / model switches）
// ---------------------------------------------------------------------------

fn copy_session_scoped_rows(
    source_conn: &Connection,
    target_conn: &Connection,
    table: &str,
    source_cid: &str,
    target_cid: &str,
    target_uid: &str,
) -> Result<(), String> {
    if !table_exists(source_conn, table) || !table_exists(target_conn, table) {
        return Ok(());
    }
    let rows = query_rows(
        source_conn,
        &format!("SELECT * FROM \"{table}\" WHERE session_id = ?1"),
        [source_cid],
    )?;
    for row in rows {
        let mut overrides: Vec<(&str, DbScalar)> =
            vec![("session_id", DbScalar::Text(target_cid.to_string()))];
        match table {
            "session_model_switch_events" => {
                overrides.push(("id", DbScalar::Text(uuid::Uuid::new_v4().to_string())));
                overrides.push(("user_id", DbScalar::Text(target_uid.to_string())));
            }
            _ => {}
        }
        insert_row(target_conn, table, &row, &overrides, "OR REPLACE")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuxTableRows {
    pub table: String,
    #[serde(default)]
    pub rows: Vec<DbRow>,
}

/// 把来源会话的三张辅助表读成可序列化快照（供同步清单恢复重放）。
pub(crate) fn snapshot_aux_tables(
    source_conn: &Connection,
    source_cid: &str,
) -> Result<Vec<AuxTableRows>, String> {
    let mut tables = Vec::new();
    for table in [
        "session_usage",
        "session_turn_interruptions",
        "session_model_switch_events",
    ] {
        if !table_exists(source_conn, table) {
            continue;
        }
        let rows = query_rows(
            source_conn,
            &format!("SELECT * FROM \"{table}\" WHERE session_id = ?1"),
            [source_cid],
        )?;
        tables.push(AuxTableRows {
            table: table.to_string(),
            rows,
        });
    }
    Ok(tables)
}

/// 按快照覆盖目标会话的辅助表（只清理快照里出现过的表，旧库缺表时跳过）。
pub(crate) fn apply_aux_snapshot_replace(
    target_conn: &Connection,
    target_cid: &str,
    target_uid: &str,
    tables: &[AuxTableRows],
) -> Result<(), String> {
    for snapshot in tables {
        let table = snapshot.table.as_str();
        if !matches!(
            table,
            "session_usage" | "session_turn_interruptions" | "session_model_switch_events"
        ) || !table_exists(target_conn, table)
        {
            continue;
        }
        target_conn
            .execute(
                &format!("DELETE FROM \"{table}\" WHERE session_id = ?1"),
                [target_cid],
            )
            .map_err(|error| format!("目标辅助会话数据清理失败（{table}）：{error}"))?;
        for row in &snapshot.rows {
            let mut overrides: Vec<(&str, DbScalar)> =
                vec![("session_id", DbScalar::Text(target_cid.to_string()))];
            if table == "session_model_switch_events" {
                overrides.push(("id", DbScalar::Text(uuid::Uuid::new_v4().to_string())));
                overrides.push(("user_id", DbScalar::Text(target_uid.to_string())));
            }
            insert_row(target_conn, table, row, &overrides, "OR REPLACE")?;
        }
    }
    Ok(())
}

/// 复制会话时同步三张每会话辅助表（目标已有行会被覆盖）。
pub(crate) fn copy_aux_tables(
    source_conn: &Connection,
    target_conn: &Connection,
    source_cid: &str,
    target_cid: &str,
    target_uid: &str,
) -> Result<(), String> {
    for table in [
        "session_usage",
        "session_turn_interruptions",
        "session_model_switch_events",
    ] {
        copy_session_scoped_rows(
            source_conn,
            target_conn,
            table,
            source_cid,
            target_cid,
            target_uid,
        )?;
    }
    Ok(())
}
