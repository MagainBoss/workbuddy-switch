# 开发指南

## 环境要求

Windows x64、Node.js ≥ 20、Rust stable、Visual Studio C++ 构建工具（MSVC 链接器与 Windows SDK）。

## 开发命令

```bash
npm install
npm run tauri dev        # 开发模式（含 Agent Companion）
npm run build            # 前端类型检查 + 打包
npm test                 # 前端单测
```

## 分支与提交

仓库长期只保留两条分支，个人开发直接提交、不走 PR：

| 分支 | 用途 |
| --- | --- |
| `dev` | 日常开发分支，功能、修复、依赖升级都直接提交并推送到这里 |
| `main` | 稳定发布分支，只在发版时从 `dev` 快进合并，始终等于最近一次发布的代码 |

- 提交信息沿用 Conventional Commits 风格：`feat:`、`fix:`、`refactor:`、`chore:`、`test:`、`docs:`，必要时带作用域（如 `fix(auth): ...`）。
- 每次 push 到 `dev` 会触发 CI；docs/markdown 等纯文档改动会被 `paths-ignore` 跳过。
- 需要回滚时在 `dev` 上 `git revert` 对应提交，不改写已推送历史。

## CI 说明

- `.github/workflows/ci.yml`：push `main` / `dev`、PR 和手动触发，在 `windows-latest` 单 job 顺序执行前端构建与测试、`cargo fmt --check`、core/desktop 的 clippy（`-D warnings`）与测试；同一 ref 新提交会取消旧 run。
- `.github/workflows/release.yml`：push `v*` tag 时构建 NSIS 安装包、生成 updater 清单并发布 GitHub Release；手动触发只构建并上传 artifact，不创建 Release。tag 版本必须与 `src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`package.json` 一致。
- `.github/dependabot.yml`：每周把 GitHub Actions 版本更新以 PR 形式提到 `dev`。

## 发布新版本

签名密钥（自动更新用）存放于 `~/.wb-switch/wb-switch-updater.key`，CI 通过
`TAURI_SIGNING_PRIVATE_KEY` 注入。在干净的 `dev` 分支上执行一条命令即可完成发布：

```bash
sh scripts/release.sh 0.2.1
```

脚本会：用 `scripts/bump-version.sh` 同步版本号（含 `Cargo.lock` / `package-lock.json`）→ 在 `dev` 提交 `chore: 发布 0.2.1` → fast-forward 合并到 `main` → 打 `v0.2.1` tag → 推送 `dev`、`main` 与 tag。随后 Release workflow 自动：

1. 在 `windows-latest` 上构建 NSIS 安装包 `workbuddy-switch_<版本>_x64-setup.exe` 与 `.exe.sig`
2. 通过 `scripts/gen-update-json.sh` 生成 `latest-windows-x86_64.json`
3. 通过 `scripts/merge-update-manifests.py` 合并为 `latest.json`
4. 将安装包、签名与 `latest*.json` 上传到 GitHub Release（自动生成 release notes）

本地手动生成清单的等价命令：

```bash
UPDATE_OS=windows UPDATE_ARCH=x86_64 sh scripts/gen-update-json.sh
python3 scripts/merge-update-manifests.py <产物目录>
```

## 目录结构

```
src-tauri/
  src/               # Tauri 桌面宿主：commands / tray / 更新服务 / Agent Companion 插件
crates/
  wb-switch-core/    # 核心逻辑：account/auth_file/oauth/process/switch/session/checkin/refresh/update/config 等
src/                 # 前端：components/pages/lib（api.ts 只走 Tauri invoke）
vendor/
  agent-companion/   # 内置会话悬浮窗组件（由本仓库维护）
```

## 隐私注意事项

- 仓库不提交本地数据（accounts.json、认证文件、密钥、token 由 `.gitignore` 排除）
- 发布前用 `git grep` 扫描 token 模式（`ghp_`/`npm_`/`gho_` 等）
