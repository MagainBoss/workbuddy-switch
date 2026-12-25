# 开发指南

## 环境要求

Windows x64、Node.js ≥ 20、Rust stable、Visual Studio C++ 构建工具（MSVC 链接器与 Windows SDK）。

## 开发命令

```bash
npm install
npm run tauri dev        # 开发模式（含 Agent Companion）
npm run build            # 前端类型检查 + 打包
```

## 发布新版本

签名密钥（自动更新用）存放于 `~/.wb-switch/wb-switch-updater.key`，构建脚本通过
`TAURI_SIGNING_PRIVATE_KEY` 注入。发布新版本时：

1. CI（`.github/workflows/build.yml`）在 `windows-latest` 上构建 NSIS 安装包 `workbuddy-switch_<版本>_x64-setup.exe` 与 `.exe.sig`
2. `UPDATE_OS=windows UPDATE_ARCH=x86_64 sh scripts/gen-update-json.sh` 生成 `latest-windows-x86_64.json`
3. `python3 scripts/merge-update-manifests.py <产物目录>` 合并为 `latest.json`
4. 将安装包、签名与 `latest*.json` 一并上传到 GitHub Release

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
