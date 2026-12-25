# workbuddy-switch

WorkBuddy（国内版 / 国际版）与 VS Code WorkBuddy Code 插件账号切换桌面 App（Tauri，仅 Windows）。

<p align="center">
  <img src="public/icon-transparent.png" alt="WorkBuddy Switch 图标" width="128" />
</p>

多账号共享登录态，一键切换 WorkBuddy 登录账号。**会话复制**：把当前账号的会话以新 id 复制给目标账号，源账号数据不受影响，云端归属目标账号。**关联会话**：复制过的会话会自动建立跨账号关联，集中查看各账号副本状态，并把新增内容同步过去。

> **关于本项目**：本仓库派生自上游 [changexbc/workbuddy-switch](https://github.com/changexbc/workbuddy-switch)，最初的设计与绝大部分核心能力都来自上游作者，详见 [致谢](#致谢)。本仓库只通过自己的 GitHub Releases 分发 Windows 安装包。

## 快速开始

前往 [GitHub Releases](https://github.com/MagainBoss/workbuddy-switch/releases/latest) 下载 Windows x64 安装包：

| 平台 | 安装包 | 安装方式 |
| --- | --- | --- |
| Windows x64 | `workbuddy-switch_<版本>_x64-setup.exe` | 运行安装程序并按提示完成安装 |

## 功能

| 模块 | 说明 |
| --- | --- |
| 账号管理 | OAuth 扫码登录、导入导出账号、删除账号；WorkBuddy 支持国内版 / 国际版 |
| 账号切换 | 一键切换 WorkBuddy 登录账号，切换过程实时显示进度 |
| 会话复制 | 把当前账号勾选的会话复制给目标账号，源账号数据不受影响 |
| 关联会话 | 复制过的会话自动建立跨账号关联；按客户端集中查看同一会话在各账号中的副本状态，支持增量同步、分歧处理与新增 / 解除关联 |
| 积分到期查询 | 自动查询每个账号的积分剩余量与到期时间；7 天内到期高亮，并按紧迫程度排序、标注「建议优先使用」 |
| 积分统计 | 汇总官方请求用量：总览、近 30 天趋势、模型分类、账号消耗与请求明细 |
| Token 统计 | 按来源（WorkBuddy / 国际版）查看 Token 总览与趋势，含构成占比、活跃热力图、项目/模型 Top 10 与会话排行 |
| VS Code WorkBuddy Code 插件 | 支持切换 VS Code 内 WorkBuddy Code 插件账号；VS Code 运行时可自动关闭并在写入后重新打开 |
| 插件会话复制 | 切换插件账号时，可把当前插件账号的会话复制给目标账号（加法，源账号不变） |
| 自动更新 | 从 GitHub Releases 检查新版本，整包更新经签名校验 |
| 会话悬浮窗 | 内置 Agent Companion 悬浮栏，在桌面集中显示 AI Agent 会话的运行中 / 待确认 / 已完成状态；悬停查看详情，支持跳转时点击回到原会话，托盘可临时隐藏 |

## 支持的工具

| 工具 | 账号切换 | 会话复制 | 自动关闭重开 | 悬浮窗监听 |
| --- | :---: | :---: | :---: | :---: |
| WorkBuddy（国内版 / 国际版） | ✅ | ✅ | ✅ | ✅ |
| VS Code WorkBuddy Code 插件 | ✅ | ✅ | ✅ | ✅ |

✅ 表示支持，— 表示不支持。设置 →「支持工具」可按客户端逐个开启 / 关闭入口；关闭后该端入口与状态轮询一并隐藏，不影响账号库与其它端。

### 会话悬浮窗（Agent Companion）

内置 Agent Companion 悬浮栏（组件源码在 `vendor/agent-companion/`，由本仓库维护）：把各 AI Agent 的任务状态集中到桌面，一眼看出谁还在运行、谁需要你确认，支持跳转时点击即可回到原会话；悬浮栏可拖动调整位置，托盘可随时显示 / 隐藏。

开启方式：左下角悬浮窗图标，或设置 → Agent Companion；首次使用在「悬浮窗设置」中完成接入（依赖对应客户端的 Hooks / Webhook），监听来源与外观样式也在那里调整。

更多说明见 [Agent Companion 集成文档](docs/agent-companion-integration.md)。

## 使用

1. **添加与导出账号**：账号页 →「OAuth 扫码登录」「导入备份」；「导出」可将勾选账号备份为 JSON
2. **切换账号与账号信息**：账号卡片 →「切换」，可勾选复制当前会话；「账号信息」可给账号添加备注，并选择卡片上显示账号名 / 手机号 / 备注
3. **查看积分与统计**：账号页自动查询各账号积分到期情况，点「刷新积分」手动更新；侧栏进入「积分统计」「Token 统计」查看用量明细
4. **切换 WorkBuddy Code 插件账号**：账号卡片一键切换（弹窗内可勾选复制当前账号的会话）；VS Code 运行时可自动关闭并在写入后重新打开
5. **管理关联会话**：侧栏「关联会话」按客户端查看同一会话在各账号中的副本状态，把新增内容增量同步到目标账号、处理内容分歧；「新增关联会话」可把会话复制到新账号并建立关联
6. **开关各端入口**：设置 →「支持工具」可按客户端逐个开启 / 关闭入口；关闭后该端在账号页隐藏、不再轮询状态，不影响账号库
7. **更新**：应用会自动检查公开 GitHub Releases；发现新版本后可在左下角直接升级，也可从设置页打开 Release 页面手动下载

## 界面预览

### 管理 WorkBuddy 与 WorkBuddy Code 账号

账号卡片集中展示登录状态、积分余额和到期资源，临期积分直接标注在对应卡片内，并按紧迫程度优先排列。

![账号管理页面（账号信息已脱敏）](docs/images/accounts-overview.png)

### 关联会话

复制到其他账号的会话会自动建立关联：按客户端（WorkBuddy / WorkBuddy Code 插件）集中展示同一会话在各账号中的副本状态，可把来源账号的新增内容增量同步到目标账号；出现内容分歧时选择要保留的一份，也可把会话复制到新账号并建立关联。

![关联会话页面](docs/images/session-links.png)

打开任一关联组可查看「会话关联图」：同一会话在各账号中的副本以分支图呈现，内容分歧时标出共同旧版与各自的独立更新，选定要保留的一份即可统一到其他账号。

![关联会话详情：内容分歧时的分支图](docs/images/session-links-branches.png)

### 积分统计

积分统计页展示官方请求用量、每日趋势、模型分布、账号消耗和请求明细，数据来源与更新时间会明确显示。

![积分统计页面](docs/images/credit-statistics.png)

### Token 统计

Token 统计页按来源展示 Token 总览与趋势、构成占比、活跃热力图、项目/模型 Top 10 与会话排行。

![Token 统计页面](docs/images/token-statistics.png)

## 致谢

感谢上游仓库 [changexbc/workbuddy-switch](https://github.com/changexbc/workbuddy-switch) 及其作者：本项目基于该项目继续开发，账号切换、会话复制、积分与 Token 统计等核心能力都源自上游的工作，MIT 许可下的原始著作权归上游作者所有。

感谢 [Linux.do](https://linux.do) 社区。

## 许可

[MIT](./LICENSE)
