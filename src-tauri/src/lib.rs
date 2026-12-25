// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
mod commands;
mod companion;
mod runtime_process;
mod tray;
mod update_service;

use std::time::Duration;
use tauri::Emitter;
use wb_switch_core::modules;

/// 后台循环：自动签到启动即核验，之后按 core 计算的下一轮延迟睡眠（未设置
/// 签到时间段时固定 30 分钟）；每天一次保活；限额 hook 信号每秒轮询一次（入账即通知
/// 前端）；限额 hook 启动时后台默认接入。
fn spawn_background_loops(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        if let Err(error) = modules::config::compact_checkin_logs() {
            eprintln!("[签到] 历史日志整理失败: {error}");
        }
        let _ =
            modules::checkin::run_checkin_cycle(modules::checkin::CheckinCycleMode::StartupVerify)
                .await;
        loop {
            tokio::time::sleep(modules::checkin::next_cycle_delay()).await;
            let _ = modules::checkin::run_checkin_cycle(
                modules::checkin::CheckinCycleMode::PeriodicRecovery,
            )
            .await;
        }
    });

    // 派猫猫旅行：启动即派发，之后周期性补派（并重试 no-buddy / 瞬时错误）。
    // 档位过滤在 core（`travel_capable_accounts`）：不支持成长中心的档位不会发请求。
    tauri::async_runtime::spawn(async move {
        let _ = modules::travel::run_travel_cycle().await;
        loop {
            tokio::time::sleep(modules::travel::TRAVEL_RETRY_INTERVAL).await;
            let _ = modules::travel::run_travel_cycle().await;
        }
    });

    // 旅行领取：启动立刻查一轮（避免重启后空等 15 分钟漏领），之后按周期检查。
    tauri::async_runtime::spawn(async move {
        let _ = modules::travel::run_travel_claim_cycle().await;
        loop {
            tokio::time::sleep(modules::travel::TRAVEL_CLAIM_INTERVAL).await;
            let _ = modules::travel::run_travel_claim_cycle().await;
        }
    });

    tauri::async_runtime::spawn(async move {
        let mut last_keepalive_day = String::new();
        loop {
            let today = modules::checkin::date_str(None);
            if today != last_keepalive_day {
                last_keepalive_day = today;
                let _ = modules::refresh::run_keepalive_cycle().await;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    // 统一更新服务：首次 15 秒后检查一次，之后每 30 分钟（未带 force，走 core 的
    // 6 小时缓存）。检查由 Rust 常驻，替代前端 30 分钟轮询：轻量模式 / 主窗口关闭时
    // 同样在跑，托盘菜单随时反映最新阶段。
    update_service::spawn_periodic_check(app.clone());

    // 限额 hook 信号：轮询 `~/.wb-switch/hook-events.jsonl`（WorkBuddy 的 429 当轮
    // 由客户端 hook 追加），入账后通知前端立即拉取。轻量模式下窗口销毁但进程仍在，
    // 状态由后端持有（见 `rate_limit_events.rs`）。
    modules::rate_limit_events::spawn_watcher(move || {
        let _ = app.emit("rate-limits-updated", serde_json::json!({}));
    });

    // 默认接入：后台线程自动安装 hook（幂等、非阻塞、失败静默）。
    // 前置条件（开关开启 / 用户没卸载过 / 存在客户端 / 未装全）由 core 判定；
    // 装上了就作废扫描缓存——扫描范围从全量收窄到「未注册的来源」。
    std::thread::spawn(|| {
        if modules::rate_limit_hook::auto_install_on_startup() {
            modules::limits::invalidate_scan_cache();
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // 构建应用前先记下遗留的采集服务进程：上一次运行残留的运行时会被新版本
    // 连上。此处只枚举，结束动作放在 `setup`——单实例判定之后。
    let stale_runtimes = runtime_process::stale();
    let mut builder = tauri::Builder::default();

    // 单实例互斥必须最先注册：`Builder::build()` 按注册顺序 initialize_plugins，
    // 插件 setup 命中已有实例会直接 `std::process::exit(0)`，因此第二个进程在
    // 建主窗口 / 建托盘图标 / 起后台循环之前就已退出，不会产生账号侧副作用。
    builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
        tray::on_second_instance(app, args);
    }));

    builder = builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(agent_studio_desktop::init(companion::config()))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![tray::SILENT_STARTUP_ARG]),
        ))
        .on_window_event(tray::on_window_event);

    let app = builder
        .setup(move |app| {
            // 单实例身份已确定：结束构建前就存在的采集服务进程（第二实例走不到这里，
            // 所以不会打掉正在运行实例的运行时）。
            runtime_process::terminate_stale(&stale_runtimes);
            tray::setup(app)?;
            // 主窗口由配置创建为不可见；在事件循环呈现前决定本次启动是否静默。
            // 仅系统自启（精确 `--hidden` 参数）进入静默托盘，普通启动立即显示主窗口。
            tray::setup_startup_visibility(app.handle(), tray::is_silent_startup(std::env::args()));
            spawn_background_loops(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::get_accounts,
            commands::get_vscode_ext_status,
            commands::switch_vscode_ext_account,
            commands::detect_vscode_ext_account,
            commands::list_vscode_sessions,
            commands::vscode_session_links_preview,
            commands::delete_account,
            commands::update_account_display,
            commands::oauth_start,
            commands::oauth_status,
            commands::import_local,
            commands::export_accounts,
            commands::export_accounts_to_path,
            commands::preview_import_accounts,
            commands::import_accounts,
            commands::switch_account,
            commands::list_sessions,
            commands::list_account_sessions,
            commands::copy_sessions,
            commands::copy_sessions_cross,
            commands::session_links_preview,
            commands::session_links_preview_cross,
            commands::session_sync_cross,
            commands::list_session_groups,
            commands::get_session_group,
            commands::preview_session_group_pair,
            commands::repair_session_group_pair,
            commands::sync_session_group_pair,
            commands::sync_session_group_unify,
            commands::sync_session_group_safe_batch,
            commands::add_session_group_member,
            commands::copy_linked_sessions,
            commands::vscode_restart_precheck,
            commands::unlink_session_group_member,
            commands::delete_session_group,
            commands::get_checkin_status,
            commands::get_credit_expiry,
            commands::get_credit_statistics,
            commands::get_token_statistics,
            commands::get_rate_limits,
            commands::get_rate_limit_hook_status,
            commands::install_rate_limit_hook,
            commands::uninstall_rate_limit_hook,
            commands::get_rate_limit_config,
            commands::save_rate_limit_config,
            commands::checkin,
            commands::checkin_all,
            commands::get_auto_checkin_config,
            commands::save_auto_checkin_config,
            commands::get_checkin_logs,
            commands::get_travel_status,
            commands::get_auto_travel_config,
            commands::save_auto_travel_config,
            commands::refresh_account_token,
            commands::get_github_config,
            commands::save_github_config,
            commands::check_update,
            commands::update_state,
            commands::update_download,
            commands::update_restart,
            commands::relaunch_app,
            commands::get_launch_at_login_enabled,
            commands::set_launch_at_login_enabled,
            commands::record_notification,
            commands::list_notifications,
            commands::clear_notifications,
            commands::log_error,
            commands::get_error_log_path,
            commands::reveal_error_log,
            companion::get_companion_enabled,
            companion::set_companion_enabled,
            companion::open_companion_settings,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|_app_handle, event| {
        // 退出前结束采集服务：它默认要等最后一个客户端空闲 20 秒才退出，期间会锁住
        // 安装目录里的 exe。用户退出后立刻手动安装时，安装器就会写文件失败。
        if matches!(&event, tauri::RunEvent::Exit) {
            runtime_process::terminate();
        }
        tray::on_run_event(event);
    });
}
