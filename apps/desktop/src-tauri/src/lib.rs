//! LoginFerry 桌面壳：只做 IPC 接线与桌面端配置持久化，不含任何账号业务逻辑。
//!
//! 查额、诊断、预热、切号、恢复、服务控制、账号槽位操作与终端/Chrome 打开全部经
//! `acct-transport` 调用目标机器上的 `acct --json`。本 crate 严禁依赖 `acct-core`。

pub mod commands;
mod desktop;
pub mod store;

#[cfg(test)]
mod test_support;

/// 启动 Tauri 应用并注册全部 IPC 命令。
pub fn run() {
    tauri::Builder::default()
        .setup(desktop::setup)
        .invoke_handler(tauri::generate_handler![
            desktop::desktop_info,
            desktop::check_desktop_update,
            desktop::install_desktop_update,
            commands::list_nodes,
            commands::upsert_node,
            commands::delete_node,
            commands::discover_nodes,
            commands::probe_nodes,
            commands::maintenance::probe_managed_node,
            commands::maintenance::backup_list,
            commands::maintenance::backup_action,
            commands::maintenance::desktop_resume_plan,
            commands::maintenance::desktop_resume,
            commands::import_discovered_nodes,
            commands::detect_local_acct,
            commands::fleet_refresh,
            commands::refresh_node,
            commands::refresh_node_state,
            commands::query_quota,
            commands::query_doctor,
            commands::warmup_codex,
            commands::schedule_warmup_status,
            commands::schedule_warmup_enable,
            commands::schedule_warmup_disable,
            commands::jobs_list,
            commands::jobs_resume,
            commands::wakeup_plan,
            commands::switch_codex,
            commands::switch_agy,
            commands::recover_node,
            commands::service_agy,
            commands::service_codex,
            commands::install_source,
            commands::install_remote_acct,
            commands::account_save,
            commands::automation::account_save_if_new,
            commands::automation::agy_retry_settings,
            commands::account_login,
            commands::list_node_accounts,
            commands::account_import,
            commands::account_verify,
            commands::account_rename,
            commands::account_remove,
            commands::open_node_terminal,
            commands::pick_filesystem_path,
            commands::list_chrome_profiles,
            commands::open_in_chrome_profile,
            commands::get_preferences,
            commands::update_preferences,
            commands::list_operations,
            commands::get_magpie_annotations,
            commands::save_magpie_annotations,
        ])
        .run(tauri::generate_context!())
        .expect("无法启动 LoginFerry（号渡）");
}
