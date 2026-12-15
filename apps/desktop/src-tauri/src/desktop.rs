//! 系统托盘与签名更新。仅使用打包时固定的发布源和公钥。
use crate::store::DesktopStore;
use base64::Engine;
use minisign_verify::PublicKey;
use serde::Serialize;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tauri::{
    ipc::Channel,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, WindowEvent,
};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

#[derive(Default)]
struct Updating(AtomicBool);

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn create_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "show", "打开 LoginFerry", true, None::<&str>)?;
    let exit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &exit])?;
    let Some(icon) = app.default_window_icon() else {
        return Err(tauri::Error::Io(std::io::Error::other("未找到托盘图标")));
    };
    TrayIconBuilder::with_id("account-switcher")
        .icon(icon.clone())
        .tooltip("LoginFerry（号渡）")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

#[derive(Serialize)]
pub struct DesktopInfo {
    pub version: String,
    pub tray: bool,
    pub updater: bool,
}

fn signed_source(config: &serde_json::Value) -> bool {
    let Ok(cfg) = serde_json::from_value::<tauri_plugin_updater::Config>(config.clone()) else {
        return false;
    };
    let Ok(public_key) = base64::engine::general_purpose::STANDARD.decode(cfg.pubkey.trim()) else {
        return false;
    };
    let Ok(public_key) = std::str::from_utf8(&public_key) else {
        return false;
    };
    PublicKey::decode(public_key).is_ok()
        && !cfg.endpoints.is_empty()
        && cfg.endpoints.iter().all(|url| {
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
        })
        && cfg.require_signed_version
        && !cfg.allow_downgrades
        && !cfg.dangerous_insecure_transport_protocol
        && !cfg.dangerous_accept_invalid_certs
        && !cfg.dangerous_accept_invalid_hostnames
}

pub fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let tray = create_tray(app).is_ok();
    // 只有可从托盘再次打开窗口时，才允许拦截关闭。
    if tray {
        if let Some(window) = app.get_webview_window("main") {
            let main = window.clone();
            window.on_window_event(move |event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let hide = DesktopStore::new()
                        .and_then(|store| store.preferences())
                        .is_ok_and(|preferences| preferences.close_to_tray);
                    if hide && main.hide().is_ok() {
                        api.prevent_close();
                    }
                }
            });
        }
    }
    let updater = app
        .config()
        .plugins
        .0
        .get("updater")
        .is_some_and(signed_source)
        && app
            .handle()
            .plugin(tauri_plugin_updater::Builder::new().build())
            .is_ok();
    app.manage(DesktopInfo {
        version: app.package_info().version.to_string(),
        tray,
        updater,
    });
    app.manage(Updating::default());
    Ok(())
}

#[tauri::command]
pub fn desktop_info(info: tauri::State<'_, DesktopInfo>) -> DesktopInfo {
    DesktopInfo {
        version: info.version.clone(),
        tray: info.tray,
        updater: info.updater,
    }
}

fn update_error(error: Error) -> String {
    match error {
        Error::Minisign(_)
        | Error::Base64(_)
        | Error::SignatureUtf8(_)
        | Error::MissingSignedVersion
        | Error::SignedVersionMismatch { .. } => {
            "更新签名与安装包或版本不符，已停止安装。请联系发布者。"
        }
        Error::Io(ref cause) if matches!(cause.raw_os_error(), Some(32 | 33 | 1618)) => {
            "其他进程或安装程序占用了文件。请完成其他安装，关闭多余窗口后重试。"
        }
        Error::Io(_) => "无法写入或启动安装程序。请关闭其他安装窗口，检查目录权限后重试。",
        Error::TargetNotFound(_) | Error::TargetsNotFound(_) => "尚未发布适用于此系统的安装包。",
        Error::Network(_) | Error::Reqwest(_) => "无法连接更新服务，请检查网络或稍后重试。",
        _ => "无法读取发布信息或安装包，请稍后重新检查。",
    }
    .into()
}

async fn latest(app: &AppHandle, timeout: Duration) -> Result<Option<Update>, String> {
    if !app.state::<DesktopInfo>().updater {
        return Err("此版本未配置签名更新。".into());
    }
    let next = app
        .updater_builder()
        .timeout(timeout)
        .build()
        .map_err(update_error)?
        .check()
        .await
        .map_err(update_error)?;
    if next.as_ref().is_some_and(|update| {
        update.download_url.scheme() != "https" || update.signature.trim().is_empty()
    }) {
        return Err("发布信息缺少 HTTPS 下载地址或签名，已停止更新。".into());
    }
    Ok(next)
}

#[tauri::command]
pub async fn check_desktop_update(app: AppHandle) -> Result<Option<String>, String> {
    Ok(latest(&app, Duration::from_secs(20))
        .await?
        .map(|value| value.version))
}

#[derive(Clone, Serialize)]
pub struct DownloadProgress {
    downloaded: usize,
    total: Option<u64>,
}

#[tauri::command(rename_all = "snake_case")]
pub async fn install_desktop_update(
    app: AppHandle,
    version: String,
    progress: Channel<DownloadProgress>,
) -> Result<(), String> {
    let lock = app.state::<Updating>();
    if lock.0.swap(true, Ordering::AcqRel) {
        return Err("正在更新，请等待当前安装完成。".into());
    }
    let result = async {
        // 重新读取已签名的指定版本，页面不能提供 URL、签名或安装参数。
        let update = latest(&app, Duration::from_secs(180))
            .await?
            .filter(|value| value.version == version)
            .ok_or("发布版本已变化，请重新检查更新。")?;
        let mut downloaded = 0;
        let mut reported = 0;
        update
            .download_and_install(
                |bytes, total| {
                    downloaded += bytes;
                    if downloaded - reported >= 256 * 1024 || Some(downloaded as u64) == total {
                        reported = downloaded;
                        let _ = progress.send(DownloadProgress { downloaded, total });
                    }
                },
                || {},
            )
            .await
            .map_err(update_error)
    }
    .await;
    lock.0.store(false, Ordering::Release);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn updater_requires_bundled_public_key_and_tls() {
        let test_key = base64::engine::general_purpose::STANDARD.encode(
            "untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe");
        let mut config = json!({"pubkey":test_key, "requireSignedVersion":true, "endpoints":["https://example.test/latest.json"],"windows":{"installMode":"passive"}});
        assert!(signed_source(&config));
        for field in [
            "allowDowngrades",
            "dangerousAcceptInvalidCerts",
            "dangerousAcceptInvalidHostnames",
            "dangerousInsecureTransportProtocol",
        ] {
            config[field] = json!(true);
            assert!(!signed_source(&config), "{field}");
            config[field] = json!(false);
        }
        config["requireSignedVersion"] = json!(false);
        assert!(!signed_source(&config));
        config["requireSignedVersion"] = json!(true);
        config["pubkey"] = json!(" ");
        assert!(!signed_source(&config));
        config["pubkey"] = json!("key");
        assert!(!signed_source(&config));
        config["pubkey"] = json!(test_key);
        config["endpoints"] = json!(["http://example.test/latest.json"]);
        assert!(!signed_source(&config));
        assert!(!signed_source(&json!({})));
    }
}
