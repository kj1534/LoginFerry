//! Native CPUI desktop composition; background work is owned by Model and services.
use crate::{
    host::{self, Host},
    model::{Model, Pending},
    ops::Ops,
    settings::Settings,
    updater::{UpdateState, Updater},
    workbench::Workbench,
};
use acct_transport::discovery::DeviceState;
use cpui::{App, AppControl, IconName, Ui, Window};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Page {
    Overview,
    Device(String),
    Settings,
}
pub struct DesktopApp {
    pub model: Model,
    workbench: Workbench,
    settings: Settings,
    ops: Ops,
    host: Option<Host>,
    updater: Updater,
    page: Page,

    update_job: Option<Pending<()>>,
    install_in_flight: bool,
    auto_update_checked: bool,
}
impl DesktopApp {
    pub fn new(demo: bool, host: Option<Host>) -> Self {
        Self {
            model: Model::new(demo),
            workbench: Workbench::default(),
            settings: Settings::default(),
            ops: Ops::default(),
            host,
            updater: Updater::new(demo),
            page: Page::Overview,

            update_job: None,
            install_in_flight: false,
            auto_update_checked: false,
        }
    }
    fn start_update(&mut self, action: UpdateAction) {
        if self.update_job.is_some() {
            return;
        }
        if !self.updater.enabled() {
            self.model.report("此安装包未配置可验证的桌面更新源。");
            return;
        }
        let installing = matches!(&action, UpdateAction::Install(_));
        if installing && !self.model.can_exit() {
            self.model
                .report("请等待设备操作和额度历史清理完成后再安装更新。");
            return;
        }
        let updater = self.updater.clone();
        let result = match action {
            UpdateAction::Check => self.model.spawn_background(move || updater.check()),
            UpdateAction::Download(version) => self
                .model
                .spawn_background(move || updater.download(&version)),
            UpdateAction::Install(version) => {
                self.model.spawn(None, move || updater.install(&version))
            }
        };
        match result {
            Ok(job) => {
                self.update_job = Some(job);
                self.install_in_flight = installing;
            }
            Err(e) => self.model.report(e),
        }
    }
    fn sidebar(&mut self, ui: &mut Ui<'_>) {
        ui.column().w_fill().gap(4).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let theme = ui.theme();
                ui.column()
                    .w(32)
                    .h(32)
                    .items_center()
                    .justify_center()
                    .bg(theme.accent)
                    .rounded(8)
                    .children(|ui| {
                        ui.icon(IconName::ArrowLeftRight)
                            .size(19)
                            .text_color(theme.accent_foreground);
                    });
                ui.column().w_fill().children(|ui| {
                    ui.text("LoginFerry").font_bold().text_size(19).truncate();
                });
            });
            ui.separator();
            ui.sidebar_item(&mut self.page, Page::Overview, "设备总览")
                .icon(IconName::Home);
            ui.sidebar_label("设备");
        });
        ui.scroll().w_fill().h_fill().children(|ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                for node in &self.model.nodes {
                    let state = self.model.snapshot(&node.id).map(|s| s.connectivity.state);
                    let badge = if !node.enabled {
                        "已停用"
                    } else {
                        match state {
                            Some(DeviceState::Ready) => "在线",
                            Some(DeviceState::MissingAcct) => "待安装",
                            Some(DeviceState::Unreachable) => "离线",
                            Some(DeviceState::AcctError) => "异常",
                            None => "待刷新",
                        }
                    };
                    ui.sidebar_item(&mut self.page, Page::Device(node.id.clone()), &node.name)
                        .icon(match &node.target {
                            acct_transport::NodeTarget::Local => IconName::Monitor,
                            acct_transport::NodeTarget::Wsl { .. } => IconName::Terminal,
                            acct_transport::NodeTarget::Ssh { .. } => IconName::Server,
                        })
                        .badge(badge);
                }
                if self.model.nodes.is_empty() {
                    ui.text("暂无设备").muted();
                }
            });
        });
        ui.separator();
        ui.sidebar_item(&mut self.page, Page::Settings, "设置")
            .icon(IconName::Settings);
        if self.model.history_needs_retry() && ui.button("重试清理旧额度记录").w_fill().clicked()
        {
            self.model.retry_history_write();
        }
        if ui
            .button("刷新设备状态")
            .w_fill()
            .tooltip("刷新所有启用设备的连接、当前登录和账号名单；不直接查额度。")
            .aria_description("刷新所有启用设备的连接、当前登录和账号名单；不直接查额度。")
            .disabled(self.model.loading)
            .clicked()
        {
            self.model.refresh();
        }
        let update_label = match self.updater.state() {
            UpdateState::Available { .. } => "有可用更新",
            UpdateState::Downloading { .. } => "正在下载更新",
            UpdateState::Downloaded { .. } => "安装已下载的更新",
            UpdateState::InstallBlocked { .. } => "更新待处理",
            UpdateState::Installing { .. } => "正在安装更新",
            _ => "桌面更新",
        };
        if ui.button(update_label).w_fill().clicked() {
            ui.open_dialog("desktop-update");
        }
        ui.text(format_args!("v{}", env!("CARGO_PKG_VERSION")))
            .muted()
            .text_sm();
        if self.model.demo {
            ui.badge("隔离演示");
        }
    }
    fn update_dialog(&mut self, ui: &mut Ui<'_>) {
        let state = self.updater.state();
        ui.dialog("desktop-update")
            .title("桌面更新")
            .children(|ui| {
                ui.column().w_fill().gap(12).children(|ui| {
                    ui.text(format_args!("当前版本  {}", env!("CARGO_PKG_VERSION")))
                        .font_bold();
                    if !self.updater.enabled() {
                        ui.text("此安装包未配置签名更新，或当前不是受支持的安装包类型。")
                            .muted();
                    }
                    let working = self.update_job.is_some();
                    match &state {
                        UpdateState::Idle => {
                            ui.text("检查是否存在已签名的新版本。").muted();
                        }
                        UpdateState::Checking => {
                            ui.text("正在检查新版本…");
                            ui.progress(None);
                        }
                        UpdateState::Available { version } => {
                            ui.text(format_args!("发现新版本 v{version}")).font_bold();
                            ui.text("下载完成并验证签名后，再由你选择是否安装。")
                                .muted();
                            if ui.button("下载更新").primary().disabled(working).clicked() {
                                self.start_update(UpdateAction::Download(version.clone()));
                            }
                        }
                        UpdateState::Downloading {
                            version,
                            downloaded,
                            total,
                        } => {
                            ui.text(format_args!("正在下载 v{version}"));
                            let fraction = total
                                .filter(|v| *v > 0)
                                .map(|v| (*downloaded as f64 / v as f64).clamp(0.0, 1.0));
                            ui.progress(fraction).w_fill();
                            ui.text(format_args!("已下载 {} MiB", downloaded / 1024 / 1024))
                                .muted();
                            ui.text("关闭此窗口不会中断下载。").muted();
                        }
                        UpdateState::Downloaded { version } => {
                            ui.text(format_args!("v{version} 下载完成，签名已校验。"))
                                .font_bold();
                            ui.text(
                                "安装将退出当前程序，安装器会尝试重新打开应用。请先完成设备操作。",
                            )
                            .muted();
                            if ui
                                .button("安装更新")
                                .primary()
                                .disabled(working || !self.model.can_exit())
                                .clicked()
                            {
                                self.start_update(UpdateAction::Install(version.clone()));
                            }
                        }
                        UpdateState::InstallBlocked { version, message } => {
                            ui.text(format_args!("v{version} 已下载；安装前检查未通过。")).font_bold();
                            ui.text(message).w_fill().selectable();
                            ui.text("核对原状态后可以重试；将重新检查发布信息、签名及安装前条件，不会自动启动安装器。").muted().w_fill();
                            if ui.button("重试安装已下载包").primary()
                                .disabled(working || !self.model.can_exit()).clicked() {
                                self.start_update(UpdateAction::Install(version.clone()));
                            }
                        }
                        UpdateState::Installing { version } => {
                            ui.text(format_args!("正在重新验证并安装 v{version}…"));
                            ui.progress(None);
                        }
                        UpdateState::Launched => {
                            ui.text("已启动安装程序，正在退出 LoginFerry。");
                        }
                        UpdateState::Error { message } => {
                            ui.text(message).muted();
                        }
                    }
                    ui.row().w_fill().justify_end().gap(8).children(|ui| {
                        if ui
                            .button("检查更新")
                            .disabled(working || !self.updater.enabled())
                            .clicked()
                        {
                            self.start_update(UpdateAction::Check);
                        }
                        if ui.button("关闭").clicked() {
                            ui.close_dialog("desktop-update");
                        }
                    });
                });
            });
    }
}
enum UpdateAction {
    Check,
    Download(String),
    Install(String),
}
impl App for DesktopApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        self.model.set_foreground(ui.window_focused());
        if self.install_in_flight {
            ui.column().fill().p(24).gap(14).children(|ui| {
                ui.heading("正在准备安装更新");
                ui.text("正在重新检查发布信息与安装包签名。此时不会执行其他设备操作。");
                ui.progress(None).w_fill();
            });
            return;
        }
        // Clear a deleted device route rather than reuse another row's identity.
        if let Page::Device(id) = &self.page {
            if !self.model.nodes.iter().any(|n| &n.id == id) {
                self.page = Page::Overview;
            }
        }
        ui.column().fill().gap(0).children(|ui| {
            ui.row().w_fill().h_fill().gap(0).children(|ui| {
                ui.column()
                    .w(206)
                    .h_fill()
                    .p(12)
                    .gap(8)
                    .bg_muted()
                    .children(|ui| self.sidebar(ui));
                self.model.selected = match &self.page {
                    Page::Device(id) => Some(id.clone()),
                    _ => None,
                };
                ui.column()
                    .fill()
                    .p(12)
                    .gap(8)
                    .children(|ui| match self.page {
                        Page::Settings => self.settings.render(ui, &mut self.model),
                        _ => self.workbench.render(ui, &mut self.model),
                    });
            });
            if let Some(id) = self.workbench.take_agy_saved_targets_request() {
                self.ops.open_agy_saved_targets(&mut self.model, id);
            } else if let Some(id) = self.workbench.take_repair_request() {
                self.ops.open_issues(id);
            }
            ui.separator();
            ui.column()
                .w_fill()
                .px(12)
                .py(6)
                .gap(4)
                .bg_muted()
                .children(|ui| {
                    // Ops owns expansion and auto-expansion on new issues. Keep
                    // its status strip visible even when details are collapsed.
                    if self.model.loading || self.model.notice.is_some() {
                        ui.row().w_fill().gap(8).children(|ui| {
                            if self.model.loading {
                                ui.text("正在刷新…").muted().text_sm();
                            }
                            if let Some(notice) = self.model.notice.as_ref() {
                                ui.text(notice).truncate().text_sm().selectable();
                                if ui.button("复制提示").small().ghost().clicked() {
                                    ui.copy_text(acct_transport::redact::redact_text(notice, &[]));
                                }
                            }
                            ui.spacer();
                            if self.model.notice.is_some()
                                && ui.button("清除提示").small().clicked()
                            {
                                self.model.notice = None;
                            }
                        });
                    }
                    ui.column()
                        .w_fill()
                        .h(if self.ops.expanded() { 280.0 } else { 34.0 })
                        .children(|ui| self.ops.render(ui, &mut self.model));
                });
        });
        self.workbench.overlays(ui, &mut self.model);
        self.update_dialog(ui);
    }
    fn update(&mut self, app: &mut AppControl<'_>) {
        let waker = app.waker();
        self.updater.set_waker(waker.clone());
        self.model.update(waker);
        self.workbench.update(&mut self.model);
        self.settings
            .update(&mut self.model, self.page == Page::Settings);
        self.ops.update(&mut self.model);
        if let Some(result) = self.update_job.as_mut().and_then(Pending::poll) {
            self.update_job = None;
            self.install_in_flight = false;
            if let Err(e) = result {
                self.model.report(e);
            }
        }
        if matches!(self.updater.state(), UpdateState::Launched) && self.model.can_exit() {
            app.quit();
            return;
        }
        if !self.auto_update_checked && !self.model.loading {
            self.auto_update_checked = true;
            if self.model.preferences.check_updates && self.updater.enabled() {
                self.start_update(UpdateAction::Check);
            }
        }
        if let Some(host) = self.host.as_mut() {
            if host.update(app) {
                if self.model.can_exit() {
                    app.quit();
                } else {
                    self.model.report("当前操作尚未完成，请稍后退出。");
                    app.focus_window(Window::MAIN);
                }
            }
        }
        if app.windows().is_empty() && self.model.can_exit() {
            app.quit();
        }
    }
    fn close_requested(&mut self, window: Window) -> bool {
        let allowed = self
            .host
            .as_mut()
            .is_none_or(|host| host.close_requested(window, self.model.preferences.close_to_tray));
        if !allowed {
            self.model.set_foreground(false);
            return false;
        }
        if !self.model.can_exit() {
            self.model.report("当前设备操作尚未完成，请稍后关闭。");
            return false;
        }
        true
    }
}
pub fn run(demo: bool) -> Result<(), String> {
    let Some(host) = Host::acquire(demo)? else {
        return Ok(());
    };
    cpui::run(
        host::window_options(demo),
        DesktopApp::new(demo, Some(host)),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui_test::{Harness, Role, Setup};

    fn harness(w: f32, h: f32, scale: f32, dark: bool) -> Harness<DesktopApp> {
        let opts = host::window_options(true);
        let theme = if dark { opts.themes.1 } else { opts.themes.0 };
        Harness::with(
            Setup::new().size(w, h).scale(scale).theme(theme),
            DesktopApp::new(true, None),
        )
    }
    fn capture(h: &Harness<DesktopApp>, name: &str) {
        let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        assert!(dir.is_dir(), "capture directory must already exist");
        let image = h.snapshot();
        let rgba = image
            .pixels
            .iter()
            .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
            .collect::<Vec<_>>();
        std::fs::write(
            dir.join(format!("{name}.png")),
            cpui_render::png::encode(image.width, image.height, &rgba),
        )
        .unwrap();
    }
    fn in_view(element: cpui_test::Element, w: f32, h: f32) {
        let r = element.rect();
        assert!(
            r.w > 0.0
                && r.h > 0.0
                && r.x >= -1.0
                && r.y >= -1.0
                && r.x + r.w <= w + 1.0
                && r.y + r.h <= h + 1.0,
            "widget {:?} clipped: {:?}",
            element.name(),
            r
        );
    }
    #[test]
    fn account_actions_remain_reachable_in_keyboard_list_order() {
        let mut a = harness(1200., 780., 1., false);
        a.click(Role::Link, "本机 · Windows");
        let mut rows = Vec::new();
        // Native demo allows navigation and opening menus, but no account writes.
        for _ in 0..60 {
            a.key(cpui::Key::Tab);
            if let Some(focus) = a.focused().filter(|focus| focus.name() == Some("更多")) {
                let y = focus.rect().y;
                if !rows.contains(&y) {
                    rows.push(y);
                }
                if rows.len() >= 3 {
                    break;
                }
            }
        }
        assert_eq!(rows.len(), 3);
        assert!(
            rows.windows(2).all(|pair| pair[0] < pair[1]),
            "account action focus order: {rows:?}"
        );
    }

    #[test]
    fn account_hierarchy_uses_peer_provider_headings_and_visibly_nested_scopes() {
        for (w, h) in [(900., 600.), (1200., 780.)] {
            for dark in [false, true] {
                let theme = if dark { "dark" } else { "light" };
                let name = format!("hierarchy-{w:.0}x{h:.0}-{theme}");
                let mut a = harness(w, h, 1., dark);
                a.click(Role::Link, "本机 · Windows");
                a.frame();
                let codex = a.get(Role::Heading, "Codex").rect();
                let shared = a.get(Role::Heading, "桌面与 CLI 共用").rect();
                let independent = a.get(Role::Heading, "独立 CLI 账号").rect();
                let primary = a.get(Role::Label, "primary").rect();
                let backup = a.get(Role::Label, "backup").rect();
                assert!(codex.h > shared.h && shared.h >= primary.h);
                assert!(shared.x >= codex.x + 12. && independent.x == shared.x);
                assert!(primary.x >= shared.x + 8.);
                assert!(
                    codex.y < shared.y
                        && shared.y < primary.y
                        && primary.y < backup.y
                        && backup.y < independent.y
                );
                in_view(a.get(Role::Heading, "Codex"), w, h);
                in_view(a.get(Role::Heading, "独立 CLI 账号"), w, h);
                let saved = a
                    .all(Role::Button)
                    .into_iter()
                    .find(|e| e.name() == Some("当前登录已保存"))
                    .unwrap();
                in_view(saved, w, h);
                in_view(a.get(Role::Button, "添加账号"), w, h);
                assert!(a.find(Role::Button, "添加独立账号").is_none());
                capture(&a, &name);
                // Compact viewport displays the AGY section below the Codex section.
                // Scroll the real list instead of switching tabs or altering the fixture.
                if w == 900. {
                    a.scroll_at((w * 0.80, h * 0.72), 0., 480.);
                    a.frame();
                    let agy = a.get(Role::Heading, "AGY").rect();
                    assert!((agy.x - codex.x).abs() < 1.);
                    in_view(a.get(Role::Heading, "AGY"), w, h);
                    in_view(a.get(Role::Label, "gemini"), w, h);
                    capture(&a, &format!("{name}-scrolled"));
                } else {
                    let agy = a.get(Role::Heading, "AGY").rect();
                    assert!((agy.x - codex.x).abs() < 1. && (agy.h - codex.h).abs() < 1.);
                    assert!(agy.y > independent.y);
                    in_view(a.get(Role::Heading, "AGY"), w, h);
                    in_view(a.get(Role::Label, "gemini"), w, h);
                }
            }
        }
    }

    #[test]
    fn native_reset_cards_show_verified_positive_details_without_opening_overlay() {
        use acct_protocol::{AccountProvider, AccountScope, CodexQuotaSource, ResetCredits};
        use serde_json::json;

        let (w, h) = (1200., 780.);
        let mut a = harness(w, h, 1., false);
        let install = |app: &mut DesktopApp, receipt: ResetCredits| {
            // Modify only the isolated, explicit demo fixture owned by this test.
            // Both roster and quota receipt already refer to the same synthetic slot.
            let snap = app.model.snapshots.get_mut("demo-local").unwrap();
            let account = crate::quota_history::unique_row(
                snap,
                AccountProvider::Codex,
                Some(AccountScope::Desktop),
                "primary",
            )
            .unwrap()
            .clone();
            let data = snap.quota.data.as_mut().unwrap();
            let q = data
                .codex
                .iter_mut()
                .find(|q| q.alias == account.alias && Some(q.scope) == account.scope)
                .unwrap();
            assert!(crate::quota_history::codex_receipt_binding(&account, q).is_ok());
            q.source = CodexQuotaSource::LiveHttp;
            q.snapshot_at = Some("2026-12-28T05:00:00Z".into());
            q.rate_limit_reset_credits = Some(receipt);
        };
        let available = json!({
            "name":"Full reset (Weekly + 5 hr)",
            "reset_type":"codex_rate_limits",
            "status":"available",
            "granted_at":"2026-12-26T10:00:00Z",
            "expires_at":"2027-01-26T10:00:00Z",
            "description":"Ready to redeem"
        });
        install(
            &mut a.app,
            serde_json::from_value(json!({
                "available_count":2, "total_earned_count":3,
                "details_snapshot_at":"2026-12-28T05:00:03Z",
                "credits":[available.clone(),{
                    "name":"Full reset (Weekly + 5 hr)",
                    "reset_type":"codex_rate_limits",
                    "status":"available",
                    "granted_at":"2026-12-27T10:00:00Z",
                    "expires_at":null,"expiry_status":"never"
                }]
            }))
            .unwrap(),
        );
        a.click(Role::Link, "本机 · Windows");
        a.click(Role::Tab, "Codex");
        a.frame();
        let expect_visible = |a: &Harness<DesktopApp>, text: &str| {
            let e = a
                .all(Role::Label)
                .into_iter()
                .find(|e| e.name().is_some_and(|s| s.contains(text)))
                .unwrap_or_else(|| panic!("missing visible label {text}"));
            in_view(e, w, h);
        };
        let positive = [
            "重置卡：2 次可用 · 累计获得 3 次",
            "ChatGPT 重置卡明细接口",
            "完整重置（7 天 + 5 小时）",
            "可用 ·",
            "获得时间：",
            "到期",
            "无到期期限",
            "官方说明：可兑换",
        ];
        for text in positive {
            expect_visible(&a, text);
        }
        let image = a.snapshot();
        assert_eq!((image.width, image.height), (1200, 780));
        capture(&a, "reset-cards-1200x780-light");

        // Repeat the identical rendering route with a later count-only/partial
        // receipt and a sanitized failure; no network transport is invoked.
        let mut partial = available;
        partial["expires_at"] = serde_json::Value::Null;
        partial["expiry_status"] = json!("not_provided");
        install(&mut a.app, serde_json::from_value(json!({
            "available_count":2, "credits":[partial],
            "details_error":{"code":"QUOTA_FORBIDDEN","message":"synthetic fixture", "details":{"http_status":403}}
        })).unwrap());
        a.frame();
        for text in [
            "重置卡：2 次可用",
            "ChatGPT 用量接口",
            "未提供到期时间",
            "还有 1 次可用重置未提供对应逐卡明细",
            "服务端拒绝读取（HTTP 403）",
        ] {
            expect_visible(&a, text);
        }
        assert!(a.find(Role::Label, "部分明细未返回").is_none());
        capture(&a, "reset-cards-partial-1200x780-light");
    }

    #[test]
    fn native_shell_routes_across_viewports_and_themes() {
        for (w, h, scale, dark) in [
            (900., 600., 1., false),
            (960., 640., 1.25, false),
            (1000., 640., 1., true),
            (1200., 780., 1., false),
            (1280., 840., 1.25, true),
        ] {
            let mut a = harness(w, h, scale, dark);
            for name in [
                "设备总览",
                "本机 · Windows",
                "开发环境 · WSL",
                "远端服务器",
                "待配置设备",
                "设置",
            ] {
                in_view(a.get(Role::Link, name), w, h);
            }
            in_view(a.get(Role::Button, "桌面更新"), w, h);
            in_view(a.get(Role::Button, "运维详情"), w, h);
            if w == 1200. {
                capture(&a, "overview-1200x780-light");
            }
            if w == 900. {
                capture(&a, "overview-900x600-light");
            }
            if dark && w == 1280. {
                capture(&a, "overview-1280x840-dark-125");
            }
            if w == 900. || w == 1200. {
                a.click(Role::Button, "批量切号预检");
                assert!(a.get(Role::Button, "预检所选设备").node.is_disabled());
                if w == 900. {
                    capture(&a, "batch-preview-900x600-light");
                } else {
                    capture(&a, "batch-preview-1200x780-light");
                }
                a.click(Role::Button, "返回账号总览");
            }
            a.click(Role::Link, "本机 · Windows");
            assert_eq!(a.app.model.selected.as_deref(), Some("demo-local"));
            if w == 1200. {
                capture(&a, "device-1200x780-light");
            }
            // Filtered account views expose all four AGY windows at the small viewport,
            // independently of the long overview list's vertical scroll position.
            a.click(Role::Tab, "AGY");
            in_view(a.get(Role::Button, "刷新额度"), w, h);
            if w == 900. {
                capture(&a, "agy-900x600-light");
            }
            if w == 1200. {
                capture(&a, "agy-1200x780-light");
            }
            if dark && w == 1280. {
                capture(&a, "agy-1280x840-dark-125");
            }
            a.click(Role::Tab, "Codex");
            in_view(a.get(Role::Button, "刷新额度"), w, h);
            if w == 900. {
                capture(&a, "codex-900x600-light");
            }
            a.click(Role::Link, "设置");
            assert_eq!(a.app.page, Page::Settings);
            in_view(a.get(Role::Button, "纳管设备"), w, h);
            if w == 900. {
                capture(&a, "settings-900x600-light");
            }
            a.click(Role::Button, "自动化");
            assert!(a.find(Role::Label, "当前已生效的自动保存").is_some());
            assert_eq!(
                a.all(Role::Label)
                    .iter()
                    .filter(|e| e.name() == Some("已关闭"))
                    .count(),
                2
            );
            if w == 900. {
                capture(&a, "settings-automation-900x600-light");
            }
            if w == 1200. {
                capture(&a, "settings-automation-1200x780-light");
            }
            // Exercise the enabled status and retry affordance only in the isolated demo.
            // No preference is saved and the actual retry remains disabled.
            a.app.model.preferences.auto_save_logins = true;
            a.frame();
            assert_eq!(
                a.all(Role::Label)
                    .iter()
                    .filter(|e| e.name() == Some("演示模式，不执行"))
                    .count(),
                2
            );
            let retry = a.get(Role::Button, "重新检查本机登录");
            assert!(retry.node.is_disabled());
            assert!(retry
                .node
                .description()
                .is_some_and(|text| text.contains("先重读本机状态")));
            in_view(retry, w, h);
            if w == 900. {
                capture(&a, "settings-automation-900x600-enabled-demo-light");
            }
            if w == 1200. {
                capture(&a, "settings-automation-1200x780-enabled-demo-light");
            }
            a.app.model.preferences.auto_save_logins = false;
            a.click(Role::Link, "设备总览");
            assert_eq!(a.app.page, Page::Overview);
        }
    }
    #[test]
    fn native_update_and_ops_entries_are_reachable_in_demo() {
        let mut a = harness(1200., 780., 1., false);
        a.click(Role::Button, "桌面更新");
        let check = a.get(Role::Button, "检查更新");
        assert!(
            check.node.is_disabled(),
            "demo must not contact real update source"
        );
        capture(&a, "update-dialog-demo");
        a.click(Role::Button, "关闭");
        a.click(Role::Button, "运维详情");
        assert!(a.app.ops.expanded());
        capture(&a, "ops-expanded-demo");
        a.click(Role::Button, "收起");
        assert!(!a.app.ops.expanded());
    }
    #[test]
    fn agy_conflict_opens_actionable_recovery_panel_in_compact_view() {
        let mut a = harness(900., 600., 1., false);
        let snapshot = a.app.model.snapshots.get_mut("demo-local").unwrap();
        let details = serde_json::json!({"agy_conflicts":[{"left":"unified_cli","right":"unified_desktop","reasons":["refresh_grant_mismatch","billing_route_mismatch"]}],"upstream_debug":"SYNTHETIC_SECRET_CANARY_NEVER_COPY"});
        snapshot.status.data.as_mut().unwrap().providers.agy.error =
            acct_protocol::agy_status_error_with_details(
                acct_protocol::error_codes::PREFLIGHT_BLOCKED,
                Some(&details),
            );
        a.click(Role::Link, "本机 · Windows");
        a.click(Role::Tab, "AGY");
        a.frame();
        let open = a.get(Role::Button, "打开恢复与体检");
        in_view(open, 900., 600.);
        assert!(a.find(Role::Button, "复制 AGY 诊断").is_some());
        let copied = a
            .click(Role::Button, "复制 AGY 诊断")
            .clipboard
            .expect("copy dispatch");
        for text in [
            "本机 · Windows",
            "AGY 最近读取",
            "PREFLIGHT_BLOCKED",
            "刷新授权不同",
            "计费方式不一致",
            "恢复与体检",
            "不要",
        ] {
            // "不要" may be rendered as an equivalent explicit prohibition:
            // require the actual "名单未知时不新增" text for this case.
            if text != "不要" {
                assert!(copied.contains(text), "{text}");
            }
        }
        assert!(copied.contains("名单未知时不新增"));
        assert!(!copied.contains("SYNTHETIC_SECRET_CANARY"));
        // The actual CPUI keyboard activates the focused copy button, not an
        // OS clipboard. A separate synthetic multiline control receives paste.
        use cpui::{Key, Shortcut};
        for _ in 0..64 {
            if a.focused()
                .and_then(|e| e.name().map(str::to_owned))
                .as_deref()
                == Some("复制 AGY 诊断")
            {
                break;
            }
            a.key(Key::Tab);
        }
        assert_eq!(
            a.focused()
                .and_then(|e| e.name().map(str::to_owned))
                .as_deref(),
            Some("复制 AGY 诊断")
        );
        let key_copy = a.key(Key::Enter).clipboard.expect("keyboard copy dispatch");
        assert_eq!(key_copy, copied);
        struct PasteProbe(String);
        impl cpui::App for PasteProbe {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                ui.field("诊断剪贴板测试").children(|ui| {
                    ui.textarea(&mut self.0).w_fill();
                });
            }
        }
        let mut paste = Harness::new(PasteProbe(String::new()));
        paste.click(Role::MultilineTextInput, "诊断剪贴板测试");
        paste.ctx.input.text.push_str(&key_copy);
        paste.shortcut(Shortcut::command('v'));
        assert_eq!(paste.app.0, key_copy);
        capture(&a, "agy-conflict-workbench-900x600");
        let codex_rev = a
            .app
            .model
            .provider_revision("demo-local", acct_protocol::AccountProvider::Codex);
        let codex_rows = a.app.model.snapshots["demo-local"].accounts.data.clone();
        a.click(Role::Button, "打开恢复与体检");
        a.frame();
        assert!(a.app.ops.expanded());
        let doctor = a.get(Role::Button, "Windows 凭据体检");
        let candidates = a.get(Role::Button, "读取已保存的恢复候选");
        in_view(doctor, 900., 600.);
        in_view(candidates, 900., 600.);
        assert!(
            a.get(Role::Button, "读取已保存的恢复候选")
                .node
                .is_disabled(),
            "demo must not read real vault"
        );
        capture(&a, "agy-conflict-recovery-900x600");
        a.click(Role::Button, "收起");
        assert_eq!(a.app.page, Page::Device("demo-local".into()));
        assert!(a.find(Role::Button, "打开恢复与体检").is_some());
        assert_eq!(
            a.app
                .model
                .provider_revision("demo-local", acct_protocol::AccountProvider::Codex),
            codex_rev
        );
        assert_eq!(
            a.app.model.snapshots["demo-local"].accounts.data,
            codex_rows
        );
    }
}
