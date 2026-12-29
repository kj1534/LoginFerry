use super::*;
use crate::{
    commands::{self, LocalAcctProbe, MagpieAnnotationsSaveRequest, PickPathKind},
    store::{DesktopPreferences, MagpieAnnotationsState},
};
use acct_transport::chrome::ChromeProfileInfo;

#[derive(Clone, Default, PartialEq, Eq)]
struct Form {
    bin: String,
    repo: String,
    annotations: String,
    timeout: String,
    offline: bool,
    profiles: BTreeMap<String, String>,
}
use std::collections::BTreeMap;
impl Form {
    fn read(p: &DesktopPreferences) -> Self {
        Self {
            bin: p.local_acct_bin.clone().unwrap_or_default(),
            repo: p.release_repo.clone().unwrap_or_default(),
            annotations: p.magpie_annotations_path.clone().unwrap_or_default(),
            timeout: p.default_quota_timeout_secs.to_string(),
            offline: p.offline_codex_fallback,
            profiles: p.chrome_profile_overrides.clone(),
        }
    }
    fn apply(&self, mut p: DesktopPreferences) -> Result<DesktopPreferences, String> {
        p.default_quota_timeout_secs = self
            .timeout
            .parse::<u64>()
            .ok()
            .filter(|n| (5..=120).contains(n))
            .ok_or("额度超时须为 5 到 120 秒的整数。")?;
        p.local_acct_bin = path_value(&self.bin);
        p.magpie_annotations_path = path_value(&self.annotations);
        p.release_repo = optional(&self.repo);
        p.offline_codex_fallback = self.offline;
        p.chrome_profile_overrides = self.profiles.clone();
        Ok(p)
    }
}
fn path_value(text: &str) -> Option<String> {
    (!text.trim().is_empty()).then(|| text.to_owned())
}

#[derive(Clone, Default, PartialEq, Eq)]
struct AutomationForm {
    quota: bool,
    interval: String,
    autosave: bool,
    tray: bool,
    updates: bool,
}
impl AutomationForm {
    fn read(p: &DesktopPreferences) -> Self {
        Self {
            quota: p.auto_quota,
            interval: p.quota_interval_mins.to_string(),
            autosave: p.auto_save_logins,
            tray: p.close_to_tray,
            updates: p.check_updates,
        }
    }
    fn apply(&self, mut p: DesktopPreferences) -> Result<DesktopPreferences, String> {
        if self.quota {
            p.quota_interval_mins = self
                .interval
                .parse::<u32>()
                .ok()
                .filter(|n| (5..=1440).contains(n))
                .ok_or("查额度间隔须为 5 到 1440 分钟的整数。")?;
        }
        p.auto_quota = self.quota;
        p.auto_save_logins = self.autosave;
        p.close_to_tray = self.tray;
        p.check_updates = self.updates;
        Ok(p)
    }
}

#[derive(Default)]
pub(super) struct Preferences {
    task: Task<Reply>,
    form_base: Option<Form>,
    auto_base: Option<AutomationForm>,
    form: Form,
    auto: AutomationForm,
    probe: Option<LocalAcctProbe>,
    profiles: Vec<ChromeProfileInfo>,
    email: String,
    directory: String,
    annotation: Option<MagpieAnnotationsState>,
    annotation_text: String,
    editing: bool,
}
enum Reply {
    Saved(DesktopPreferences, bool),
    Probe(LocalAcctProbe),
    Picked(bool, Option<String>),
    Profiles(Vec<ChromeProfileInfo>),
    Annotation(MagpieAnnotationsState, bool),
}

impl Preferences {
    fn initialize(&mut self, p: &DesktopPreferences) {
        if self
            .form_base
            .as_ref()
            .is_none_or(|base| base == &self.form)
        {
            self.form = Form::read(p);
            self.form_base = Some(self.form.clone());
        }
        if self
            .auto_base
            .as_ref()
            .is_none_or(|base| base == &self.auto)
        {
            self.auto = AutomationForm::read(p);
            self.auto_base = Some(self.auto.clone());
        }
    }
    pub(super) fn update(&mut self, model: &mut Model) {
        if let Some(reply) = self.task.poll(model) {
            match reply {
                Reply::Saved(p, automatic) => {
                    model.preferences = p.clone();
                    if automatic {
                        self.auto = AutomationForm::read(&p);
                        self.auto_base = Some(self.auto.clone());
                    } else {
                        self.form = Form::read(&p);
                        self.form_base = Some(self.form.clone());
                        self.annotation = None;
                        self.editing = false;
                    }
                    self.task.message = Some("设置已保存。".into());
                    model.report("设置已保存。");
                    model.refresh();
                }
                Reply::Probe(p) => self.probe = Some(p),
                Reply::Picked(annotation, path) => {
                    if let Some(path) = path {
                        if annotation {
                            self.form.annotations = path;
                        } else {
                            self.form.bin = path;
                        }
                    }
                }
                Reply::Profiles(profiles) => self.profiles = profiles,
                Reply::Annotation(state, saving) => {
                    if let Some(error) = state.error.clone() {
                        self.task.message = Some(error);
                    } else if saving {
                        self.task.message = Some("标注已保存。".into());
                        model.report("Magpie 标注已保存。");
                        self.editing = false;
                        model.refresh();
                    }
                    self.annotation_text = state.text.clone();
                    self.annotation = Some(state);
                }
            }
        }
    }
    fn save(&mut self, model: &Model, automatic: bool) {
        // Apply only the fields on this form to the latest confirmed preferences.
        let current = model.preferences.clone();
        let current_form_changed = if automatic {
            self.auto_base.as_ref() != Some(&AutomationForm::read(&current))
        } else {
            self.form_base.as_ref() != Some(&Form::read(&current))
        };
        if current_form_changed {
            self.task.message = Some("已保存的设置发生变化，请先放弃旧草稿并重新编辑。".into());
            return;
        }
        let next = if automatic {
            self.auto.apply(current.clone())
        } else {
            self.form.apply(current.clone())
        };
        match next {
            Err(error) => self.task.message = Some(error),
            Ok(next) => self.task.start(model, None, "保存设置", move || {
                if commands::get_preferences()? != current {
                    return Err("桌面偏好已变化，请重新读取后再保存。".into());
                }
                Ok(Reply::Saved(commands::update_preferences(next)?, automatic))
            }),
        }
    }
    pub(super) fn render_automation(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        if model.loading && self.auto_base.is_none() && !model.demo {
            ui.text("正在读取桌面设置…").muted();
            return;
        }
        self.initialize(&model.preferences);
        let busy = self.task.active() || blocked(model, None);
        ui.heading("自动化与后台运行");
        ui.checkbox(&mut self.auto.quota, "自动查额度")
            .disabled(busy);
        ui.text("启动时查询；回到前台时只补查到期账号。")
            .muted()
            .w_fill();
        if self.auto.quota {
            field(ui, "查询间隔（5–1440 分钟）", &mut self.auto.interval, busy);
        }
        ui.checkbox(&mut self.auto.autosave, "自动保存本机新登录")
            .disabled(busy);
        ui.text("仅记录本机 Codex 共用登录与 AGY 登录；不覆盖待应用的新授权，不保存远端或独立 CLI 账号。")
            .muted()
            .w_fill();
        ui.column()
            .w_fill()
            .bg_surface()
            .bordered()
            .rounded_md()
            .p(8)
            .gap(4)
            .children(|ui| {
                ui.row().w_fill().items_center().gap(6).children(|ui| {
                    ui.text("当前已生效的自动保存").font_semibold();
                    ui.spacer();
                    if model.preferences.auto_save_logins
                        && ui
                            .button("重新检查本机登录")
                            .small()
                            .outline()
                            .tooltip("先重读本机状态，再检查可安全保存的新登录。")
                            .aria_description("先重读本机状态，再检查可安全保存的新登录。")
                            .disabled(busy || !model.auto_save_retry_allowed())
                            .clicked()
                    {
                        model.request_auto_save();
                    }
                });
                for (provider, label) in [
                    (acct_protocol::AccountProvider::Codex, "Codex"),
                    (acct_protocol::AccountProvider::Agy, "AGY"),
                ] {
                    ui.row().w_fill().items_start().gap(6).children(|ui| {
                        ui.text(label).font_medium().w(48);
                        ui.text(model.auto_save_status(provider)).w_fill();
                        if model.can_release_auto_save(provider)
                            && ui
                                .button("已核对，解除暂停")
                                .small()
                                .outline()
                                .disabled(busy)
                                .clicked()
                        {
                            model.release_auto_save(provider);
                        }
                    });
                }
                if self.auto.autosave != model.preferences.auto_save_logins {
                    ui.text("上方修改尚未保存，不会改变当前检查状态。")
                        .text_sm()
                        .muted();
                }
            });
        ui.checkbox(&mut self.auto.tray, "关闭窗口后留在托盘")
            .disabled(busy);
        ui.checkbox(&mut self.auto.updates, "启动时检查桌面应用更新")
            .disabled(busy);
        ui.text("有新版本时提醒，确认后才下载安装。").muted();
        if ui
            .button("保存自动化设置")
            .primary()
            .disabled(busy)
            .clicked()
        {
            self.save(model, true);
        }
        if button(ui, "放弃改动", self.task.active()) {
            self.auto = AutomationForm::read(&model.preferences);
            self.auto_base = Some(self.auto.clone());
            self.task.message = None;
        }
        self.task.status(ui);
    }
    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        if model.loading && self.form_base.is_none() && !model.demo {
            ui.text("正在读取桌面设置…").muted();
            return;
        }
        self.initialize(&model.preferences);
        let busy = self.task.active() || blocked(model, None);
        ui.heading("桌面偏好");
        field(
            ui,
            "本机 acct 路径（留空自动查找）",
            &mut self.form.bin,
            busy,
        );
        ui.row().gap(6).children(|ui| {
            if button(ui, "选择文件", busy) {
                let path = path_value(&self.form.bin);
                self.task.start(model, None, "选择文件", move || {
                    Ok(Reply::Picked(
                        false,
                        commands::pick_filesystem_path(
                            PickPathKind::File,
                            Some("选择 acct 程序".into()),
                            path,
                        )?,
                    ))
                });
            }
            if button(ui, "恢复自动", busy) {
                self.form.bin.clear();
            }
            if button(ui, "检查自动安装路径", busy) {
                self.task.start(model, None, "检查本机程序", || {
                    Ok(Reply::Probe(commands::detect_local_acct()?))
                });
            }
        });
        if let Some(p) = &self.probe {
            if p.found {
                ui.text(format!(
                    "已找到 {} · {}",
                    p.path.as_deref().unwrap_or("路径未确认"),
                    p.version.as_deref().unwrap_or("版本未读取")
                ))
                .muted()
                .w_fill();
            } else {
                ui.text(p.error.as_deref().unwrap_or("没有找到默认 acct。"))
                    .muted()
                    .w_fill();
            }
        }
        field(
            ui,
            "Release 仓库（owner/repo，可选）",
            &mut self.form.repo,
            busy,
        );
        field(
            ui,
            "Magpie 标注文件路径（可选）",
            &mut self.form.annotations,
            busy,
        );
        ui.row().gap(6).children(|ui| {
            if button(ui, "选择标注文件", busy) {
                let path = path_value(&self.form.annotations);
                self.task.start(model, None, "选择文件", move || {
                    Ok(Reply::Picked(
                        true,
                        commands::pick_filesystem_path(
                            PickPathKind::File,
                            Some("选择 Magpie 标注文件".into()),
                            path,
                        )?,
                    ))
                });
            }
            if button(ui, "使用默认标注文件", busy) {
                self.form.annotations.clear();
            }
        });
        field(ui, "额度查询超时（5–120 秒）", &mut self.form.timeout, busy);
        ui.checkbox(
            &mut self.form.offline,
            "在线查询失败时使用同一独立 CLI 账号的历史额度",
        )
        .disabled(busy);
        ui.separator();
        ui.heading("Chrome 配置目录");
        ui.text("为账号指定对应 Chrome 个人资料，仅用于打开该账号的控制台。")
            .muted()
            .w_fill();
        if button(ui, "读取 Chrome 个人资料", busy) {
            self.task.start(model, None, "读取个人资料", || {
                Ok(Reply::Profiles(commands::list_chrome_profiles()?))
            });
        }
        for (email, directory) in self.form.profiles.clone() {
            ui.key(("override", &email), |ui| {
                ui.text(format!("{email} → {directory}")).w_fill();
                if button(ui, "移除覆盖", busy) {
                    self.form.profiles.remove(&email);
                }
            });
        }
        field(ui, "账号邮箱", &mut self.email, busy);
        if !self.profiles.is_empty() {
            let mut options: Vec<_> = self
                .profiles
                .iter()
                .map(|p| {
                    (
                        p.directory_name.clone(),
                        format!("{} · {}", p.display_name, p.directory_name),
                    )
                })
                .collect();
            options.insert(0, (String::new(), "选择个人资料".into()));
            ui.select(&mut self.directory, &options)
                .aria_label("Chrome 个人资料")
                .w_fill()
                .disabled(busy);
        }
        field(ui, "Chrome 配置目录名", &mut self.directory, busy);
        if button(
            ui,
            "添加覆盖",
            busy || self.email.trim().is_empty() || self.directory.trim().is_empty(),
        ) {
            self.form.profiles.insert(
                self.email.trim().to_lowercase(),
                self.directory.trim().into(),
            );
            self.email.clear();
            self.directory.clear();
        }
        if ui.button("保存桌面偏好").primary().disabled(busy).clicked() {
            self.save(model, false);
        }
        if button(ui, "放弃改动", self.task.active()) {
            self.form = Form::read(&model.preferences);
            self.form_base = Some(self.form.clone());
            self.task.message = None;
        }
        ui.separator();
        self.render_annotations(ui, model);
        self.task.status(ui);
    }
    fn render_annotations(&mut self, ui: &mut Ui<'_>, model: &Model) {
        ui.heading("Magpie 模型标注");
        let busy = self.task.active() || blocked(model, None);
        if button(ui, "读取标注", busy || self.editing) {
            self.task.start(model, None, "读取标注", || {
                Ok(Reply::Annotation(
                    commands::get_magpie_annotations()?,
                    false,
                ))
            });
        }
        if let Some(state) = &self.annotation {
            ui.text(format!(
                "{} · {}",
                state.path,
                if state.exists {
                    "文件存在"
                } else {
                    "文件尚未创建"
                }
            ))
            .muted()
            .w_fill();
            if !self.editing && button(ui, "编辑标注原文", busy) {
                self.editing = true;
            }
            if self.editing {
                ui.textarea(&mut self.annotation_text)
                    .aria_label("Magpie 标注原文")
                    .w_fill()
                    .multiline(9)
                    .disabled(busy);
                if ui.button("确认保存标注").primary().disabled(busy).clicked() {
                    let text = self.annotation_text.clone();
                    let expected_path = state.path.clone();
                    // Recheck the original file text and path; never silently replace external edits.
                    let observed = state.text.clone();
                    self.task.start(model, None, "保存标注", move || {
                        let latest = commands::get_magpie_annotations()?;
                        if latest.path != expected_path || latest.text != observed {
                            return Err("标注文件已变化，取消编辑并重新读取后再保存。".into());
                        }
                        Ok(Reply::Annotation(
                            commands::save_magpie_annotations(MagpieAnnotationsSaveRequest {
                                text,
                                expected_path: Some(expected_path),
                            })?,
                            true,
                        ))
                    });
                }
                if button(ui, "取消编辑", self.task.active()) {
                    self.editing = false;
                    self.annotation_text = state.text.clone();
                }
            } else {
                if state.annotations.is_empty() {
                    ui.text("暂无模型标注。").muted();
                }
                for a in &state.annotations {
                    ui.text(format!(
                        "{} · {} · {}",
                        a.model,
                        a.multiplier,
                        a.promo_until.as_deref().unwrap_or("期限未注明")
                    ))
                    .w_fill();
                    if let Some(note) = &a.note {
                        ui.text(note).muted().w_fill();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_save_panel_distinguishes_saved_setting_from_demo_execution() {
        use cpui_test::{Harness, Role, Setup};
        struct Demo {
            preferences: Preferences,
            model: Model,
        }
        impl cpui::App for Demo {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.preferences.render_automation(ui, &mut self.model);
            }
        }
        let mut h = Harness::with(
            Setup::new().size(900, 700),
            Demo {
                preferences: Preferences::default(),
                model: Model::new(true),
            },
        );
        let status_count = |h: &Harness<Demo>, label: &str| {
            h.all(Role::Label)
                .iter()
                .filter(|e| e.name() == Some(label))
                .count()
        };
        assert_eq!(status_count(&h, "已关闭"), 2);
        assert!(h.find(Role::Button, "重新检查本机登录").is_none());
        // Synthetic preference only. No settings save or production request.
        h.app.model.preferences.auto_save_logins = true;
        h.frame();
        assert_eq!(status_count(&h, "演示模式，不执行"), 2);
        assert!(h.get(Role::Button, "重新检查本机登录").node.is_disabled());
    }
    #[test]
    fn late_preferences_only_refresh_unchanged_drafts() {
        let mut state = Preferences::default();
        let mut prefs = DesktopPreferences::default();
        state.initialize(&prefs);
        prefs.local_acct_bin = Some("fixture-path".into());
        state.initialize(&prefs);
        assert_eq!(state.form.bin, "fixture-path");
        state.form.bin = "user-draft".into();
        prefs.local_acct_bin = Some("external-change".into());
        state.initialize(&prefs);
        assert_eq!(state.form.bin, "user-draft");
        assert!(state.form_base.as_ref() != Some(&Form::read(&prefs)));
    }
    #[test]
    fn settings_forms_keep_unrelated_fields_and_validate_input() {
        let p = DesktopPreferences {
            auto_quota: true,
            ..Default::default()
        };
        let mut form = Form::read(&p);
        form.bin = "C:/fixture/path ".into();
        assert!(form.apply(p.clone()).unwrap().auto_quota);
        assert_eq!(
            form.apply(p.clone()).unwrap().local_acct_bin.as_deref(),
            Some("C:/fixture/path ")
        );
        form.timeout = "0".into();
        assert!(form.apply(p.clone()).is_err());
        let mut auto = AutomationForm::read(&p);
        auto.interval = "4".into();
        assert!(auto.apply(p).is_err());
    }
}
