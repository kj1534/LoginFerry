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
fn pref_field(ui: &mut Ui<'_>, label: &str, draw: impl FnOnce(&mut Ui<'_>)) {
    if ui.available_width() >= 680.0 {
        ui.row().w_fill().gap(16).items_start().children(|ui| {
            ui.column().w(226).py(5).children(|ui| {
                ui.text(label).w_fill().muted();
            });
            ui.column().w_fill().gap(6).children(draw);
        });
    } else {
        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(label).muted();
            draw(ui);
        });
    }
}

// A fixed, single-line operation status for independently scrolling Settings
// tabs. Only the original safe diagnostic is copyable; the expanded dialog
// makes long or multiline feedback readable without shrinking the viewport.
pub(super) fn fixed_task_feedback<T: Send + 'static>(
    ui: &mut Ui<'_>,
    task: &Task<T>,
    key: &'static str,
) {
    if task.active() {
        ui.text(format!("{}…", task.description))
            .text_sm()
            .muted()
            .truncate()
            .w_fill();
        if ui.is_dialog_open(key) {
            ui.close_dialog(key);
        }
        return;
    }
    let Some(message) = &task.message else {
        if ui.is_dialog_open(key) {
            ui.close_dialog(key);
        }
        return;
    };
    let safe = safe_diagnostic(message);
    let first = safe
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or(&safe);
    let diagnostic = task.diagnostic.as_ref() == Some(message);
    let expandable = diagnostic || safe.contains('\n') || safe.chars().count() > 36;
    ui.row().w_fill().items_center().gap(8).children(|ui| {
        ui.text(first).text_sm().truncate().w_fill().tooltip(&safe);
        if expandable && ui.button("查看操作详情").small().outline().clicked() {
            ui.open_dialog(key);
        }
    });
    ui.dialog(key).title("操作反馈").children(|ui| {
        ui.text(&safe).w_fill().selectable();
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            if diagnostic && ui.button("复制错误详情").small().outline().clicked() {
                ui.copy_text(&safe);
            }
            if ui.button("关闭").small().clicked() {
                ui.close_dialog(key);
            }
        });
    });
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
        // The Preferences and History tabs supply their own single bounded
        // scroll area. Keep the save/discard actions outside the form body.
        ui.column().fill().gap(10).children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.heading("桌面偏好");
                ui.spacer();
                if ui.button("保存桌面偏好").primary().disabled(busy).clicked() {
                    self.save(model, false);
                }
                if button(ui, "放弃改动", self.task.active()) {
                    self.form = Form::read(&model.preferences);
                    self.form_base = Some(self.form.clone());
                    self.task.message = None;
                }
            });
            let dirty = self.form_base.as_ref() != Some(&self.form);
            ui.text(if dirty {
                "偏好有未保存改动"
            } else {
                "当前已保存的桌面偏好"
            })
            .text_sm()
            .muted();
            fixed_task_feedback(ui, &self.task, "desktop-preferences-feedback");
            ui.separator();
            ui.scroll().fill().gap(0).pr(6).children(|ui| {
                ui.column().w_fill().max_w(810).gap(14).children(|ui| {
                    self.render_programs(ui, model, busy);
                    ui.separator();
                    self.render_quota_preferences(ui, busy);
                    ui.separator();
                    self.render_chrome_profiles(ui, model, busy);
                    ui.separator();
                    self.render_annotations(ui, model);
                });
            });
        });
    }

    fn render_programs(&mut self, ui: &mut Ui<'_>, model: &Model, busy: bool) {
        ui.column().w_fill().gap(12).children(|ui| {
            ui.heading("本机程序与安装来源").text_size(16);
            ui.text("设置本机 acct 程序、CLI 更新包来源及模型标注文件。")
                .text_sm()
                .muted()
                .w_fill();
            pref_field(ui, "本机 acct 路径（留空自动查找）", |ui| {
                ui.text_input(&mut self.form.bin)
                    .aria_label("本机 acct 路径（留空自动查找）")
                    .w_fill()
                    .disabled(busy);
                ui.row()
                    .w_fill()
                    .gap(6)
                    .items_center()
                    .flex_wrap()
                    .children(|ui| {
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
                        .text_sm()
                        .muted()
                        .w_fill()
                        .selectable();
                    } else {
                        ui.text(p.error.as_deref().unwrap_or("没有找到默认 acct。"))
                            .text_sm()
                            .muted()
                            .w_fill()
                            .selectable();
                    }
                }
            });
            pref_field(ui, "Release 仓库（owner/repo，可选）", |ui| {
                ui.text_input(&mut self.form.repo)
                    .aria_label("Release 仓库（owner/repo，可选）")
                    .w_fill()
                    .disabled(busy);
            });
            pref_field(ui, "Magpie 标注文件路径（可选）", |ui| {
                ui.text_input(&mut self.form.annotations)
                    .aria_label("Magpie 标注文件路径（可选）")
                    .w_fill()
                    .disabled(busy);
                ui.row()
                    .w_fill()
                    .gap(6)
                    .items_center()
                    .flex_wrap()
                    .children(|ui| {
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
            });
        });
    }

    fn render_quota_preferences(&mut self, ui: &mut Ui<'_>, busy: bool) {
        ui.column().w_fill().gap(8).children(|ui| {
            ui.heading("额度查询").text_size(16);
            let wide = ui.available_width() >= 680.0;
            if wide {
                ui.row().w_fill().items_center().gap(18).children(|ui| {
                    ui.column().w(220).gap(4).children(|ui| {
                        field(ui, "额度查询超时（5–120 秒）", &mut self.form.timeout, busy);
                    });
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.checkbox(
                            &mut self.form.offline,
                            "在线查询失败时使用同一独立 CLI 账号的历史额度",
                        )
                        .disabled(busy);
                    });
                });
            } else {
                ui.column().max_w(240).w_fill().gap(4).children(|ui| {
                    field(ui, "额度查询超时（5–120 秒）", &mut self.form.timeout, busy);
                });
                ui.checkbox(
                    &mut self.form.offline,
                    "在线查询失败时使用同一独立 CLI 账号的历史额度",
                )
                .disabled(busy);
            }
        });
    }

    fn render_chrome_profiles(&mut self, ui: &mut Ui<'_>, model: &Model, busy: bool) {
        ui.column().w_fill().gap(8).children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.heading("Chrome 个人资料").text_size(16);
                ui.spacer();
                if button(ui, "读取 Chrome 个人资料", busy) {
                    self.task.start(model, None, "读取个人资料", || {
                        Ok(Reply::Profiles(commands::list_chrome_profiles()?))
                    });
                }
            });
            ui.text("为账号指定对应 Chrome 个人资料，仅用于打开该账号的控制台。")
                .text_sm()
                .muted()
                .w_fill();
            if self.form.profiles.is_empty() {
                ui.text("尚未设置账号与个人资料的对应关系。")
                    .text_sm()
                    .muted();
            }
            for (email, directory) in self.form.profiles.clone() {
                ui.key(("override", &email), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.column().w_fill().gap(2).children(|ui| {
                            ui.text(&email).truncate().tooltip(&email);
                            ui.text(&directory)
                                .text_sm()
                                .muted()
                                .truncate()
                                .tooltip(&directory);
                        });
                        if ui
                            .button("移除对应关系")
                            .small()
                            .ghost()
                            .disabled(busy)
                            .aria_description(format!("移除 {email} 的个人资料对应关系"))
                            .clicked()
                        {
                            self.form.profiles.remove(&email);
                        }
                    });
                });
            }
            ui.text("添加账号与个人资料的对应关系").font_medium();
            if ui.available_width() >= 680.0 {
                ui.row().w_fill().items_start().gap(16).children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        field(ui, "账号邮箱", &mut self.email, busy);
                    });
                    ui.column().w_fill().gap(4).children(|ui| {
                        self.render_profile_directory(ui, busy);
                    });
                });
            } else {
                field(ui, "账号邮箱", &mut self.email, busy);
                self.render_profile_directory(ui, busy);
            }
            ui.row().w_fill().justify_end().children(|ui| {
                if button(
                    ui,
                    "添加对应关系",
                    busy || self.email.trim().is_empty() || self.directory.trim().is_empty(),
                ) {
                    self.form.profiles.insert(
                        self.email.trim().to_lowercase(),
                        self.directory.trim().into(),
                    );
                    self.email.clear();
                    self.directory.clear();
                }
            });
        });
    }

    fn render_profile_directory(&mut self, ui: &mut Ui<'_>, busy: bool) {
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
    }

    fn render_annotations(&mut self, ui: &mut Ui<'_>, model: &Model) {
        let busy = self.task.active() || blocked(model, None);
        ui.row().w_fill().items_center().gap(8).children(|ui| {
            ui.heading("Magpie 模型标注").text_size(16);
            ui.spacer();
            if button(ui, "读取标注", busy || self.editing) {
                self.task.start(model, None, "读取标注", || {
                    Ok(Reply::Annotation(
                        commands::get_magpie_annotations()?,
                        false,
                    ))
                });
            }
        });
        ui.text("单独读取和保存标注文件；保存桌面偏好不会提交标注原文。")
            .text_sm()
            .muted()
            .w_fill();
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
            .text_sm()
            .muted()
            .w_fill()
            .selectable();
            if !self.editing && button(ui, "编辑标注原文", busy) {
                self.editing = true;
            }
            if self.editing {
                ui.textarea(&mut self.annotation_text)
                    .aria_label("Magpie 标注原文")
                    .w_fill()
                    .multiline(9)
                    .disabled(busy);
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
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
                });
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
    fn desktop_preferences_have_bounded_fields_and_a_fixed_save_header() {
        use cpui_test::{Harness, Role, Setup};
        struct Demo {
            preferences: Preferences,
            model: Model,
        }
        impl cpui::App for Demo {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                // Simulate the app's bounded settings body, including the
                // existing 206 px sidebar and separate shell chrome.
                ui.column().fill().children(|ui| {
                    ui.column().w_fill().h(48);
                    ui.row().fill().children(|ui| {
                        ui.column().w(206).h_fill();
                        ui.column().fill().p(12).gap(8).children(|ui| {
                            ui.heading("设置");
                            ui.row().w_fill().h(30);
                            self.preferences.render(ui, &mut self.model);
                        });
                    });
                    ui.column().w_fill().h(34);
                });
            }
        }
        fn capture(h: &Harness<Demo>, name: &str) {
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir).join(format!("{name}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
        }
        for (w, h) in [(900., 600.), (1280., 800.)] {
            let mut model = Model::new(true);
            model.preferences.local_acct_bin = Some("C:/fixture/acct.exe".into());
            model
                .preferences
                .chrome_profile_overrides
                .insert("synthetic@example.test".into(), "Profile 2".into());
            let preferences = Preferences {
                profiles: vec![ChromeProfileInfo {
                    directory_name: "Profile 2".into(),
                    display_name: "合成资料".into(),
                    email: None,
                }],
                annotation: Some(MagpieAnnotationsState {
                    path: "C:/fixture/model-notes.json".into(),
                    exists: true,
                    text: "{}".into(),
                    annotations: vec![],
                    error: None,
                }),
                ..Preferences::default()
            };
            let mut a = Harness::with(Setup::new().size(w, h), Demo { preferences, model });
            let save = a.get(Role::Button, "保存桌面偏好");
            let pinned = save.rect();
            assert!(save.node.is_disabled()); // demo must never write preferences
            assert!(pinned.x >= 206. && pinned.y + pinned.h <= h);
            let path = a
                .get(Role::TextInput, "本机 acct 路径（留空自动查找）")
                .rect();
            assert!(path.w > 180. && path.w <= 810. && path.x + path.w <= w);
            assert!(path.y + path.h <= h);
            for label in [
                "选择文件",
                "恢复自动",
                "检查自动安装路径",
                "选择标注文件",
                "使用默认标注文件",
                "读取 Chrome 个人资料",
                "移除对应关系",
                "添加对应关系",
                "读取标注",
                "编辑标注原文",
            ] {
                assert!(a.find(Role::Button, label).is_some(), "missing {label}");
            }
            capture(&a, &format!("preferences-{w:.0}x{h:.0}-top"));
            a.scroll_at((path.x + 10., path.y + 10.), 0., 10_000.);
            a.frame();
            assert_eq!(a.get(Role::Button, "保存桌面偏好").rect(), pinned);
            let annotation = a.get(Role::Button, "读取标注").rect();
            assert!(
                annotation.y >= 0. && annotation.y + annotation.h <= h,
                "clipped {annotation:?}"
            );
            capture(&a, &format!("preferences-{w:.0}x{h:.0}-bottom"));
            a.app.preferences.form.timeout = "0".into();
            a.app.model.demo = false;
            a.frame();
            assert!(a.find(Role::Label, "偏好有未保存改动").is_some());
            assert!(!a.get(Role::Button, "保存桌面偏好").node.is_disabled());
            a.click(Role::Button, "保存桌面偏好");
            // Form::apply rejects 0 before any filesystem work/spawn.
            assert!(!a.app.preferences.task.active());
            a.app.model.demo = true;
            a.frame();
            let feedback = a
                .get(Role::Label, "额度超时须为 5 到 120 秒的整数。")
                .rect();
            assert!(feedback.y >= pinned.y && feedback.y + feedback.h < h);
            assert_eq!(a.get(Role::Button, "保存桌面偏好").rect(), pinned);
            capture(&a, &format!("preferences-{w:.0}x{h:.0}-invalid"));
            a.click(Role::Button, "放弃改动");
            assert_eq!(
                a.app.preferences.form.timeout,
                a.app
                    .model
                    .preferences
                    .default_quota_timeout_secs
                    .to_string()
            );
            assert!(a.find(Role::Label, "当前已保存的桌面偏好").is_some());
            assert_eq!(a.get(Role::Button, "保存桌面偏好").rect(), pinned);
        }
    }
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
