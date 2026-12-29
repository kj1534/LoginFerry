//! Native Settings. All backend effects run through the model's lock domain.
mod agent;
mod automation;
mod backup;
mod history;
mod host;
mod nodes;
mod preferences;
pub(crate) mod tools;

use crate::model::{Model, Pending};
use acct_transport::{discovery::DeviceState, fleet::NodeCallOutcome, ManagedNode};
use cpui::Ui;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Host,
    Automation,
    Maintenance,
    #[default]
    Preferences,
    History,
}

#[derive(Default)]
pub struct Settings {
    tab: Tab,
    nodes: nodes::Nodes,
    host: host::HostSettingsView,
    agent: agent::AgentSettingsView,
    agent_role: bool,
    automation_page: usize,
    maintenance_page: usize,
    preferences: preferences::Preferences,
    automation: automation::Automation,
    backup: backup::Backup,
    tools: tools::ToolsView,
    history: history::History,
}

impl Settings {
    pub fn update(&mut self, model: &mut Model, visible: bool) {
        self.nodes.update(model);
        if !visible {
            self.host.leave();
            self.agent.leave();
        }
        self.host
            .update(model, visible && self.tab == Tab::Host && !self.agent_role);
        self.agent
            .update(model, visible && self.tab == Tab::Host && self.agent_role);
        self.preferences.update(model);
        self.automation.update(model);
        self.backup.update(model);
        self.tools.update(
            model,
            visible && self.tab == Tab::Maintenance && self.maintenance_page == 0,
        );
        self.history.update(model);
    }

    /// Reuse the existing Nodes instance on its own primary route. Nodes
    /// owns its list/detail scroll regions, so this parent supplies bounded fill.
    pub fn render_devices(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.column()
            .fill()
            .children(|ui| self.nodes.render(ui, model));
    }

    pub fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.column().fill().gap(10).children(|ui| {
            ui.heading("设置");
            let tabs = [
                (Tab::Preferences, "桌面偏好"),
                (Tab::Host, "Host / Agent"),
                (Tab::Automation, "自动化"),
                (Tab::Maintenance, "维护"),
                (Tab::History, "操作记录"),
            ];
            // CPUI 0.4.3 does not wrap a row. In a compact test viewport
            // keep the same navigation order across two bounded rows.
            let per_row = if ui.window_size().0 < 820.0 {
                3
            } else {
                tabs.len()
            };
            for row in tabs.chunks(per_row) {
                ui.row().w_fill().gap(6).children(|ui| {
                    for &(tab, label) in row {
                        if self.tab == tab {
                            ui.button(label).small().primary();
                        } else if ui.button(label).small().ghost().clicked() {
                            if self.tab == Tab::Host {
                                self.host.leave();
                                self.agent.leave();
                            }
                            self.tab = tab;
                            if tab == Tab::History {
                                self.history.enter();
                            }
                        }
                    }
                });
            }
            ui.separator();
            match self.tab {
                Tab::Host => {
                    ui.row().w_fill().gap(6).children(|ui| {
                        for (agent, label) in [(false, "本机作为 Host"), (true, "本机加入 Host")]
                        {
                            let mut button = ui.button(label).small();
                            if self.agent_role == agent {
                                button = button.primary();
                            }
                            if button.clicked() && self.agent_role != agent {
                                self.host.leave();
                                self.agent.leave();
                                self.agent_role = agent;
                            }
                        }
                    });
                    ui.key(("host-role", self.agent_role), |ui| {
                        ui.scroll().fill().gap(12).children(|ui| {
                            if self.agent_role {
                                self.agent.render(ui, model);
                            } else {
                                self.host.render(ui, model);
                            }
                        });
                    });
                }
                Tab::Automation => {
                    ui.row().w_fill().gap(6).children(|ui| {
                        ui.tabs(
                            &mut self.automation_page,
                            &[(0, "自动保存"), (1, "设备任务")],
                        )
                        .line();
                    });
                    ui.key(("automation-section", self.automation_page), |ui| {
                        ui.scroll().fill().gap(12).children(|ui| {
                            if self.automation_page == 0 {
                                self.preferences.render_automation(ui, model);
                            } else {
                                self.automation.render(ui, model);
                            }
                        });
                    });
                }
                Tab::Maintenance => {
                    ui.row().w_fill().gap(6).children(|ui| {
                        ui.tabs(
                            &mut self.maintenance_page,
                            &[(0, "CLI 与凭据"), (1, "设备安装"), (2, "加密备份")],
                        )
                        .line();
                    });
                    ui.key(("maintenance-section", self.maintenance_page), |ui| {
                        ui.scroll()
                            .fill()
                            .gap(12)
                            .children(|ui| match self.maintenance_page {
                                0 => {
                                    ui.text("桌面应用更新请使用窗口右上角的“桌面更新”。")
                                        .text_sm()
                                        .muted();
                                    self.tools.render(ui, model);
                                }
                                1 => self.nodes.render_batch(ui, model),
                                _ => self.backup.render(ui, model),
                            });
                    });
                }
                Tab::Preferences => ui
                    .column()
                    .fill()
                    .children(|ui| self.preferences.render(ui, model)),
                Tab::History => ui
                    .column()
                    .fill()
                    .children(|ui| self.history.render(ui, model)),
            }
        });
    }
}

// One in-flight request per panel; model owns global/per-node exclusivity.
struct Task<T> {
    pending: Option<Pending<T>>,
    description: String,
    message: Option<String>,
    diagnostic: Option<String>,
}
impl<T> Default for Task<T> {
    fn default() -> Self {
        Self {
            pending: None,
            description: String::new(),
            message: None,
            diagnostic: None,
        }
    }
}
impl<T: Send + 'static> Task<T> {
    fn active(&self) -> bool {
        self.pending.is_some()
    }
    fn start(
        &mut self,
        model: &Model,
        node: Option<&str>,
        description: &str,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) {
        if self.active() {
            return;
        }
        self.message = None;
        self.diagnostic = None;
        match model.spawn(node, work) {
            Ok(pending) => {
                self.description = description.into();
                self.pending = Some(pending);
            }
            Err(error) => self.set_error(error),
        }
    }
    fn poll(&mut self, model: &mut Model) -> Option<T> {
        let result = self.pending.as_mut()?.poll()?;
        self.pending = None;
        match result {
            Ok(v) => Some(v),
            Err(error) => {
                self.set_error(error);
                if let Some(error) = &self.diagnostic {
                    model.report(format!("{}：{error}", self.description));
                }
                None
            }
        }
    }
    fn set_error(&mut self, error: String) {
        let error = safe_diagnostic(&error);
        self.message = Some(error.clone());
        self.diagnostic = Some(error);
    }
    fn status(&self, ui: &mut Ui<'_>) {
        if self.active() {
            ui.text(format!("{}…", self.description)).muted();
        }
        if let Some(message) = &self.message {
            ui.text(message).w_fill();
            if self.diagnostic.as_ref() == Some(message) && button(ui, "复制错误详情", false)
            {
                ui.copy_text(message);
            }
        }
    }
}

fn safe_diagnostic(error: &str) -> String {
    acct_transport::redact::redact_text(error, &[])
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(2048)
        .collect()
}
fn show_diagnostic(ui: &mut Ui<'_>, error: &str) {
    let error = safe_diagnostic(error);
    ui.text(&error).w_fill();
    if button(ui, "复制诊断", false) {
        ui.copy_text(&error);
    }
}

fn data<T>(result: NodeCallOutcome<T>) -> Result<T, String> {
    if !result.ok {
        return Err(crate::commands::call_failure(&result));
    }
    result
        .data
        .ok_or_else(|| "返回缺少结果，无法确认操作成功。".into())
}

fn ready(model: &Model, node: &ManagedNode) -> bool {
    node.enabled
        && model.node_matches(node)
        && model.snapshot(&node.id).is_some_and(|snapshot| {
            snapshot.node == *node
                && snapshot.reachable
                && snapshot.connectivity.state == DeviceState::Ready
        })
}

fn blocked(model: &Model, node: Option<&str>) -> bool {
    model.demo || model.busy(node)
}

fn optional(value: &str) -> Option<String> {
    (!value.trim().is_empty()).then(|| value.trim().to_owned())
}

fn select_node(ui: &mut Ui<'_>, model: &Model, selected: &mut String) -> Option<ManagedNode> {
    let options: Vec<_> = model
        .nodes
        .iter()
        .map(|n| (n.id.clone(), n.name.clone()))
        .collect();
    if options.is_empty() {
        ui.text("还没有纳管设备。").muted();
        return None;
    }
    if !options.iter().any(|(id, _)| id == selected) {
        *selected = model
            .selected
            .as_ref()
            .filter(|id| options.iter().any(|(candidate, _)| candidate == *id))
            .cloned()
            .unwrap_or_else(|| options[0].0.clone());
    }
    ui.select(selected, &options)
        .aria_label("选择设备")
        .w_fill();
    model.nodes.iter().find(|n| &n.id == selected).cloned()
}

fn field(ui: &mut Ui<'_>, label: &str, value: &mut String, disabled: bool) {
    ui.text(label).muted();
    ui.text_input(value)
        .aria_label(label)
        .w_fill()
        .disabled(disabled);
}

fn button(ui: &mut Ui<'_>, label: &str, disabled: bool) -> bool {
    ui.button(label).small().disabled(disabled).clicked()
}

#[cfg(test)]
mod tests {
    use super::*;
    struct SettingsDemo {
        settings: Settings,
        model: Model,
        devices: bool,
    }
    impl cpui::App for SettingsDemo {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            self.settings.update(&mut self.model, !self.devices);
            if self.devices {
                self.settings.render_devices(ui, &mut self.model);
            } else {
                self.settings.render(ui, &mut self.model);
            }
        }
    }
    #[test]
    fn demo_settings_tabs_render_but_never_enable_real_mutations() {
        use cpui_test::{Harness, Role, Setup};
        let mut h = Harness::with(
            Setup::new().size(1000, 1050),
            SettingsDemo {
                settings: Settings::default(),
                model: Model::new(true),
                devices: true,
            },
        );
        assert!(h.get(Role::Button, "添加设备").node.is_disabled());
        h.app.devices = false;
        h.frame();
        assert!(h.app.settings.tab == Tab::Preferences);
        h.click(Role::Button, "Host / Agent");
        assert!(h.app.settings.tab == Tab::Host);
        assert!(h.get(Role::Button, "初始化 Host").node.is_disabled());
        h.click(Role::Button, "本机加入 Host");
        assert!(h
            .get(Role::Button, "初始化 / 读取设备 ID")
            .node
            .is_disabled());
        assert!(h.get(Role::Button, "查找局域网 Host").node.is_disabled());
        h.click(Role::Button, "自动化");
        assert!(h.app.settings.tab == Tab::Automation);
        assert!(h.get(Role::Button, "保存自动化设置").node.is_disabled());
        h.click(Role::Button, "维护");
        assert!(h.app.settings.tab == Tab::Maintenance);
        h.click(Role::Tab, "加密备份");
        h.frame();
        assert!(h
            .get(Role::Button, "创建 Codex 加密备份")
            .node
            .is_disabled());
    }

    #[test]
    fn receipt_requires_both_ok_and_data() {
        assert!(data(NodeCallOutcome::<u32> {
            evidence: Vec::new(),
            ok: true,
            data: None,
            error: None,
            exit_code: Some(0)
        })
        .is_err());
        assert!(data(NodeCallOutcome {
            evidence: Vec::new(),
            ok: false,
            data: Some(7),
            error: Some("failed".into()),
            exit_code: Some(1)
        })
        .is_err());
        assert_eq!(
            data(NodeCallOutcome {
                evidence: Vec::new(),
                ok: true,
                data: Some(7),
                error: None,
                exit_code: Some(0)
            })
            .unwrap(),
            7
        );
    }
}
