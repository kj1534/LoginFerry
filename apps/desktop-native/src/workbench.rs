//! Native provider/account workbench; no browser/JS dependency.
mod actions;
mod agy_switch_intent;
mod batch;
mod guards;
mod quotas;
mod save_state;
mod switch_intent;
use self::{
    actions::{Actions, Flow, Kind},
    guards::*,
    quotas::{percentage, Queries, QuotaCapability, ReadStatus, Target},
};
use crate::commands::CheckedDevice;
use crate::model::{
    project_billing, shared_login_quota_unsafe, Model, AGY_QUOTA_PREFLIGHT, AGY_SHARED_UNSAFE,
};
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AgyQuotaSource, CodexQuotaSource, MagpieQuotaData,
    QuotaData, QuotaWindow,
};
use acct_transport::{
    discovery::DeviceState,
    fleet::{is_loopback_gateway, normalize_gateway_url, NodeSnapshot},
    ManagedNode,
};
use cpui::Ui;
use save_state::SaveView;
use std::collections::BTreeSet;

#[derive(Default)]
pub struct Workbench {
    filter: usize,
    search: String,
    queries: Queries,
    actions: Actions,
    batch: batch::BatchSwitch,
    last_route: Option<String>,
    repair_request: Option<CheckedDevice>,
    agy_saved_targets_request: Option<CheckedDevice>,
    collapsed_devices: BTreeSet<String>,
    filtered_collapsed: BTreeSet<String>,
    expanded_diagnostics: BTreeSet<String>,
}
impl Workbench {
    pub(crate) fn take_agy_saved_targets_request(&mut self) -> Option<CheckedDevice> {
        self.agy_saved_targets_request.take()
    }

    pub(crate) fn take_repair_request(&mut self) -> Option<CheckedDevice> {
        self.repair_request
            .take()
            .or_else(|| self.actions.take_repair_request())
    }
    pub fn update(&mut self, model: &mut Model) {
        self.actions.update(model, &mut self.queries);
        self.queries.update(model);
        self.batch.update(model);
    }
    pub fn overlays(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        self.actions.overlays(ui, model, &mut self.queries);
        if !model.demo {
            if self.queries.waiting() {
                let delay = std::time::Duration::from_millis(150);
                ui.request_repaint_after(delay);
                model.request_wake_after(delay);
            }
            if let Some(delay) = self.actions.next_wake() {
                ui.request_repaint_after(delay);
                model.request_wake_after(delay);
            }
        }
    }
    pub fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        if self.last_route != model.selected {
            self.last_route = model.selected.clone();
            self.filter = 0;
            self.search.clear();
            if model.selected.is_some() {
                self.batch.visible = false;
            }
        }
        if self.batch.visible && model.selected.is_none() {
            self.batch.render(ui, model);
            return;
        }
        let nodes = model
            .nodes
            .iter()
            .filter(|n| model.selected.as_ref().map_or(n.enabled, |id| id == &n.id))
            .cloned()
            .collect::<Vec<_>>();
        let title = model
            .selected_node()
            .map(|n| n.name.as_str())
            .unwrap_or("账号总览")
            .to_owned();
        let selected = model.selected.is_some();
        ui.column().fill().gap(8).children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.heading(&title).truncate().tooltip(&title);
                if !selected {
                    ui.text(format!("{} 台设备", nodes.len())).text_sm().muted();
                }
                ui.spacer();
                if selected && self.filter != 3 {
                    if let Some(node) = nodes.first() {
                        self.add_account_button(ui, model, node, true);
                    }
                }
                if !selected && self.filter != 3 && ui.button(if self.batch.busy() {
                    "批量切号预检（进行中）"
                } else {
                    "批量切号预检"
                }).small().outline()
                    .tooltip("逐台选择已有账号，先预检，再明确确认支持的设备。")
                    .aria_description("逐台选择已有账号，先预检，再明确确认支持的设备。")
                    .clicked()
                {
                    self.batch.visible = true;
                }
            });
            let old_filter = self.filter;
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.tabs(&mut self.filter, &[(0,"全部账号"),(1,"Codex"),(2,"AGY"),(3,"Magpie")]).line();
            });
            if self.filter != old_filter {
                self.search.clear();
                self.filtered_collapsed.clear();
            }
            let old_search = self.search.clone();
            ui.row().w_fill().gap(6).items_center().flex_wrap().children(|ui| {
                if self.filter != 3 {
                    ui.text_input(&mut self.search).placeholder("搜索账号、邮箱或项目…").w_fill().clearable();
                } else {
                    ui.text("共享网关额度按网关去重").text_sm().muted();
                    ui.spacer();
                }
                let provider_filter=match self.filter {1=>Some(AccountProvider::Codex),2=>Some(AccountProvider::Agy),_=>None};
                // The app toolbar is the single all-device connectivity refresh.
                // This toolbar only owns the selected device or provider scope.
                if selected || provider_filter.is_some() {
                    let state_hint = if provider_filter.is_some() {
                        "只重新读取当前筛选供应商的账号与登录状态；不刷新其他供应商或直接查额度。"
                    } else {
                        "刷新所选设备的连接、当前登录和账号名单；不直接查额度。"
                    };
                    let state_label=match provider_filter {
                        Some(AccountProvider::Codex)=>if selected {"刷新 Codex 状态"} else {"刷新全部 Codex"},
                        Some(AccountProvider::Agy)=>if selected {"刷新 AGY 状态"} else {"刷新全部 AGY"},
                        None=>"刷新状态",
                    };
                    if ui.button(state_label).outline().small()
                        .tooltip(state_hint).aria_description(state_hint).disabled(model.demo).clicked(){
                        if let Some(provider)=provider_filter {
                            for node in &nodes { if node.enabled { model.refresh_provider(&node.id,provider); } }
                        } else if let Some(id)=model.selected.clone() { model.refresh_node(&id); }
                    }
                }
                let requests=self.targets(model,&nodes);
                let label=if self.filter==3{"刷新网关额度"}else if self.search.trim().is_empty(){"刷新额度"}else{"刷新筛选额度"};
                let pending=requests.iter().any(|t|self.queries.pending(t,model));
                let quota_hint = if self.filter == 3 {
                    "查询当前设备范围内的已配置网关；同一共享网关每批只查一次。"
                } else {
                    "只查询当前设备、产品与搜索筛选范围内可查询的账号额度。"
                };
                if ui.button(label).small().primary().tooltip(quota_hint).aria_description(quota_hint)
                    .disabled(model.demo||requests.is_empty()||pending).clicked(){self.queries.submit(model,requests,true);}
            });
            if self.search != old_search {
                self.filtered_collapsed.clear();
            }
            if !selected && self.filter != 3 && !nodes.is_empty() {
                let collapsed = if self.filter == 0 && self.search.trim().is_empty() {
                    &mut self.collapsed_devices
                } else {
                    &mut self.filtered_collapsed
                };
                // Open/closed is purely a presentation preference, not a quota
                // query filter. An active search gets its own expansion state.
                let all_closed = nodes.iter().all(|node| collapsed.contains(&node.id));
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text("按设备查看账号与额度").text_sm().muted();
                    ui.spacer();
                    if ui.button(if all_closed {"展开全部"} else {"收起全部"})
                        .small().ghost().clicked() {
                        if all_closed {
                            for node in &nodes { collapsed.remove(&node.id); }
                        } else {
                            collapsed.extend(nodes.iter().map(|node| node.id.clone()));
                        }
                    }
                });
            }
            if !self.queries.summary.is_empty(){
                let(pending,ok,cached,failed,na,stale)=self.queries.counts();
                ui.row().w_fill().gap(8).items_center().flex_wrap().children(|ui|{
                    ui.text(format_args!("已刷新 {ok} · 仅缓存 {cached} · 失败 {failed} · 不适用 {na} · 待处理 {pending} · 已作废 {stale}")).text_sm();
                    ui.spacer();
                    if pending==0&&(failed+cached)>0&&ui.button("重试未更新项").small().outline().clicked(){self.queries.retry(model);}
                    if ui.button("收起").small().ghost().clicked(){self.queries.summary.clear();}
                });
            }
            let surface = ui.theme().background;
            ui.scroll().fill().gap(if selected {16} else {12}).p(4).bg(surface).children(|ui|{
                self.actions.banners(ui,model);
                if nodes.is_empty(){ui.text("请先在设备管理中添加或启用设备。").muted();return}
                if self.filter==3{self.render_magpie(ui,model,&nodes);return}
                for (index, node) in nodes.iter().enumerate(){
                    if index > 0 { ui.separator(); }
                    ui.key(&node.id,|ui|{
                        self.render_device(ui,model,node);
                    });
                }
            });
        });
    }
    fn add_account_button(
        &mut self,
        ui: &mut Ui<'_>,
        model: &Model,
        node: &ManagedNode,
        primary: bool,
    ) {
        let add_provider = if self.filter == 2 {
            AccountProvider::Agy
        } else {
            AccountProvider::Codex
        };
        let disabled = model.demo
            || model.busy(Some(&node.id))
            || [AccountProvider::Codex, AccountProvider::Agy]
                .iter()
                .all(|p| provider_reason(model.snapshot(&node.id), Some(*p)).is_some());
        let hint = format!(
            "向 {} 添加账号；在弹窗选择 Codex 共用/独立 CLI 或 AGY 订阅/GCP 项目。",
            node.name
        );
        let button = ui
            .button("添加账号")
            .small()
            .tooltip(&hint)
            .aria_description(&hint)
            .disabled(disabled);
        let clicked = if primary {
            button.primary().clicked()
        } else {
            button.outline().clicked()
        };
        if clicked {
            self.actions.open(Flow::add(
                node,
                add_provider,
                (add_provider == AccountProvider::Codex).then_some(AccountScope::Desktop),
                0,
            ));
        }
    }
    fn included(&self, row: &AccountEntry) -> bool {
        if self.filter == 1 && row.provider != AccountProvider::Codex
            || self.filter == 2 && row.provider != AccountProvider::Agy
        {
            return false;
        }
        let search = self.search.trim().to_lowercase();
        search.is_empty()
            || [
                Some(row.alias.as_str()),
                row.email.as_deref(),
                row.project_id.as_deref(),
                row.project_name.as_deref(),
            ]
            .iter()
            .flatten()
            .any(|v| v.to_lowercase().contains(&search))
    }
    fn targets(&self, model: &Model, nodes: &[ManagedNode]) -> Vec<Target> {
        let mut result = Vec::new();
        let mut gateways = BTreeSet::new();
        for node in nodes {
            let Some(snapshot) = model.snapshot(&node.id) else {
                continue;
            };
            if self.queries.needs_update(
                node,
                model,
                if self.filter == 3 {
                    QuotaCapability::GatewayFilter
                } else {
                    QuotaCapability::DirectAccounts
                },
            ) {
                continue;
            }
            if self.filter == 3 {
                let target = Target::magpie(node, snapshot);
                if !target.valid(model) {
                    continue;
                }

                // Assign each shared URL to one source device per batch; the CLI receives only
                // its allocated subset, not the rest of that device's overlapping configuration.
                let allocated = target
                    .magpie_urls()
                    .iter()
                    .filter(|url| {
                        gateway_key(url, &node.id).is_some_and(|key| !gateways.contains(&key))
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                if !allocated.is_empty() {
                    let selected = Target::magpie_gateways(node, snapshot, allocated);
                    if selected.valid(model) {
                        for url in selected.magpie_urls() {
                            if let Some(key) = gateway_key(url, &node.id) {
                                gateways.insert(key);
                            }
                        }
                        result.push(selected);
                    }
                }
            } else {
                for row in accounts(snapshot).iter().filter(|row| {
                    self.included(row)
                        && !project_billing(row, snapshot.quota.data.as_ref())
                        && !(row.provider == AccountProvider::Agy && row.active)
                        && !(row.provider == AccountProvider::Agy
                            && row.alias == "active"
                            && current_alias(snapshot, AccountProvider::Agy, None)
                                != Some("active"))
                }) {
                    let target = Target::account(node, snapshot, row);
                    if target.valid(model) {
                        result.push(target);
                    }
                }
            }
        }
        result
    }
    fn render_device(&mut self, ui: &mut Ui<'_>, model: &mut Model, node: &ManagedNode) {
        let snapshot = model.snapshot(&node.id).cloned();
        let overview = model.selected.is_none();
        let collapsed = overview
            && if self.filter == 0 && self.search.trim().is_empty() {
                self.collapsed_devices.contains(&node.id)
            } else {
                self.filtered_collapsed.contains(&node.id)
            };
        ui.column().w_fill().gap(if overview {8} else {12}).children(|ui| {
            ui.row().w_fill().items_center().gap(7).flex_wrap().children(|ui| {
                if overview {
                    ui.heading(&node.name).text_size(17).truncate().tooltip(&node.name);
                }
                let state = snapshot.as_ref().map(|s| s.connectivity.state);
                if node.enabled && state == Some(DeviceState::Ready) && snapshot.as_ref().is_some_and(|s| s.status.ok) {
                    ui.badge("在线").success();
                } else {
                    ui.badge(if !node.enabled { "已停用" } else {
                        match state {
                            Some(DeviceState::MissingAcct) => "待安装 acct",
                            Some(DeviceState::Unreachable) => "离线",
                            Some(DeviceState::AcctError) => "acct 异常",
                            _ => "状态未确认",
                        }
                    });
                }
                ui.spacer();
                if overview {
                    if ui.button(if collapsed {"展开账号"} else {"收起账号"}).small().ghost()
                        .tooltip("只改变显示，不影响账号、设备或额度刷新范围。")
                        .aria_description(format!("{}：只改变账号显示。", node.name)).clicked() {
                        let preference = if self.filter == 0 && self.search.trim().is_empty() {
                            &mut self.collapsed_devices
                        } else {
                            &mut self.filtered_collapsed
                        };
                        if collapsed { preference.remove(&node.id); }
                        else { preference.insert(node.id.clone()); }
                    }
                    let provider_filter = match self.filter {
                        1 => Some(AccountProvider::Codex),
                        2 => Some(AccountProvider::Agy),
                        _ => None,
                    };
                    let refresh_label = match provider_filter {
                        Some(AccountProvider::Codex) => "刷新 Codex",
                        Some(AccountProvider::Agy) => "刷新 AGY",
                        None => "刷新状态",
                    };
                    let refresh_hint = if let Some(provider) = provider_filter {
                        format!("只读取 {} 的 {} 登录和名单，不刷新其他供应商或查额度。", node.name, provider_name(provider))
                    } else {
                        format!("刷新 {} 的连接、当前登录和账号名单；不直接查额度。", node.name)
                    };
                    if ui.button(refresh_label).small().outline()
                        .tooltip(&refresh_hint).aria_description(&refresh_hint)
                        .disabled(model.demo || !node.enabled).clicked() {
                        if let Some(provider) = provider_filter { model.refresh_provider(&node.id, provider); }
                        else { model.refresh_node(&node.id); }
                    }
                    self.add_account_button(ui, model, node, false);
                }
            });
            if collapsed {
                if let Some(s) = snapshot.as_ref() {
                    ui.row().w_fill().gap(10).items_center().flex_wrap().children(|ui| {
                        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
                            if self.filter == 1 && provider != AccountProvider::Codex
                                || self.filter == 2 && provider != AccountProvider::Agy {
                                continue;
                            }
                            let name = provider_name(provider);
                            if s.accounts.ok && crate::quota_history::provider_read_ready(s,provider) {
                                let current = current_alias(s, provider, (provider == AccountProvider::Codex).then_some(AccountScope::Desktop));
                                let count = accounts(s).iter().filter(|a| a.provider == provider && self.included(a)
                                    && !(provider == AccountProvider::Agy && a.alias == "active" && current != Some("active"))).count();
                                let label = if provider == AccountProvider::Codex {
                                    let default = current_alias(s, provider, Some(AccountScope::Headless));
                                    format!("Codex · {count} 项 · 共用当前 {} · 独立默认 {}", current.unwrap_or("未确认"), default.unwrap_or("未设置"))
                                } else {
                                    format!("AGY · {count} 项 · 当前 {}", current.unwrap_or("未确认"))
                                };
                                ui.text(&label).text_size(13).muted().truncate().tooltip(&label);
                                if let Some(reason) = provider_reason(Some(s), Some(provider)) {
                                    ui.text(format!("{name}：{reason}")).text_size(13).muted().tooltip(reason);
                                }
                            } else {
                                ui.text(format!("{name} · 登录名单未确认")).text_size(13).muted();
                            }
                        }
                    });
                } else {
                    ui.text("尚未读取状态").text_sm().muted();
                }
                return;
            }
            let Some(snapshot) = snapshot.as_ref() else {
                ui.text("尚未读取状态").muted();
                return;
            };
            if !node.enabled {
                ui.text("启用此设备后可管理账号。").muted();
                return;
            }
            if !snapshot.status.ok || !snapshot.accounts.ok {
                ui.alert("设备状态或账号列表未确认。请先刷新状态；无法确认时不执行账号操作。")
                    .warning();
            }
            if self.queries.needs_update(node,model,QuotaCapability::DirectAccounts) {
                ui.alert("此设备的 acct 不支持直接查询额度。请在设置 → 维护 → 设备安装 → 批量更新 acct。")
                    .warning();
            }
            for provider in [AccountProvider::Codex, AccountProvider::Agy] {
                if self.filter == 1 && provider != AccountProvider::Codex
                    || self.filter == 2 && provider != AccountProvider::Agy
                {
                    continue;
                }
                let save = SaveView::for_snapshot(model, node, provider, Some(snapshot));
                let provider_unknown = !crate::quota_history::provider_read_ready(snapshot,provider);
                let agy_unknown = provider == AccountProvider::Agy && provider_unknown;
                let known = accounts(snapshot).iter().filter(|a| {
                    a.provider == provider && self.included(a)
                        && !(provider == AccountProvider::Agy && a.alias == "active"
                            && current_alias(snapshot, provider, None) != Some("active"))
                }).count();
                let writable = !model.demo
                    && !model.busy(Some(&node.id))
                    && provider_reason(Some(snapshot), Some(provider)).is_none();
                // Providers are real sections, not card headers. Scope headings and their
                // flat account lists are indented under the provider using layout alone.
                ui.column().w_fill().gap(9).children(|ui| {
                    ui.row().w_fill().gap(12).items_center().children(|ui| {
                        ui.column().w_fill().gap(1).children(|ui| {
                            ui.row().w_fill().items_center().gap(9).children(|ui| {
                                ui.heading(provider_name(provider)).text_size(18);
                                ui.text(if provider_unknown || !snapshot.accounts.ok {
                                    "名单未确认".to_owned()
                                } else {
                                    format!("{known} 项登录")
                                }).text_size(13).muted();
                                if provider == AccountProvider::Agy {
                                    save.show_alias(ui);
                                }
                            });
                            if provider == AccountProvider::Agy && !agy_unknown {
                                ui.text("切换账号会更改此设备当前的 AGY 登录。").text_size(13).muted();
                            }
                            if matches!(node.target, acct_transport::NodeTarget::Local) && model.preferences.auto_save_logins {
                                let label = if provider == AccountProvider::Codex { "自动保存（共用登录）" } else { "自动保存" };
                                ui.text(format_args!("{label}：{}", model.auto_save_status(provider)))
                                    .text_sm().muted().tooltip("可在设置 → 自动化 → 自动保存查看最近检查并再次检查。");
                            }
                        });
                        if provider == AccountProvider::Agy && !agy_unknown
                            && ui.button(save.label()).outline().small().tooltip(save.hint()).aria_description(save.hint())
                                .disabled(!writable || !save.allowed())
                                .clicked()
                        {
                            if let Some(row) = save.row() { self.actions.open(Flow::save(node, row, model)); }
                        }
                    });
                    if !provider_unknown {
                        if let Some(reason) = provider_reason(Some(snapshot), Some(provider)) {
                            ui.alert(reason).warning();
                            if ui.button("打开恢复与诊断").small().outline().clicked() {
                                self.repair_request=Some(CheckedDevice::new(node, &model.preferences));
                            }
                        }
                    }
                    if provider_unknown && provider == AccountProvider::Codex {
                        ui.text(provider_reason(Some(snapshot),Some(provider)).unwrap_or("Codex 当前账号列表未确认。")).w_fill().selectable();
                        if ui.button("重新读取 Codex 状态").small().outline()
                            .disabled(!node.enabled || model.demo || model.busy(Some(&node.id))).clicked() {
                            model.refresh_provider(&node.id, AccountProvider::Codex);
                        }
                        return;
                    }
                    if agy_unknown {
                        ui.column().w_fill().p(10).gap(4).children(|ui| {
                            let reason=provider_reason(Some(snapshot),Some(AccountProvider::Agy))
                                .unwrap_or("AGY 当前登录和账号列表尚未确认");
                            ui.alert(reason).warning();
                            let mut lines=vec![reason.to_owned()];
                            if let Some(hint) = agy_recovery_hint(Some(snapshot)) { lines.push(hint.into()); }
                            if snapshot.status.ok && snapshot.reachable {
                                if let Some(error)=snapshot.provider_error(AccountProvider::Agy){
                                    lines.extend(crate::settings::tools::agy_conflict_details(error));
                                }
                            }
                            lines.push("名单未知时不新增、重授或切换账号，以免误覆盖。".into());
                            if crate::ops::Ops::agy_repair_target_platform(node, Some(snapshot)) {
                                lines.push("可单独读取本机已保存的 AGY 恢复目标；名单不表示当前激活，也不会自动切换。强制停止不能决定应保留哪份授权。".into());
                            }
                            let detail_open = !overview || self.expanded_diagnostics.contains(&node.id);
                            if detail_open {
                                for line in lines.iter().skip(1) {
                                    ui.text(line).text_sm().w_fill().selectable();
                                }
                            } else {
                                ui.text("名单未确认，已暂停账号修改；请打开恢复与体检。").text_sm().selectable();
                            }
                            ui.row().gap(6).w_fill().items_center().flex_wrap().children(|ui|{
                                if overview && ui.button(if detail_open {"收起诊断"} else {"展开诊断"}).small().ghost().clicked() {
                                    if detail_open { self.expanded_diagnostics.remove(&node.id); }
                                    else { self.expanded_diagnostics.insert(node.id.clone()); }
                                }
                                if crate::ops::Ops::agy_repair_target_platform(node, Some(snapshot))
                                    && ui.button("读取 AGY 已保存恢复目标").small().primary()
                                        .disabled(!crate::ops::Ops::can_read_agy_saved_targets(model, node))
                                        .clicked() {
                                    self.agy_saved_targets_request = Some(CheckedDevice::new(node, &model.preferences));
                                }
                                if ui.button("打开恢复与体检").small().outline().clicked() {
                                    self.repair_request=Some(CheckedDevice::new(node, &model.preferences));
                                }
                                if ui.button("复制 AGY 诊断").small().outline().clicked() {
                                    let checked=model.provider_checked_at(&node.id,AccountProvider::Agy).unwrap_or("未确认");
                                    let version=snapshot.status.data.as_ref().and_then(|s|s.cli_version.as_deref()).filter(|s|semver::Version::parse(s).is_ok()).unwrap_or("未确认");
                                    let code=snapshot.provider_error(AccountProvider::Agy).map(|e|match e.code.as_str(){
                                        "AGY_CREDENTIAL_SESSION_UNAVAILABLE"=>"AGY_CREDENTIAL_SESSION_UNAVAILABLE",
                                        "CREDENTIAL_INVALID"=>"CREDENTIAL_INVALID",
                                        "PREFLIGHT_BLOCKED"=>"PREFLIGHT_BLOCKED",
                                        _=>"PROVIDER_ROSTER_UNAVAILABLE",
                                    }).unwrap_or("PROVIDER_ROSTER_UNAVAILABLE");
                                    let device=acct_transport::redact::redact_text(&node.name,&[]);
                                    ui.copy_text(format!("设备：{device} · acct {version}\nAGY 最近读取：{checked}；错误类别：{code}\n{}",lines.join("\n")));
                                }
                                if ui.button("重新读取账号状态").small().outline()
                                    .tooltip("只重新读取 AGY 账号与当前登录，不刷新 Codex，不发起新授权。")
                                    .aria_description("只重新读取 AGY 账号与当前登录，不刷新 Codex，不发起新授权。")
                                    .disabled(model.demo || model.busy(Some(&node.id)) || !node.enabled).clicked() {
                                    model.refresh_provider(&node.id,AccountProvider::Agy);
                                }
                            });
                        });
                        return;
                    }
                    let scopes: &[Option<AccountScope>] = if provider == AccountProvider::Codex {
                        &[Some(AccountScope::Desktop), Some(AccountScope::Headless)]
                    } else {
                        &[None]
                    };
                    for &scope in scopes {
                        let current = current_alias(snapshot, provider, scope);
                        let mut rows = accounts(snapshot).iter().filter(|a| {
                            a.provider == provider && a.scope == scope && self.included(a)
                                && !(provider == AccountProvider::Agy && a.alias == "active"
                                    && current != Some("active"))
                        }).collect::<Vec<_>>();
                        rows.sort_by_key(|a| a.alias.as_str() != current.unwrap_or(""));
                        ui.column().w_fill().pl(14).gap(3).children(|ui| {
                        if provider == AccountProvider::Codex {
                            let independent = scope == Some(AccountScope::Headless);
                            let hint = if independent {
                                "通过上方“添加账号”新增独立 CLI；默认账号仅供 default 任务。"
                            } else {
                                "Codex 桌面端与普通 CLI 使用同一个当前登录。"
                            };
                            let detail = if independent {
                                "独立 CLI 账号各有自己的 CODEX_HOME。默认账号用于之后执行 acct run codex default 的任务；指定账号、已有任务、桌面端和普通 CLI 不变。"
                            } else {
                                "切换此组账号会影响 Codex 桌面端和使用普通默认目录的 CLI。"
                            };
                            ui.row().w_fill().gap(10).items_center().children(|ui| {
                                ui.column().w_fill().gap(2).children(|ui| {
                                    ui.row().w_fill().items_center().gap(7).children(|ui| {
                                        ui.heading(scope_label(scope)).text_size(14).font_medium().tooltip(detail);
                                        ui.text(if snapshot.accounts.ok {
                                            format!("{} 项", rows.len())
                                        } else {
                                            "名单未确认".to_owned()
                                        }).text_sm().muted();
                                        if !independent { save.show_alias(ui); }
                                    });
                                    ui.text(hint).text_size(13).muted().tooltip(detail);
                                });
                                if !independent && ui.button(save.label()).outline().small().tooltip(save.hint()).aria_description(save.hint())
                                    .disabled(!writable || !save.allowed()).clicked()
                                {
                                    if let Some(row) = save.row() { self.actions.open(Flow::save(node, row, model)); }
                                }
                            });
                        }
                        if rows.is_empty() && snapshot.accounts.ok {
                            ui.column().w_fill().px(10).py(8).children(|ui| {
                                ui.text(if self.search.is_empty() {
                                    "没有已保存账号"
                                } else {
                                    "没有匹配账号"
                                }).text_sm().muted();
                            });
                        }
                        if !rows.is_empty() {
                            // The actual accounts share one undifferentiated list surface.
                            // A single top rule and one line between adjacent accounts,
                            // no alternating backgrounds or nested cards.
                            ui.column().w_fill().gap(0).children(|ui| {
                                for row in rows {
                                    ui.separator();
                                    ui.key((provider_name(provider), scope_label(scope), &row.alias), |ui| {
                                        self.render_row(ui, model, snapshot, row, row.active && current == Some(row.alias.as_str()), save);
                                    });
                                }
                            });
                        }
                        });
                    }
                });
            }
        });
    }
    fn render_row(
        &mut self,
        ui: &mut Ui<'_>,
        model: &mut Model,
        snapshot: &NodeSnapshot,
        row: &AccountEntry,
        current: bool,
        save: SaveView<'_>,
    ) {
        let node = &snapshot.node;
        let target = Target::account(node, snapshot, row);
        let read = self.queries.read(&target, model).cloned();
        // Successful manual observations are merged into the authoritative model snapshot.
        // This permits a later automatic reading to replace them; never resurrect local unknown
        // identities after a fresh roster intentionally discarded the observation.
        let data = snapshot.quota.data.as_ref();
        let pending = self.queries.pending(&target, model);
        let historical = model.quota_is_historical(node, row)
            || snapshot.connectivity.state != DeviceState::Ready
            || read.as_ref().is_some_and(|r| r.state == ReadStatus::Cached);
        let writable = !model.demo
            && !model.busy(Some(&node.id))
            && provider_reason(Some(snapshot), Some(row.provider)).is_none();
        let reauth = writable && row.reauth_identity.as_ref().is_some_and(|v| !v.is_empty());
        let project = project_billing(row, data);
        // The native client owns the active AGY grant, so consumer usage can rotate it
        // unsafely even before an automatic or manual query has returned a blocker.
        let shared_unsafe = row.provider == AccountProvider::Agy && row.active && !project;
        let read_enabled = !shared_unsafe
            && target.valid(model)
            && !model.demo
            && !pending
            && !self
                .queries
                .needs_update(node, model, QuotaCapability::DirectAccounts);
        let anonymous_agy = row.provider == AccountProvider::Agy
            && row.alias == "active"
            && row.reauth_identity.is_none();
        let placeholder = anonymous_agy
            || (row.active && row.login_save_state == Some(acct_protocol::LoginSaveState::Unsaved));
        let read_error = read
            .as_ref()
            .filter(|r| r.state == ReadStatus::Failed)
            .map(|r| r.message.as_str());
        let source_error = match row.provider {
            AccountProvider::Codex => data
                .and_then(|q| {
                    q.codex
                        .iter()
                        .find(|r| r.alias == row.alias && Some(r.scope) == row.scope)
                })
                .and_then(|q| q.error.as_ref()),
            AccountProvider::Agy => data.and_then(|d| {
                d.agy_error
                    .as_ref()
                    .or_else(|| exact_agy_reading(row, d).and_then(|q| q.error.as_ref()))
            }),
        };
        let error = read_error
            .or_else(|| model.quota_issue(node, row))
            .or(source_error.map(|e| {
                if row.provider == AccountProvider::Agy && shared_login_quota_unsafe(e) {
                    AGY_SHARED_UNSAFE
                } else if row.provider == AccountProvider::Agy && e.code == "PREFLIGHT_BLOCKED" {
                    AGY_QUOTA_PREFLIGHT
                } else {
                    fixed_error_info(e)
                }
            }))
            .map(str::to_owned);

        // A wide table keeps identity, quota and actions in stable columns. The
        // narrow layout gives meters the entire second line rather than clipping
        // labels, reset times or action buttons.
        let wide = ui.available_width() >= 930.0;
        let selected_device = model.selected.is_some();
        let text = if anonymous_agy && save.row() == Some(row) && save.allowed() {
            "未保存的登录"
        } else if anonymous_agy {
            "当前登录"
        } else {
            &row.alias
        };
        let stored_hint = if current || placeholder {
            None
        } else {
            save_state::stored_account_hint(model, snapshot, row)
        };
        let identity = |ui: &mut Ui<'_>| {
            ui.column()
                .w(if wide {
                    cpui::Sizing::Fixed(160.0)
                } else {
                    cpui::Sizing::FILL
                })
                .gap(1)
                .children(|ui| {
                    ui.row()
                        .w_fill()
                        .max_w(if wide { 160 } else { 255 })
                        .items_center()
                        .gap(5)
                        .children(|ui| {
                            ui.text(text)
                                .font_semibold()
                                .text_size(13)
                                .truncate()
                                .selectable()
                                .tooltip(text);
                            if current {
                                let status = if row.scope == Some(AccountScope::Headless) {
                                    "默认账号"
                                } else if save.row() == Some(row) {
                                    save.badge()
                                } else {
                                    "使用中"
                                };
                                ui.badge(status).success();
                            } else if let Some(hint) = stored_hint {
                                ui.text("已收录").text_sm().muted().tooltip(hint);
                            }
                        });
                    if let Some(email) = row.email.as_ref().filter(|email| *email != &row.alias) {
                        ui.text(email)
                            .text_sm()
                            .muted()
                            .truncate()
                            .w_fill()
                            .selectable()
                            .tooltip(email);
                    }
                    if row.scope == Some(AccountScope::Headless) {
                        if let Some(home) = row.codex_home.as_ref().filter(|_| selected_device) {
                            ui.text(home)
                                .text_sm()
                                .muted()
                                .truncate()
                                .w_fill()
                                .selectable()
                                .tooltip(home);
                        }
                    }
                    if let Some(tier) = &row.user_tier {
                        ui.text(tier).text_sm().muted();
                    }
                });
        };
        let mut reauthorize = false;
        let mut quotas = |ui: &mut Ui<'_>| {
            ui.column().w_fill().max_w(532).gap(3).children(|ui| {
                if project {
                    ui.text("GCP 按项目计费 · 订阅额度不适用")
                        .text_size(13)
                        .font_medium();
                    let route = format!("项目 ID：{} · 地区：{}",
                        row.project_id.as_deref().unwrap_or("未返回"),
                        row.location.as_deref().unwrap_or("未返回"));
                    ui.text(&route).text_sm().truncate().w_fill().selectable().tooltip(&route);
                    if let Some(name) = row.project_name.as_deref().filter(|name| acct_protocol::valid_agy_project_note(name)) {
                        let label = format!("项目名称（本地备注）：{name}");
                        ui.text(&label).text_sm().muted().w_fill().truncate().selectable().tooltip(&label);
                    } else {
                        ui.text("项目名称：未获取").text_sm().muted()
                            .tooltip("原厂未返回项目名；可在更多菜单手动填写本地备注，不会改动 Google Cloud。");
                    }
                } else {
                    if shared_unsafe {
                        ui.text("共用登录暂不能安全查额").text_size(13).font_semibold()
                            .tooltip(AGY_SHARED_UNSAFE);
                        ui.text("请在原生 AGY 客户端查看额度。").text_sm().muted().tooltip(AGY_SHARED_UNSAFE);
                    }
                    quota_windows(ui, row, data, historical || shared_unsafe || error.is_some());
                }
                if let Some(msg) = error.as_deref().filter(|msg| !shared_unsafe || *msg != AGY_SHARED_UNSAFE) {
                    let danger = ui.theme().danger;
                    ui.row()
                        .w_fill()
                        .items_center()
                        .gap(5)
                        .flex_wrap()
                        .children(|ui| {
                            ui.text(msg).text_color(danger).text_sm().selectable();
                            if msg == "需重新登录"
                                && !placeholder
                                && ui
                                    .button("重新授权")
                                    .small()
                                    .outline()
                                    .disabled(!reauth)
                                    .clicked()
                            {
                                reauthorize = true;
                            }
                        });
                }
                if row.provider == AccountProvider::Agy
                    && error.as_deref() == Some(AGY_QUOTA_PREFLIGHT)
                {
                    ui.text("查额被安全拦截，不代表账号已退出。请在运维详情选择本设备并运行体检；已保留的读数仅供参考。")
                        .text_sm().muted().selectable();
                    if let Some(reason)=source_error {
                        ui.text(fixed_error_info(reason)).text_sm().muted().w_fill().selectable();
                    }
                }
                // A failed request is already shown as the red error above.
                // Other observation states retain the separate status message.
                if let Some(read) = read
                    .as_ref()
                    .filter(|r| !project && r.state != ReadStatus::Failed)
                {
                    ui.text(&read.message).text_sm().muted();
                }
            });
        };
        let mut actions = |ui: &mut Ui<'_>| {
            ui.row()
                .w(235)
                .items_center()
                .justify_end()
                .gap(4)
                .flex_wrap()
                .children(|ui| {
                    if !project
                        && ui
                            .button(if shared_unsafe {
                                "暂不可查"
                            } else if pending {
                                "查询中…"
                            } else if error.is_some() {
                                "重试额度"
                            } else {
                                "查额度"
                            })
                            .small()
                            .outline()
                            .tooltip(if shared_unsafe {
                                AGY_SHARED_UNSAFE
                            } else {
                                "查询此设备所选账号的额度。"
                            })
                            .aria_description(if shared_unsafe {
                                AGY_SHARED_UNSAFE
                            } else {
                                "查询此设备所选账号的额度。"
                            })
                            .disabled(!read_enabled)
                            .clicked()
                    {
                        self.queries.submit(model, vec![target.clone()], false);
                    }
                    if row.reauth_pending == Some(true) && row.scope != Some(AccountScope::Headless)
                    {
                        if ui
                            .button("应用新授权")
                            .primary()
                            .small()
                            .disabled(!reauth)
                            .clicked()
                        {
                            self.actions.open(Flow::switch(node, row, true, model));
                        }
                    } else if !current
                        && !placeholder
                        && ui
                            .button(if row.scope == Some(AccountScope::Headless) {
                                "设为默认"
                            } else {
                                "切换"
                            })
                            .outline()
                            .small()
                            .disabled(!writable)
                            .clicked()
                    {
                        self.actions.open(Flow::switch(node, row, false, model));
                    }
                    if placeholder {
                        if ui
                            .button("保存")
                            .ghost()
                            .small()
                            .disabled(!writable || !save.allowed() || save.row() != Some(row))
                            .clicked()
                        {
                            self.actions.open(Flow::save(node, row, model));
                        }
                    } else {
                        let more = ui.button("更多").ghost().small().response();
                        ui.dropdown_menu(&more).children(|ui| {
                            if ui
                                .menu_item(if row.provider == AccountProvider::Codex {
                                    "核对本地身份"
                                } else {
                                    "验证账号"
                                })
                                .disabled(!writable)
                                .clicked()
                            {
                                self.actions.open(Flow::new(node, Kind::Verify, Some(row)));
                            }
                            if ui
                                .menu_item("重新授权")
                                .description(if reauth {
                                    "核对原账号身份后更新授权"
                                } else {
                                    "无法唯一核对原凭据槽，请刷新并确认 acct 已更新"
                                })
                                .disabled(!reauth)
                                .clicked()
                            {
                                self.actions.open(Flow::new(node, Kind::Add, Some(row)));
                            }
                            if current
                                && row.scope != Some(AccountScope::Headless)
                                && ui
                                    .menu_item(save.label())
                                    .disabled(
                                        !writable || !save.allowed() || save.row() != Some(row),
                                    )
                                    .clicked()
                            {
                                self.actions.open(Flow::save(node, row, model));
                            }
                            if row.provider == AccountProvider::Agy
                                && ui
                                    .menu_item("在 Chrome 中打开")
                                    .disabled(!writable || row.email.is_none())
                                    .clicked()
                            {
                                self.actions.open(Flow::new(node, Kind::Chrome, Some(row)));
                            }
                            if project && row.provider == AccountProvider::Agy && !placeholder {
                                let project_known = row
                                    .project_id
                                    .as_deref()
                                    .is_some_and(|p| !p.trim().is_empty());
                                let precise = reauth
                                    && row
                                        .reauth_identity
                                        .as_deref()
                                        .is_some_and(acct_protocol::valid_agy_credential_identity);
                                let region_known = row.location.as_deref().is_some_and(|r| {
                                    ["global", "us", "eu"]
                                        .iter()
                                        .any(|allowed| r.eq_ignore_ascii_case(allowed))
                                });
                                if ui
                                    .menu_item("添加其他地区授权")
                                    .description("保留原登录；重新授权同一项目后新增地区槽")
                                    .disabled(!precise || !project_known || !region_known)
                                    .clicked()
                                {
                                    self.actions.open(Flow::add_region(node, row));
                                }
                                if ui
                                    .menu_item("编辑项目名称备注")
                                    .description("仅本设备备注，不改云端项目名称")
                                    .disabled(!precise || !project_known)
                                    .clicked()
                                {
                                    self.actions.open(Flow::new(
                                        node,
                                        Kind::ProjectNote,
                                        Some(row),
                                    ));
                                }
                            }
                            ui.menu_separator();
                            if ui.menu_item("重命名").disabled(!writable).clicked() {
                                self.actions.open(Flow::new(node, Kind::Rename, Some(row)));
                            }
                            if ui
                                .menu_item("移除账号")
                                .danger()
                                .disabled(!writable || current || row.active)
                                .clicked()
                            {
                                self.actions.open(Flow::new(node, Kind::Remove, Some(row)));
                            }
                        });
                    }
                });
        };
        ui.column()
            .w_fill()
            .gap(3)
            .pl(9)
            .pr(2)
            .py(if selected_device { 5 } else { 3 })
            .children(|ui| {
                if wide {
                    ui.row().w_fill().items_start().gap(10).children(|ui| {
                        ui.key("identity", identity);
                        ui.key("quotas", &mut quotas);
                        ui.key("actions", &mut actions);
                    });
                } else {
                    ui.row().w_fill().items_center().gap(6).children(|ui| {
                        ui.key("identity", identity);
                        ui.key("actions", &mut actions);
                    });
                    ui.key("quotas", &mut quotas);
                }
            });
        if reauthorize {
            self.actions.open(Flow::new(node, Kind::Add, Some(row)));
        }
    }
    fn render_magpie(&mut self, ui: &mut Ui<'_>, model: &mut Model, nodes: &[ManagedNode]) {
        let mut seen = BTreeSet::new();
        for node in nodes {
            let Some(snapshot) = model.snapshot(&node.id).cloned() else {
                continue;
            };
            let target = Target::magpie(node, &snapshot);
            if !snapshot
                .status
                .data
                .as_ref()
                .is_some_and(|s| s.providers.magpie.configured == Some(true))
            {
                continue;
            }
            let read = self.queries.read(&target, model).cloned();

            let previous_data = snapshot.quota.data.as_ref();
            let completed = read
                .as_ref()
                .filter(|r| matches!(r.state, ReadStatus::Ok | ReadStatus::Failed));
            let observation = completed.and_then(|r| r.observation.as_ref());
            let observed_urls = completed
                .map(|r| r.target.magpie_urls())
                .unwrap_or_default();
            let gateways = displayed_gateways(
                &node.id,
                target.magpie_urls(),
                observed_urls,
                previous_data,
                observation,
            );
            ui.key(("magpie", &node.id), |ui| {
                ui.row().w_fill().items_center().gap(8).children(|ui| {
                    ui.text(&node.name).font_medium();
                    ui.spacer();
                    if ui
                        .button("刷新此设备网关")
                        .outline()
                        .small()
                        .tooltip("用此设备配置的访问权限查询其全部已确认网关。")
                        .aria_description("用此设备配置的访问权限查询其全部已确认网关。")
                        .disabled(
                            model.demo
                                || !target.valid(model)
                                || self.queries.pending(&target, model),
                        )
                        .clicked()
                    {
                        self.queries.submit(model, vec![target.clone()], false);
                    }
                });
                if let Some(r) = &read {
                    ui.text(&r.message).text_sm().muted();
                }
                if target.magpie_urls().is_empty() {
                    ui.text("网关配置尚未确认，请先刷新设备状态。").text_sm().muted();
                } else if gateways.is_empty() {
                    ui.text("网关额度仅保留到应用退出。请刷新此设备网关，重新读取当前额度。").text_sm().muted();
                }
                for (gateway, observed) in gateways {
                    let Some(key) = gateway_key(&gateway.gateway, &node.id) else {
                        ui.text("无法核对网关地址。").muted();
                        continue;
                    };
                    if seen.insert(key.clone()) {
                        let previous = snapshot.quota.data.as_ref().and_then(|d| {
                            d.magpie_gateways.iter().chain(d.magpie.iter()).find(|g| {
                                gateway_key(&g.gateway, &node.id).as_deref() == Some(key.as_str())
                            })
                        });
                        let mut shown = gateway.clone();
                        let mut historical_failed = false;
                        if let Some(previous) = previous {
                            if gateway.error.is_some()
                                && shown.quotas.is_empty()
                                && !previous.quotas.is_empty()
                            {
                                shown.quotas = previous.quotas.clone();
                                historical_failed = true;
                            }
                            for quota in &mut shown.quotas {
                                if quota.error.is_some() && quota.windows.is_empty() {
                                    if let Some(old) = previous.quotas.iter().find(|p| {
                                        p.provider == quota.provider
                                            && p.name == quota.name
                                            && p.error.is_none()
                                    }) {
                                        quota.windows = old.windows.clone();
                                        quota.read_at = old.read_at.clone();
                                        historical_failed = true;
                                    }
                                }
                            }
                        }
                        ui.key(&key, |ui| {
                            ui.text(format_args!("读取设备：{}", node.name)).text_sm().muted();
                            if historical_failed {
                                ui.text("本次部分读取失败，下列旧读数仅供参考。")
                                    .muted()
                                    .text_sm();
                            } else if !observed {
                                ui.text("本次未更新 · 上次读数仅供参考。").text_sm().muted();
                            }
                            render_gateway(ui, &shown);
                        });
                    } else {
                        ui.text("此网关已在上方设备展示。需核对本设备的访问权限时，请在左侧选择本设备单独查询。")
                            .muted()
                            .text_sm();
                    }
                }
            });
        }
        if seen.is_empty() {
            ui.text("没有网关额度数据。可刷新已配置的 Magpie 网关。")
                .muted();
        }
    }
}
// Only the current device's exact configured gateway keys may contribute a reading.
fn displayed_gateways<'a>(
    node: &str,
    configured: &[String],
    observed_urls: &[String],
    previous: Option<&'a QuotaData>,
    observation: Option<&'a QuotaData>,
) -> Vec<(&'a MagpieQuotaData, bool)> {
    fn rows(data: Option<&QuotaData>) -> &[MagpieQuotaData] {
        data.map_or(&[], |data| {
            if data.magpie_gateways.is_empty() {
                data.magpie.as_slice()
            } else {
                data.magpie_gateways.as_slice()
            }
        })
    }
    let observed_keys = observed_urls
        .iter()
        .filter_map(|url| gateway_key(url, node))
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for url in configured {
        let Some(key) = gateway_key(url, node) else {
            continue;
        };
        if !seen.insert(key.clone()) {
            continue;
        }
        let exact = |row: &&MagpieQuotaData| {
            gateway_key(&row.gateway, node).as_deref() == Some(key.as_str())
        };
        let observed_row = if observed_keys.contains(&key) {
            rows(observation).iter().find(exact)
        } else {
            None
        };
        if let Some(row) = observed_row {
            result.push((row, true));
        } else if let Some(row) = rows(previous).iter().find(exact) {
            result.push((row, false));
        }
    }
    result
}
fn gateway_key(raw: &str, node: &str) -> Option<String> {
    let url = raw.parse().ok()?;
    let local = is_loopback_gateway(&url);
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let normalized = normalize_gateway_url(url);
    Some(if local {
        format!("{node}::{normalized}")
    } else {
        normalized
    })
}
fn render_gateway(ui: &mut Ui<'_>, gateway: &MagpieQuotaData) {
    ui.column()
        .w_fill()
        .gap(5)
        .p(6)
        .bordered()
        .rounded_md()
        .children(|ui| {
            ui.text(gateway.gateway_name.as_deref().unwrap_or("Magpie 网关"))
                .font_semibold();
            if let Some(e) = &gateway.error {
                ui.alert(fixed_error_info(e)).warning();
            }
            if gateway.quotas.is_empty() {
                ui.text("没有可用用量读数").muted().text_sm();
            }
            for quota in &gateway.quotas {
                ui.column().w_fill().gap(3).children(|ui| {
                    ui.row()
                        .w_fill()
                        .gap(6)
                        .items_center()
                        .flex_wrap()
                        .children(|ui| {
                            ui.text(format_args!("{} · {}", quota.provider, quota.name))
                                .font_medium();
                            if let Some(plan) = &quota.plan {
                                ui.text(plan).muted().text_sm();
                            }
                        });
                    if let Some(e) = &quota.error {
                        ui.text(fixed_error_info(e)).text_sm();
                    }
                    for window in &quota.windows {
                        ui.row()
                            .w_fill()
                            .max_w(532)
                            .min_h(22)
                            .px(5)
                            .gap(5)
                            .items_center()
                            .rounded_sm()
                            .bg_muted()
                            .flex_wrap()
                            .children(|ui| {
                                ui.text(&window.name).text_size(13).font_medium();
                                ui.spacer();
                                ui.text(&window.display).text_size(13).tabular_nums(true);
                                if let Some(reset) = &window.resets_at {
                                    ui.text(reset).text_sm().muted().truncate().tooltip(reset);
                                }
                            });
                    }
                    if let Some(at) = &quota.read_at {
                        ui.text(format_args!("读取 {at}")).text_sm().muted();
                    }
                });
            }
            for a in &gateway.annotations {
                ui.text(format_args!("{} · 标注倍率 {}", a.model, a.multiplier))
                    .text_sm()
                    .muted();
                if let Some(note) = &a.note {
                    ui.text(note).text_sm().muted();
                }
            }
        });
}
// Historical and live AGY numbers share one strict receipt contract. Reject
// multiple alias-bearing rows even if one of them happens to match the identity.
fn exact_agy_reading<'a>(
    account: &AccountEntry,
    data: &'a QuotaData,
) -> Option<&'a acct_protocol::AgyQuotaEntry> {
    let mut rows = data.agy.iter().filter(|q| q.alias == account.alias);
    let result = rows.next()?;
    (rows.next().is_none() && crate::quota_history::agy_receipt_matches(account, result))
        .then_some(result)
}
fn quota_windows(
    ui: &mut Ui<'_>,
    account: &AccountEntry,
    data: Option<&QuotaData>,
    historical: bool,
) {
    let Some(data) = data else {
        ui.text("尚未查询").text_sm().muted();
        return;
    };
    if account.provider == AccountProvider::Codex {
        let q = match quotas::exact_codex_reading(account, data) {
            Ok(Some(q)) => q,
            Ok(None) => {
                ui.text("尚未查询").text_sm().muted();
                return;
            }
            Err(reason) => {
                ui.text(reason).text_sm().muted().w_fill();
                return;
            }
        };
        if q.error.is_some() {
            ui.text("额度未确认").text_sm().muted();
            return;
        }
        ui.grid(250).w_fill().max_w(532).gap(4).children(|ui| {
            meter(ui, "5 小时", q.windows.five_hour.as_ref());
            meter(ui, "7 天", q.windows.seven_day.as_ref());
        });
        source_stamp(
            ui,
            q.plan.as_deref(),
            q.snapshot_at.as_deref(),
            historical || q.source == CodexQuotaSource::RolloutCache,
            match q.source {
                CodexQuotaSource::LiveRpc => "RPC",
                CodexQuotaSource::LiveHttp => "HTTP",
                CodexQuotaSource::RolloutCache => "本地缓存",
            },
        );
        if q.ordinary_usage_allowed == Some(false) {
            ui.text("常规用量已受限").text_sm();
        }
        quotas::render_reset_cards(ui, q, historical);
    } else {
        let Some(q) = exact_agy_reading(account, data) else {
            ui.text("尚未查询").text_sm().muted();
            return;
        };
        if q.error.is_some() {
            ui.text("额度未确认").text_sm().muted();
            return;
        }
        if q.source == AgyQuotaSource::ProjectBilling {
            // A verified project branch is rendered by render_row before this function.
            // An unbound or conflicting project receipt is not a confirmed billing route.
            ui.text("尚未确认计费方式，请刷新额度").muted().text_sm();
            return;
        }
        ui.grid(250).w_fill().max_w(532).gap(4).children(|ui| {
            meter(ui, "Gemini 5 小时", q.buckets.gemini_5h.as_ref());
            meter(ui, "Gemini 周", q.buckets.gemini_weekly.as_ref());
            meter(ui, "第三方 5 小时", q.buckets.third_party_5h.as_ref());
            meter(ui, "第三方 周", q.buckets.third_party_weekly.as_ref());
        });
        source_stamp(ui, None, q.snapshot_at.as_deref(), historical, "AGY");
    }
}

fn meter(ui: &mut Ui<'_>, label: &str, window: Option<&QuotaWindow>) {
    let value = percentage(window);
    let theme = ui.theme();
    let fill = value.map(|p| {
        if p < 20.0 {
            theme.danger
        } else if p < 50.0 {
            theme.warning
        } else {
            theme.success
        }
    });
    let track = theme.border.mix(theme.muted, 0.4);
    let base = if value == Some(100.0) {
        fill.unwrap_or(track)
    } else {
        track
    };
    let gradient = value
        .zip(fill)
        .filter(|(p, _)| *p > 0.0 && *p < 100.0)
        .map(|(p, color)| {
            let edge = (p / 100.0) as f32;
            cpui::Gradient::linear(90.0, color, track)
                .from_at((edge - 0.002).max(0.0))
                .to_at((edge + 0.002).min(1.0))
        });
    let reset_color = if value.is_some() {
        theme.foreground.mix(theme.muted_foreground, 0.55)
    } else {
        theme.muted_foreground
    };
    let reset = window
        .and_then(|w| w.reset_at.as_deref())
        .map(|at| format!("{} 重置", local_stamp(at)))
        .unwrap_or_else(|| "重置未知".to_owned());
    // Text stays on the same account-row canvas; the color is confined to
    // a compact meter, so capacity never reads as another nested card.
    ui.column().w_fill().gap(1).px(2).children(|ui| {
        ui.row().w_fill().gap(4).items_center().children(|ui| {
            ui.text(label).text_size(13).font_medium().w_fill();
            ui.text(&reset)
                .text_size(13)
                .text_color(reset_color)
                .tabular_nums(true);
            if let Some(p) = value {
                ui.text(format!("{p:.0}%"))
                    .text_size(13)
                    .font_semibold()
                    .tabular_nums(true);
            } else {
                ui.text("未知").text_size(13).muted();
            }
        });
        ui.row()
            .w_fill()
            .h(3)
            .rounded_sm()
            .bg(base)
            .when_some(gradient, |bar, gradient| bar.bg_gradient(gradient))
            .children(|_| {});
    });
}
fn local_stamp(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "时间未知".into())
}

fn source_stamp(
    ui: &mut Ui<'_>,
    plan: Option<&str>,
    at: Option<&str>,
    historical: bool,
    source: &str,
) {
    let reading = match (historical, at) {
        (true, Some(at)) => format!("仅缓存（非实时） · {}", local_stamp(at)),
        (true, None) => "仅缓存（非实时）".into(),
        (false, Some(at)) => format!("更新 {}", local_stamp(at)),
        (false, None) => "更新时间未知".into(),
    };
    let summary = match plan {
        Some(plan) => format!("{plan} · {source} · {reading}"),
        None => format!("{source} · {reading}"),
    };
    ui.text(&summary).text_sm().muted();
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui::{App, Ui};
    use cpui_test::{Harness, Role, Setup};
    struct Demo {
        model: Model,
        workbench: Workbench,
    }
    impl App for Demo {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            self.workbench.render(ui, &mut self.model);
            self.workbench.overlays(ui, &mut self.model);
        }
    }
    #[test]
    fn workbench_renders_synthetic_overview_with_no_real_requests() {
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            Demo {
                model: Model::new(true),
                workbench: Workbench::default(),
            },
        );
        h.frame();
        assert!(
            h.find(Role::Button, "刷新设备").is_none(),
            "global refresh belongs to app toolbar"
        );
        let quota = h.get(Role::Button, "刷新额度");
        assert!(quota
            .node
            .description()
            .is_some_and(|text| text.contains("搜索筛选")));
    }
    #[test]
    fn overview_folds_each_device_without_removing_global_quota_scope() {
        let model = Model::new(true);
        let mut workbench = Workbench::default();
        let nodes = model
            .nodes
            .iter()
            .filter(|node| node.enabled)
            .cloned()
            .collect::<Vec<_>>();
        let expected = workbench.targets(&model, &nodes);
        assert!(!expected.is_empty());
        workbench
            .collapsed_devices
            .extend(nodes.iter().map(|n| n.id.clone()));
        assert_eq!(workbench.targets(&model, &nodes).len(), expected.len());
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        assert!(h.find(Role::Button, "展开全部").is_some());
        assert!(h.find(Role::Button, "刷新额度").is_some());
        assert!(h
            .all(Role::Button)
            .iter()
            .any(|e| e.name() == Some("展开账号")));
        h.click(Role::Button, "展开全部");
        h.frame();
        assert!(h.find(Role::Button, "收起全部").is_some());
        assert!(h
            .all(Role::Heading)
            .iter()
            .any(|e| e.name() == Some("Codex")));
        h.click(Role::Button, "收起全部");
        h.frame();
        assert!(h.find(Role::Button, "展开全部").is_some());
        assert!(!h
            .all(Role::Heading)
            .iter()
            .any(|e| e.name() == Some("Codex")));
        h.click(Role::Tab, "Codex");
        h.frame();
        assert!(h.find(Role::Button, "收起全部").is_some());
        assert!(h
            .all(Role::Heading)
            .iter()
            .any(|e| e.name() == Some("Codex")));
        h.click(Role::Tab, "全部账号");
        h.frame();
        assert!(h.find(Role::Button, "展开全部").is_some());
    }
    #[test]
    fn batch_preview_entry_is_read_only_in_demo() {
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            Demo {
                model: Model::new(true),
                workbench: Workbench::default(),
            },
        );
        h.click(Role::Button, "批量切号预检");
        h.frame();
        assert!(h.find(Role::Heading, "批量切号预检").is_some());
        assert!(h.get(Role::Button, "预检所选设备").node.is_disabled());
        assert!(h.find(Role::Button, "确认切换所选设备").is_none());
        h.click(Role::Button, "返回账号总览");
        h.frame();
        assert!(h.find(Role::Heading, "账号总览").is_some());
        assert!(h.find(Role::Button, "刷新额度").is_some());
    }
    struct CompactDemo(Demo);
    impl App for CompactDemo {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            ui.row().fill().children(|ui| {
                ui.column().w(206).h_fill();
                ui.column().fill().px(12).py(8).children(|ui| self.0.ui(ui));
            });
        }
    }
    #[test]
    fn the_one_device_add_entry_chooses_the_current_provider_and_keeps_independent_scope_discoverable(
    ) {
        for filter in [1, 2] {
            let mut model = Model::new(true);
            model.demo = false; // synthetic UI only: never submit a login or call model.update
            model.selected = Some("demo-local".into());
            let workbench = Workbench {
                filter,
                last_route: model.selected.clone(),
                ..Workbench::default()
            };
            let mut h = Harness::with(
                Setup::new().size(900, 600),
                CompactDemo(Demo { model, workbench }),
            );
            assert_eq!(
                h.all(Role::Button)
                    .iter()
                    .filter(|e| e.name() == Some("添加账号"))
                    .count(),
                1
            );
            assert!(h.find(Role::Button, "添加独立账号").is_none());
            h.click(Role::Button, "添加账号");
            h.frame();
            if filter == 1 {
                assert!(h.find(Role::Tab, "独立 CLI 账号").is_some());
                h.click(Role::Tab, "独立 CLI 账号");
                h.frame();
                assert!(h
                    .find(
                        Role::Label,
                        "每个独立 CLI 账号分别保存配置和凭据，不替换桌面端与普通 CLI 的共用登录。"
                    )
                    .is_some());
            } else {
                assert!(h.find(Role::Label, "AGY 计费方式").is_some());
                assert!(h.get(Role::Button, "打开登录终端").node.is_disabled());
            }
        }
    }

    #[test]
    fn codex_scope_bands_explain_and_distinguish_their_actions() {
        let mut model = Model::new(true);
        model.selected = Some("demo-local".into());
        let workbench = Workbench {
            filter: 1,
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        for (width, height) in [(900, 600), (1200, 780)] {
            h.resize(width, height);
            h.frame();
            let shared = h.get(Role::Heading, "桌面与 CLI 共用").rect();
            let independent = h.get(Role::Heading, "独立 CLI 账号").rect();
            let shared_hint = h
                .get(Role::Label, "Codex 桌面端与普通 CLI 使用同一个当前登录。")
                .rect();
            let independent_hint = h
                .get(
                    Role::Label,
                    "通过上方“添加账号”新增独立 CLI；默认账号仅供 default 任务。",
                )
                .rect();
            let saved = h.get(Role::Button, "当前登录已保存");
            assert!(saved.node.is_disabled());
            assert!(h.find(Role::Label, "已保存为：primary").is_some());
            let save = saved.rect();
            assert!(h.find(Role::Button, "添加独立账号").is_none());
            let add = h.get(Role::Button, "添加账号").rect();
            let first = h.get(Role::Label, "primary").rect();
            let isolated = h.get(Role::Label, "remote").rect();
            assert!(shared.y < shared_hint.y && shared_hint.y < first.y);
            assert!(
                first.y < independent.y
                    && independent.y < independent_hint.y
                    && independent_hint.y < isolated.y
            );
            assert!(save.x > shared.x && add.x > independent.x && add.y < shared.y);
            // Accessibility bounds may exist even when CPUI has clipped away a natural-height
            // panel. Verify visible high-contrast glyph pixels inside the actual rendered labels.
            let frame = h.snapshot();
            for r in [shared, first, independent] {
                let x0 = r.x.max(0.0).floor() as u32;
                let y0 = r.y.max(0.0).floor() as u32;
                let x1 = (r.x + r.w).ceil().max(0.0) as u32;
                let y1 = (r.y + r.h).ceil().max(0.0) as u32;
                let x1 = x1.min(frame.width);
                let y1 = y1.min(frame.height);
                assert!(x0 < x1 && y0 < y1, "label not visible: {r:?}");
                let mut min = u32::MAX;
                let mut max = 0;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let pixel = frame.pixels[(y * frame.width + x) as usize];
                        let brightness =
                            ((pixel >> 16) & 255) + ((pixel >> 8) & 255) + (pixel & 255);
                        min = min.min(brightness);
                        max = max.max(brightness);
                    }
                }
                assert!(
                    max.saturating_sub(min) >= 90,
                    "label has no painted contrast: {r:?}"
                );
            }
            for r in [
                shared,
                independent,
                shared_hint,
                independent_hint,
                save,
                add,
            ] {
                assert!(
                    r.w > 0.0 && r.h > 0.0 && r.x >= 206.0 && r.x + r.w <= width as f32 + 1.0,
                    "scope header clipped: {r:?} at {width}x{height}"
                );
            }
        }
    }
    // Exercise the same workbench at minimum and normal shell widths, with
    // a synthetic row that distinguishes a real 0% from a missing read.
    #[test]
    fn compact_agy_row_keeps_all_four_buckets_and_actions_visible() {
        let mut model = Model::new(true);
        model.selected = Some("demo-local".into());
        let q = model
            .snapshots
            .get_mut("demo-local")
            .unwrap()
            .quota
            .data
            .as_mut()
            .unwrap()
            .agy
            .iter_mut()
            .find(|q| q.alias == "gemini")
            .unwrap();
        let reset = "2027-01-01T08:15:00Z";
        let zero = q.buckets.gemini_5h.as_mut().unwrap();
        zero.remaining_pct = 0.0;
        zero.reset_at = Some(reset.into());
        q.buckets.gemini_weekly = None;
        let workbench = Workbench {
            filter: 2,
            search: "gemini".into(),
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        assert!(workbench
            .targets(&model, &[model.selected_node().unwrap().clone()])
            .is_empty());
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        for (width, height) in [(900, 600), (1200, 780)] {
            h.resize(width, height);
            h.frame();
            assert!(h.find(Role::Label, "共用登录暂不能安全查额").is_some());
            assert!(h.all(Role::Label).iter().any(|e| e
                .name()
                .is_some_and(|text| text.contains("仅缓存（非实时）"))));
            let blocked = h.get(Role::Button, "暂不可查");
            assert!(blocked.node.is_disabled());
            assert_eq!(blocked.node.description(), Some(AGY_SHARED_UNSAFE));
            assert!(h
                .find(Role::Label, "切换账号会更改此设备当前的 AGY 登录。")
                .is_some());
            assert!(h.find(Role::Label, "常规登录").is_none());
            let labels = [
                "Gemini 5 小时",
                "Gemini 周",
                "第三方 5 小时",
                "第三方 周",
                "0%",
                "未知",
                "32%",
                "12%",
                "重置未知",
                "gemini",
                "使用中 · 已保存",
            ];
            for label in labels {
                let e = h.get(Role::Label, label);
                let r = e.rect();
                assert!(
                    r.w > 0.0
                        && r.h > 0.0
                        && r.x >= 206.0
                        && r.x + r.w <= width as f32 + 1.0
                        && r.y >= 0.0
                        && r.y + r.h <= height as f32 + 1.0,
                    "{label}: {r:?} at {width}x{height}"
                );
            }
            let alias = h.get(Role::Label, "gemini").rect();
            let badge = h.get(Role::Label, "使用中 · 已保存").rect();
            assert!(badge.x >= alias.x + alias.w - 1.0);
            assert!(badge.x <= alias.x + alias.w + 12.0);
            assert!(h
                .find(Role::Label, &format!("{} 重置", local_stamp(reset)))
                .is_some());
            for label in ["暂不可查", "更多", "添加账号"] {
                let r = h.get(Role::Button, label).rect();
                assert!(
                    r.w > 0.0
                        && r.h > 0.0
                        && r.x >= 206.0
                        && r.x + r.w <= width as f32 + 1.0
                        && r.y >= 0.0
                        && r.y + r.h <= height as f32 + 1.0,
                    "{label}: {r:?} at {width}x{height}"
                );
            }
            let rectangles = ["Gemini 5 小时", "Gemini 周", "第三方 5 小时", "第三方 周"]
                .map(|label| h.get(Role::Label, label).rect());
            assert!((rectangles[0].y - rectangles[1].y).abs() < 2.0);
            assert!((rectangles[2].y - rectangles[3].y).abs() < 2.0);
            assert!(rectangles[2].y > rectangles[0].y);
            assert!(rectangles[2].y - rectangles[0].y <= 32.0);
        }
    }
    #[test]
    fn saved_agy_row_keeps_direct_query_and_rejects_unbound_readings() {
        let mut model = Model::new(true);
        model.selected = Some("demo-local".into());
        let workbench = Workbench {
            filter: 2,
            search: "research".into(),
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        assert_eq!(
            workbench
                .targets(&model, &[model.selected_node().unwrap().clone()])
                .len(),
            1
        );
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        assert!(h.find(Role::Label, "共用登录暂不能安全查额").is_none());
        assert!(h.find(Role::Button, "查额度").is_some());
        assert!(h.find(Role::Label, "82%").is_some());
        let row = h
            .app
            .0
            .model
            .snapshots
            .get_mut("demo-local")
            .unwrap()
            .quota
            .data
            .as_mut()
            .unwrap()
            .agy
            .iter_mut()
            .find(|q| q.alias == "research")
            .unwrap();
        row.quota_identity = None;
        h.frame();
        assert!(h.find(Role::Label, "82%").is_none());
        assert!(h.find(Role::Label, "尚未查询").is_some());
        assert!(h.find(Role::Button, "查额度").is_some());
    }
    #[test]
    fn project_account_displays_region_and_is_excluded_from_refresh() {
        let mut model = Model::new(true);
        model.selected = Some("demo-local".into());
        let node = model.selected_node().unwrap().clone();
        let snapshot = model.snapshots.get_mut(&node.id).unwrap();
        let Some(acct_protocol::AccountsData::List(list)) = &mut snapshot.accounts.data else {
            panic!("expected fixture list")
        };
        let account = list
            .accounts
            .iter_mut()
            .find(|a| a.provider == AccountProvider::Agy && a.alias == "gemini")
            .unwrap();
        account.auth_method = Some("gcp".into());
        account.project_id = Some("demo-project".into());
        account.location = Some("us-central1".into());
        let workbench = Workbench {
            filter: 2,
            search: "gemini".into(),
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        assert!(workbench.targets(&model, &[node]).is_empty());
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        assert!(h
            .find(Role::Label, "GCP 按项目计费 · 订阅额度不适用")
            .is_some());
        assert!(h
            .find(Role::Label, "项目 ID：demo-project · 地区：us-central1")
            .is_some());
        assert!(h.find(Role::Label, "项目名称：未获取").is_some());
        let snapshot = h.app.0.model.snapshots.get_mut("demo-local").unwrap();
        if let Some(acct_protocol::AccountsData::List(list)) = snapshot.accounts.data.as_mut() {
            list.accounts
                .iter_mut()
                .find(|r| r.provider == AccountProvider::Agy && r.alias == "gemini")
                .unwrap()
                .project_name = Some("本地命名演示".into());
        }
        h.frame();
        assert!(h
            .find(Role::Label, "项目名称（本地备注）：本地命名演示")
            .is_some());
        assert!(h.find(Role::Button, "查额度").is_none());
        assert!(h.find(Role::Label, "共用登录暂不能安全查额").is_none());
    }
    #[test]
    fn agy_unknown_shows_recovery_guidance_without_enabling_mutations() {
        let mut model = Model::new(true);
        model.selected = Some("demo-local".into());
        let snapshot = model.snapshots.get_mut("demo-local").unwrap();
        snapshot.status.data.as_mut().unwrap().providers.agy.error =
            acct_protocol::agy_status_error(
                acct_protocol::error_codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE,
            );
        let hint = agy_recovery_hint(Some(snapshot)).unwrap();
        let workbench = Workbench {
            filter: 2,
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        let mut h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        assert!(h.find(Role::Label, hint).is_some());
        assert!(h
            .find(
                Role::Label,
                "名单未知时不新增、重授或切换账号，以免误覆盖。"
            )
            .is_some());
        assert!(h.get(Role::Button, "添加账号").node.is_disabled());
        assert!(h.get(Role::Button, "重新读取账号状态").node.is_disabled());
        assert!(h.find(Role::Button, "打开恢复与体检").is_some());
        assert!(h.find(Role::Button, "复制 AGY 诊断").is_some());
        assert!(h
            .get(Role::Button, "读取 AGY 已保存恢复目标")
            .node
            .is_disabled());
        assert!(h.app.0.workbench.take_agy_saved_targets_request().is_none());
        assert!(h.find(Role::Button, "切换").is_none());
        assert!(h.find(Role::Button, "保存当前登录").is_none());
    }
    #[test]
    fn magpie_refresh_allocates_exact_nonoverlapping_gateway_sets() {
        let mut model = Model::new(true);
        let nodes = model.nodes[..2].to_vec();
        for (node, urls) in nodes.iter().zip([
            [
                "https://example.test/a",
                "https://example.test/b",
                "http://127.0.0.1:8080/v1",
            ],
            [
                "https://example.test/b/",
                "https://example.test/c",
                "http://127.0.0.1:8080/v1",
            ],
        ]) {
            let status = model
                .snapshots
                .get_mut(&node.id)
                .unwrap()
                .status
                .data
                .as_mut()
                .unwrap();
            status.providers.magpie.configured = Some(true);
            status.providers.magpie.gateways = urls
                .into_iter()
                .map(|url| acct_protocol::MagpieGatewayRef {
                    url: url.to_owned(),
                    name: None,
                })
                .collect();
        }
        let workbench = Workbench {
            filter: 3,
            ..Workbench::default()
        };
        let targets = workbench.targets(&model, &nodes);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].magpie_urls().len(), 3);
        assert_eq!(targets[1].magpie_urls().len(), 2);
        assert!(targets[1]
            .magpie_urls()
            .iter()
            .any(|u| u == "https://example.test/c"));
        assert!(targets[1]
            .magpie_urls()
            .iter()
            .any(|u| u == "http://127.0.0.1:8080/v1"));
        assert!(!targets[1].magpie_urls().iter().any(|u| u.contains("/b")));
    }
    #[test]
    fn configured_magpie_without_in_memory_readings_explains_refresh_path() {
        let mut model = Model::new(true);
        let id = model.nodes[0].id.clone();
        model.selected = Some(id.clone());
        let snapshot = model.snapshots.get_mut(&id).unwrap();
        snapshot.status.data.as_mut().unwrap().providers.magpie = acct_protocol::MagpieStatus {
            configured: Some(true),
            gateway: Some("https://fixture.example.test/v1".into()),
            error: None,
            gateways: vec![],
        };
        snapshot.quota.data = None;
        let workbench = Workbench {
            filter: 3,
            last_route: model.selected.clone(),
            ..Workbench::default()
        };
        let h = Harness::with(
            Setup::new().size(900, 600),
            CompactDemo(Demo { model, workbench }),
        );
        assert!(h
            .find(
                Role::Label,
                "网关额度仅保留到应用退出。请刷新此设备网关，重新读取当前额度。"
            )
            .is_some());
        assert!(h.get(Role::Button, "刷新此设备网关").node.is_disabled());
    }
    #[test]
    fn magpie_partial_display_keeps_prior_configured_rows_and_origin() {
        let gateway = |url: &str, name: &str| MagpieQuotaData {
            gateway: url.into(),
            gateway_name: Some(name.into()),
            ..Default::default()
        };
        let previous = QuotaData {
            magpie_gateways: vec![
                gateway("https://example.test/a", "A old"),
                gateway("https://example.test/b", "B old"),
                gateway("https://example.test/removed", "removed"),
            ],
            ..Default::default()
        };
        let update = QuotaData {
            magpie_gateways: vec![
                gateway("https://example.test/a", "A merged"),
                gateway("https://example.test/b/", "B fresh"),
                gateway("https://example.test/c", "C fresh"),
                gateway("https://foreign.test", "foreign"),
            ],
            ..Default::default()
        };
        let urls = [
            "https://example.test/a",
            "https://example.test/b",
            "https://example.test/c",
        ]
        .map(str::to_owned);
        let shown = displayed_gateways(
            "demo-local",
            &urls,
            &urls[1..],
            Some(&previous),
            Some(&update),
        );
        let observed = shown
            .into_iter()
            .map(|(data, fresh)| (data.gateway_name.as_deref().unwrap(), fresh))
            .collect::<Vec<_>>();
        assert_eq!(
            observed,
            vec![("A old", false), ("B fresh", true), ("C fresh", true)]
        );
    }
    #[test]
    fn project_billing_never_hides_same_alias_codex_or_unbound_agy() {
        let mut account: AccountEntry = serde_json::from_value(serde_json::json!({
            "provider": "agy", "alias": "same", "scope": null, "active": false,
            "email": null, "codex_home": null, "quota_identity": "slot-a",
        }))
        .unwrap();
        let mut data: QuotaData = serde_json::from_value(serde_json::json!({
            "codex": [], "agy": [{
                "alias": "same", "quota_identity": "slot-a", "active": false,
                "source": "project_billing", "agy_version": null, "snapshot_at": null,
                "buckets": {}, "error": null
            }], "magpie": null
        }))
        .unwrap();
        assert!(project_billing(&account, Some(&data)));
        let mut codex = account.clone();
        codex.provider = AccountProvider::Codex;
        codex.scope = Some(AccountScope::Desktop);
        assert!(!project_billing(&codex, Some(&data)));
        data.agy[0].quota_identity = None;
        assert!(!project_billing(&account, Some(&data)));
        data.agy[0].quota_identity = Some("other-slot".into());
        assert!(!project_billing(&account, Some(&data)));
        data.agy[0].quota_identity = account.quota_identity.clone();
        data.agy[0].project_id = Some("different-project".into());
        assert!(!project_billing(&account, Some(&data)));
        data.agy[0].project_id = None;
        data.agy.push(data.agy[0].clone());
        assert!(!project_billing(&account, Some(&data)));
        account.auth_method = Some("gcp".into());
        assert!(project_billing(&account, None));
    }
    #[test]
    fn shared_gateways_are_deduped_but_loopbacks_are_device_scoped() {
        assert_eq!(
            gateway_key("https://Example.test:443/v1/", "a"),
            gateway_key("https://example.test/v1", "b")
        );
        assert_ne!(
            gateway_key("http://127.0.0.1:8080/v1", "a"),
            gateway_key("http://127.0.0.1:8080/v1", "b")
        );
        assert!(gateway_key("https://user:password@example.test", "a").is_none());
    }
}
