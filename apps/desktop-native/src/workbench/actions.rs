//! Native command dialogs. Capture endpoint and slot, check fresh roster, and validate receipts.
use super::{
    agy_switch_intent::{self as agy_intent, Selection as AgySelection},
    guards::*,
    quotas::Queries,
    save_state::{shared_active, validate_save, SaveView},
    switch_intent::{self as intent, Selection},
};
use crate::{
    commands::{
        self, AccountImportRequest, AccountLoginOutcome, AccountRemoveRequest,
        AccountRenameRequest, AccountSaveRequest, AccountVerifyRequest, CheckedDevice,
        LoginFailureCode, PickPathKind, ServiceCodexRequest, TerminalOpenRequest,
    },
    model::{Model, Pending},
};
use acct_protocol::{
    AccountAction, AccountActionData, AccountEntry, AccountProvider, AccountScope, AccountsData,
    AgyIntentLayout, AgyLoginBilling, AgyLoginReceipt, AgySwitchIntentInspection,
    AgySwitchIntentReceipt, AgySwitchIntentRequest, DesktopResumeCandidate, DesktopResumePlan,
    HostInfo, ServiceAction, SharedLoginIntent, StateBackend, StatusData, SwitchData,
    SwitchIntentInspection, SwitchIntentReceipt, SwitchIntentRequest, SwitchIntentState,
};
use acct_transport::{
    chrome::{safe_url, ChromeOpenRequest, ChromeProfileInfo},
    fleet::{NodeCallOutcome, NodeSnapshot},
    ManagedNode, NodeTarget,
};
use cpui::Ui;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Add,
    ProjectNote,
    Verify,
    Rename,
    Remove,
    Switch,
    Chrome,
}
#[derive(Clone, Default, PartialEq, Eq)]
struct SwitchOptions {
    source: String,
    backend: usize,
    force: bool,
    reload: bool,
}
impl SwitchOptions {
    fn backend(&self) -> Option<StateBackend> {
        match self.backend {
            1 => Some(StateBackend::Sqlite),
            2 => Some(StateBackend::Json),
            _ => None,
        }
    }
}
#[derive(Clone)]
struct Plan {
    device: CheckedDevice,
    data: SwitchData,
    options: SwitchOptions,
    status: StatusData,
    current: Option<String>,
    intent: Option<(HostInfo, SwitchIntentReceipt)>,
    agy_intent: Option<(HostInfo, AgySwitchIntentReceipt)>,
    prepared_at: Instant,
}
impl Plan {
    fn review_host_id(&self) -> Option<(&HostInfo, &str, AccountProvider)> {
        if let Some((host, receipt)) = &self.intent {
            Some((host, &receipt.confirmation, AccountProvider::Codex))
        } else {
            self.agy_intent
                .as_ref()
                .map(|(host, receipt)| (host, receipt.confirmation.as_str(), AccountProvider::Agy))
        }
    }
}
struct Verified {
    url: String,
    email: Option<String>,
}
enum Reply {
    Pick(Option<String>),
    Login(AccountLoginOutcome, Option<RecheckState>, LoginBaseline),
    LoginBeforeStart(&'static str, Option<String>),
    Recheck(RecheckState),
    RecheckAgy(RecheckState),
    NativeGcpCheck(String),
    Terminal(LoginBaseline, acct_transport::terminal::TerminalSession),
    ProjectNote,
    Account(AccountActionData),
    Imported {
        receipt: Option<AccountActionData>,
        fresh: Result<Box<NodeSnapshot>, String>,
    },
    Renamed,
    IntentPlan(
        Box<NodeCallOutcome<SwitchIntentReceipt>>,
        SwitchOptions,
        Box<StatusData>,
        Option<String>,
        Box<CheckedDevice>,
        Box<HostInfo>,
        Box<Selection>,
    ),
    IntentCommitted(Box<NodeCallOutcome<SwitchIntentReceipt>>, Option<String>),
    IntentInspected(Box<NodeCallOutcome<SwitchIntentInspection>>),
    AgyIntentPlan(
        Box<NodeCallOutcome<AgySwitchIntentReceipt>>,
        SwitchOptions,
        Box<StatusData>,
        Option<String>,
        Box<CheckedDevice>,
        Box<HostInfo>,
        Box<AgySelection>,
    ),
    AgyIntentCommitted(Box<NodeCallOutcome<AgySwitchIntentReceipt>>),
    AgyIntentInspected(Box<NodeCallOutcome<AgySwitchIntentInspection>>),
    ResumePlan(DesktopResumePlan),
    Started(bool),
    Stopped(bool),
    Chrome(bool),
    Profiles(Vec<ChromeProfileInfo>),
    Preferences(crate::store::DesktopPreferences),
    Sources(Vec<(String, String)>, usize),
}
#[derive(Clone, Copy)]
enum Submit {
    Browser,
    Terminal,
    Save,
    Import,
    ProjectNote,
    Verify,
    Rename,
    Remove,
    Pick(PickPathKind),
    Recheck,
    CheckNativeGcp,
    Preflight,
    Switch,
    InspectSwitch,
    ResumePlan,
    Start,
    Stop,
    Chrome,
    Profiles,
    BindChrome,
    ClearChrome,
    Sources,
}

#[derive(Clone, Default)]
struct LoginBaseline {
    aliases: Vec<String>,
    identities: Vec<String>,
}
impl LoginBaseline {
    fn capture(
        roster: &[AccountEntry],
        provider: AccountProvider,
        scope: Option<AccountScope>,
    ) -> Self {
        let mut result = Self::default();
        for row in roster
            .iter()
            .filter(|r| r.provider == provider && r.scope == scope)
        {
            result.aliases.push(row.alias.clone());
            if let Some(identity) = &row.reauth_identity {
                result.identities.push(identity.clone());
            }
        }
        result
    }
}

pub(super) struct Flow {
    pub node: ManagedNode,
    pub kind: Kind,
    expected: Option<AccountEntry>,
    pub alias: String,
    pub provider: usize,
    pub scope: usize,
    agy_billing: usize,
    agy_project: String,
    agy_location: usize,
    region_source: Option<AccountEntry>,
    project_note: String,
    mode: usize,
    path: String,
    new_alias: String,
    options: SwitchOptions,
    plan: Option<Plan>,
    intent_attempt: Option<Plan>,
    recovery_target: Option<CheckedDevice>,
    intent_reconciled: bool,
    resume: Option<DesktopResumePlan>,
    save_source: Option<AccountEntry>,
    save_target: Option<CheckedDevice>,
    resume_lookup_requested: bool,
    candidate: Option<usize>,
    apply_saved: bool,
    message: Option<String>,
    diagnostic: Option<String>,
    progress: Option<Pending<Reply>>,
    started: Option<Instant>,
    receipt: bool,
    receipt_identity: Option<String>,
    login_target: Option<CheckedDevice>,
    login_intent: Option<SharedLoginIntent>,
    agy_attempt: Option<String>,
    login_baseline: Option<LoginBaseline>,
    browser_pending: bool,
    complete: bool,
    login_unconfirmed: bool,
    verified: Option<Verified>,
    switched: bool,
    opened: bool,
    profiles: Vec<ChromeProfileInfo>,
    profile_selection: Option<usize>,
    open: bool,
    next_plan: Option<Instant>,
    pending_type: Option<Submit>,
    sources: Vec<(String, String)>,
    deferred: Option<Submit>,
    stop_required: bool,
    agy_layout_hint: Option<AgyIntentLayout>,
}
impl Flow {
    pub fn new(node: &ManagedNode, kind: Kind, account: Option<&AccountEntry>) -> Self {
        let provider = usize::from(account.is_some_and(|a| a.provider == AccountProvider::Agy));
        let scope = usize::from(account.is_some_and(|a| a.scope == Some(AccountScope::Headless)));
        Self {
            node: node.clone(),
            kind,
            expected: account.cloned(),
            alias: account.map(|a| a.alias.clone()).unwrap_or_default(),
            provider,
            scope,
            agy_billing: 0,
            agy_project: String::new(),
            agy_location: 0,
            region_source: None,
            project_note: account
                .and_then(|a| a.project_name.clone())
                .unwrap_or_default(),
            mode: 0,
            path: String::new(),
            new_alias: String::new(),
            options: SwitchOptions::default(),
            plan: None,
            intent_attempt: None,
            recovery_target: None,
            intent_reconciled: false,
            resume: None,
            save_source: None,
            save_target: None,
            resume_lookup_requested: false,
            candidate: None,
            apply_saved: false,
            message: None,
            diagnostic: None,
            progress: None,
            started: None,
            receipt: false,
            receipt_identity: None,
            login_target: None,
            login_intent: None,
            agy_attempt: None,
            login_baseline: None,
            browser_pending: false,
            complete: false,
            login_unconfirmed: false,
            verified: None,
            switched: false,
            opened: false,
            profiles: Vec::new(),
            profile_selection: None,
            open: true,
            next_plan: (kind == Kind::Switch).then(Instant::now),
            pending_type: None,
            sources: Vec::new(),
            deferred: None,
            stop_required: false,
            agy_layout_hint: None,
        }
    }
    pub fn switch(
        node: &ManagedNode,
        account: &AccountEntry,
        apply_saved: bool,
        model: &Model,
    ) -> Self {
        let mut f = Self::new(node, Kind::Switch, Some(account));
        f.apply_saved = apply_saved;
        f.recovery_target = Some(CheckedDevice::new(node, &model.preferences));
        f
    }
    fn checked_recovery_target(&self, model: &Model) -> Option<CheckedDevice> {
        // If a switch was submitted, follow its exact captured device (including
        // the local acct preference); otherwise use the original dialog binding.
        let expected = self
            .intent_attempt
            .as_ref()
            .map(|plan| &plan.device)
            .or(self.recovery_target.as_ref())?;
        model
            .nodes
            .iter()
            .any(|node| expected.matches_current(node, &model.preferences))
            .then(|| expected.clone())
    }
    pub fn add(
        node: &ManagedNode,
        provider: AccountProvider,
        scope: Option<AccountScope>,
        mode: usize,
    ) -> Self {
        let mut f = Self::new(node, Kind::Add, None);
        f.provider = usize::from(provider == AccountProvider::Agy);
        f.scope = usize::from(scope == Some(AccountScope::Headless));
        f.mode = mode;
        f
    }
    pub fn add_region(node: &ManagedNode, source: &AccountEntry) -> Self {
        let mut flow = Self::add(node, AccountProvider::Agy, None, 0);
        flow.region_source = Some(source.clone());
        flow.agy_billing = 2;
        flow.agy_project = source.project_id.clone().unwrap_or_default();
        flow
    }
    pub fn save(node: &ManagedNode, row: &AccountEntry, model: &Model) -> Self {
        let mut flow = Self::add(node, row.provider, row.scope, 1);
        flow.save_source = Some(row.clone());
        flow.save_target = Some(CheckedDevice::new(node, &model.preferences));
        flow
    }
    fn provider(&self) -> AccountProvider {
        if self.provider == 1 {
            AccountProvider::Agy
        } else {
            AccountProvider::Codex
        }
    }
    fn scope(&self) -> Option<AccountScope> {
        if self.provider() == AccountProvider::Agy {
            None
        } else {
            Some(if self.scope == 1 && self.mode == 0 {
                AccountScope::Headless
            } else {
                AccountScope::Desktop
            })
        }
    }
    fn agy_login_billing(&self) -> Result<AgyLoginBilling, &'static str> {
        let billing = if let Some(source) = &self.region_source {
            if source
                .reauth_identity
                .as_deref()
                .is_none_or(|id| !acct_protocol::valid_agy_credential_identity(id))
                || !matches!(source.auth_method.as_deref(), Some("business" | "gcp"))
            {
                return Err("原 GCP 授权身份或计费路由尚未确认，请刷新设备。");
            }
            let old_region = source
                .location
                .as_deref()
                .filter(|region| {
                    ["global", "us", "eu"]
                        .iter()
                        .any(|r| region.eq_ignore_ascii_case(r))
                })
                .ok_or("原地区尚未确认，请先核对原厂登录。")?;
            let new_region = match self.agy_location {
                1 => "global",
                2 => "us",
                3 => "eu",
                _ => return Err("请选择要新增授权的地区。"),
            };
            if old_region.eq_ignore_ascii_case(new_region) {
                return Err("请选择与原授权不同的地区。");
            }
            AgyLoginBilling::Gcp {
                project_id: source.project_id.clone().unwrap_or_default(),
                location: Some(new_region.into()),
            }
        } else if let Some(account) = &self.expected {
            if account
                .reauth_identity
                .as_deref()
                .is_none_or(|id| !acct_protocol::valid_agy_credential_identity(id))
            {
                return Err("无法核对原 AGY 凭据身份。请更新设备 acct、刷新名单后重新选择。");
            }
            let auth = account.auth_method.as_deref().unwrap_or("");
            if auth.eq_ignore_ascii_case("consumer") {
                AgyLoginBilling::Subscription
            } else if auth.eq_ignore_ascii_case("business") || auth.eq_ignore_ascii_case("gcp") {
                AgyLoginBilling::Gcp {
                    project_id: account.project_id.clone().unwrap_or_default(),
                    location: account.location.clone(),
                }
            } else {
                return Err("原 AGY 账号的计费方式尚未确认。请更新设备 acct、刷新名单后再重新授权；不要猜测计费类型。");
            }
        } else {
            match self.agy_billing {
                1 => AgyLoginBilling::Subscription,
                2 => AgyLoginBilling::Gcp {
                    project_id: self.agy_project.trim().to_owned(),
                    location: match self.agy_location {
                        1 => Some("global".into()),
                        2 => Some("us".into()),
                        3 => Some("eu".into()),
                        _ => None,
                    },
                },
                _ => return Err("请选择订阅账号或 GCP 项目。"),
            }
        };
        if !billing.is_valid() {
            return Err("请填写有效的 GCP 项目 ID；地区可不指定，或选择 global、us、eu。");
        }
        if let Some(account) = &self.expected {
            if !billing.matches(
                account.auth_method.as_deref(),
                account.project_id.as_deref(),
                account.location.as_deref(),
            ) {
                return Err("原计费路由无法确认，请更新 acct、刷新名单后重新选择。");
            }
        }
        Ok(billing)
    }

    fn selected_login_intent(
        &self,
        submit: Submit,
    ) -> Result<Option<SharedLoginIntent>, &'static str> {
        if matches!(submit, Submit::Recheck) {
            return Ok(self.login_intent.clone());
        }
        if !matches!(submit, Submit::Browser | Submit::Terminal) {
            return Ok(None);
        }
        if self.provider() == AccountProvider::Agy {
            let billing = self.agy_login_billing()?;
            if matches!(submit, Submit::Browser) && matches!(billing, AgyLoginBilling::Gcp { .. }) {
                return Err("AGY GCP 项目登录必须使用交互式终端。");
            }
            if let Some(source) = &self.region_source {
                return Ok(Some(SharedLoginIntent::AgyRegion {
                    billing,
                    source_identity: source
                        .reauth_identity
                        .clone()
                        .ok_or("原授权身份尚未确认。")?,
                }));
            }
            return Ok(Some(SharedLoginIntent::Agy {
                billing,
                expected_identity: self
                    .expected
                    .as_ref()
                    .and_then(|a| a.reauth_identity.clone()),
            }));
        }
        Ok((self.scope() == Some(AccountScope::Desktop)).then(|| {
            self.expected
                .as_ref()
                .and_then(|a| a.reauth_identity.clone())
                .map_or(SharedLoginIntent::New, SharedLoginIntent::Reauthorize)
        }))
    }

    fn command_alias(&self, submit: Submit) -> String {
        if matches!(submit, Submit::Import) && self.provider() == AccountProvider::Agy {
            // A legacy remote may accept a single alias for a multi-account
            // export, commit it, then return a list. Do not send that
            // ambiguous option for an opaque AGY import.
            String::new()
        } else if self.expected.is_some() {
            self.alias.clone()
        } else {
            self.alias.trim().to_owned()
        }
    }
    fn title(&self) -> &'static str {
        match self.kind {
            Kind::Add if self.expected.is_some() => "重新授权账号",
            Kind::Add if self.region_source.is_some() => "添加其他地区授权",
            Kind::Add => "添加账号",
            Kind::ProjectNote => "编辑项目名称备注",
            Kind::Verify if self.provider() == AccountProvider::Codex => "核对 Codex 登录身份",
            Kind::Verify => "验证账号",
            Kind::Rename => "重命名账号",
            Kind::Remove => "移除账号",
            Kind::Switch if self.apply_saved => "应用新授权",
            Kind::Switch if self.scope() == Some(AccountScope::Headless) => "设置默认账号",
            Kind::Switch => "切换账号",
            Kind::Chrome => "在 Chrome 中打开",
        }
    }
    fn ready(&self, model: &Model) -> bool {
        model.nodes.iter().any(|n| same_node(n, &self.node))
            && provider_reason(model.snapshot(&self.node.id), Some(self.provider())).is_none()
    }
    fn bound(&self, model: &Model) -> bool {
        let Some(expected) = self.expected.as_ref().or(self.region_source.as_ref()) else {
            return true;
        };
        model
            .snapshot(&self.node.id)
            .and_then(|s| unique_row(accounts(s), expected))
            .is_some_and(|a| {
                if self.kind == Kind::ProjectNote {
                    reauth_equal(expected, a) && expected.project_name == a.project_name
                } else if self.kind == Kind::Add {
                    reauth_equal(expected, a)
                } else {
                    binding_equal(expected, a)
                }
            })
    }
    fn can_switch(&self, model: &Model) -> bool {
        let Some(a) = &self.expected else {
            return false;
        };
        let Some(s) = model.snapshot(&self.node.id) else {
            return false;
        };
        self.bound(model)
            && self.ready(model)
            && (a.provider != AccountProvider::Agy
                || a.reauth_identity
                    .as_deref()
                    .is_some_and(acct_protocol::valid_agy_credential_identity))
            && if self.apply_saved {
                a.reauth_pending == Some(true)
                    && a.scope != Some(AccountScope::Headless)
                    && a.reauth_identity.as_ref().is_some_and(|s| !s.is_empty())
            } else {
                current_alias(s, a.provider, a.scope) != Some(a.alias.as_str())
                    && !(a.provider == AccountProvider::Agy
                        && a.alias == "active"
                        && a.reauth_identity.is_none())
            }
    }
    fn plan_current(&self, model: &Model) -> bool {
        self.intent_attempt.is_none()
            && self.can_switch(model)
            && self.plan.as_ref().is_some_and(|p| {
                p.options == self.options
                    && p.device.matches_current(&self.node, &model.preferences)
                    && model.snapshot(&self.node.id).is_some_and(|s| {
                        p.prepared_at.elapsed() < Duration::from_secs(270)
                            && (if self.provider() == AccountProvider::Codex {
                                s.status.data.as_ref() == Some(&p.status)
                                    && p.intent.as_ref().zip(self.expected.as_ref()).is_some_and(
                                        |((host, receipt), target)| {
                                            intent::current_plan(receipt, host, s, target)
                                        },
                                    )
                            } else {
                                p.agy_intent
                                    .as_ref()
                                    .zip(self.expected.as_ref())
                                    .is_some_and(|((host, receipt), target)| {
                                        agy_intent::current_plan(receipt, host, s, target)
                                    })
                            })
                            && current_alias(
                                s,
                                self.provider(),
                                self.expected.as_ref().and_then(|a| a.scope),
                            ) == p.current.as_deref()
                    })
            })
    }
    fn open_ready(&self, model: &Model) -> bool {
        model.snapshot(&self.node.id).is_some_and(|s| {
            provider_reason(Some(s), Some(AccountProvider::Codex)).is_none()
                && s.status.data.as_ref().is_some_and(|v| {
                    v.providers.codex.active.as_deref() == Some(self.alias.as_str())
                })
                && (!self.apply_saved
                    || self
                        .expected
                        .as_ref()
                        .and_then(|a| unique_row(accounts(s), a).map(|row| (a, row)))
                        .is_some_and(|(a, row)| {
                            reauth_receipt(a, row) && row.reauth_pending != Some(true)
                        }))
        })
    }
    fn blocked(&self, model: &Model) -> Option<&'static str> {
        if model.demo {
            return Some("演示数据：不会调用实际账号或设备");
        }
        if self.deferred.is_some() {
            return Some("正在清理旧额度历史，完成后重新核对目标");
        }
        if self.progress.is_some() || model.busy(Some(&self.node.id)) {
            return Some("正在进行设备操作");
        }
        if !self.ready(model) {
            return provider_reason(model.snapshot(&self.node.id), Some(self.provider()))
                .or(Some("设备连接已变更，请重新选择"));
        }
        if !self.switched && !self.login_unconfirmed && !self.bound(model) {
            return Some("目标账号身份或登录目录已变更，请重新选择");
        }
        None
    }
    fn resume_eligible(&self) -> bool {
        self.kind == Kind::Switch
            && self.provider() == AccountProvider::Codex
            && self.scope() == Some(AccountScope::Desktop)
            && matches!(self.node.target, NodeTarget::Local)
            && !self.apply_saved
    }

    fn accept_resume_plan(&mut self, plan: DesktopResumePlan) {
        // Even a unique interrupted turn may have been stopped by the user.
        // Listing candidates is read-only; a new follow-up always needs an
        // explicit selection in the switch confirmation.
        self.resume = Some(plan);
        self.candidate = None;
    }

    fn invalidate_plan(&mut self) {
        self.plan = None;
        self.resume = None;
        self.resume_lookup_requested = false;
        self.candidate = None;
        self.next_plan = Some(Instant::now() + Duration::from_millis(250));
    }
    fn draw(&mut self, ui: &mut Ui<'_>, model: &Model) -> Option<Submit> {
        let blocked = self.blocked(model);
        let enabled = blocked.is_none() && !self.complete;
        let mut submit = None;
        ui.text(format_args!(
            "{} · {} · {}",
            self.node.name,
            provider_name(self.provider()),
            if self.kind == Kind::Add && self.mode == 2 && self.provider() == AccountProvider::Codex
            {
                "按文件位置识别"
            } else {
                scope_label(self.scope())
            }
        ))
        .muted()
        .text_sm();
        if let Some(problem) = blocked {
            ui.text(problem).muted().text_sm();
            if self.provider() == AccountProvider::Agy {
                if let Some(hint) = agy_recovery_hint(model.snapshot(&self.node.id)) {
                    ui.text(hint).muted().text_sm().w_fill();
                }
            }
        }
        if let Some(message) = &self.message {
            ui.text(message).w_fill().selectable();
            if let Some(diagnostic) = self.diagnostic.as_ref() {
                // An explicit bounded, redacted CLI diagnostic, never raw token
                // files, browser authorization URL or provider stdout.
                ui.collapsible("技术诊断（脱敏）").children(|ui| {
                    ui.text(diagnostic).w_fill().selectable();
                });
            }
            if ui.button("复制操作结果").small().outline().clicked() {
                let detail = match &self.diagnostic {
                    Some(d) => format!("{message}\n技术诊断：{d}"),
                    None => message.clone(),
                };
                ui.copy_text(detail);
            }
        }
        if self.progress.is_some() {
            ui.text("正在等待设备回执…").muted();
        }
        match self.kind {
            Kind::Add => {
                let login_locked = self.progress.is_some()
                    || self.deferred.is_some()
                    || self.login_unconfirmed
                    || self.receipt
                    || self.complete;
                if self.expected.is_none() && self.region_source.is_none() {
                    let provider = self.provider;
                    let mode = self.mode;
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.tabs(&mut self.provider, &[(0, "Codex"), (1, "AGY")])
                            .disabled(login_locked);
                        if self.provider != provider {
                            // AGY accepts a directory; Codex requires a file.
                            // A provider change must not retain the earlier path.
                            self.path.clear();
                            self.agy_billing = 0;
                            self.agy_project.clear();
                            self.agy_location = 0;
                        }
                        ui.tabs(
                            &mut self.mode,
                            &[(0, "登录"), (1, "保存当前"), (2, "从文件导入")],
                        )
                        .disabled(login_locked);
                    });
                    if (self.mode != mode || self.provider != provider)
                        && (self.mode == 1 || mode == 1)
                    {
                        self.save_source = None;
                        self.save_target = None;
                        self.alias.clear();
                    }
                    if self.provider() == AccountProvider::Codex && self.mode == 0 {
                        ui.tabs(
                            &mut self.scope,
                            &[(0, "桌面与 CLI 共用"), (1, "独立 CLI 账号")],
                        )
                        .disabled(login_locked);
                    }
                }
                if let Some(source) = &self.region_source {
                    ui.text(format_args!(
                        "原账号：{} · 原地区：{}",
                        source.alias,
                        source.location.as_deref().unwrap_or("未确认")
                    ))
                    .text_sm()
                    .muted()
                    .w_fill();
                    ui.text("为同一 Google 身份和项目新增一份地区授权，不修改原凭据或当前登录；保存后可从列表切换。").text_sm().muted().w_fill();
                }
                if let Some(a) = &self.expected {
                    ui.text("只为原账号重新授权，不能换成其他账号。")
                        .text_sm()
                        .muted();
                    if let Some(email) = &a.email {
                        ui.text(email).text_sm();
                    }
                    if let Some(project) = &a.project_id {
                        ui.text(format_args!("项目 {project}")).text_sm();
                    }
                }
                if self.mode == 2 && self.expected.is_none() {
                    if self.provider() == AccountProvider::Codex {
                        ui.text(
                            "请选择 Codex 登录文件（通常为 auth.json）。位于目标设备独立账号目录中的文件按该槽导入，其他文件保存为共用账号。",
                        )
                        .text_sm()
                        .muted();
                    } else {
                        ui.text("支持单个凭据文件或 Antigravity Tools 导出文件、目录。导入时保留来源名称或自动命名；如需改名，请导入后按账号操作。")
                            .text_sm().muted().w_fill();
                    }
                    ui.text("导入位置").font_medium();
                    if matches!(self.node.target, NodeTarget::Local) {
                        ui.text_input(&mut self.path)
                            .read_only()
                            .placeholder("还未选择")
                            .w_fill();
                        ui.row().gap(8).children(|ui| {
                            if ui
                                .button("选择文件…")
                                .outline()
                                .disabled(!enabled)
                                .clicked()
                            {
                                submit = Some(Submit::Pick(PickPathKind::File));
                            }
                            if self.provider() == AccountProvider::Agy
                                && ui
                                    .button("选择目录…")
                                    .outline()
                                    .disabled(!enabled)
                                    .clicked()
                            {
                                submit = Some(Submit::Pick(PickPathKind::Directory));
                            }
                        });
                    } else {
                        let placeholder = if self.provider() == AccountProvider::Codex {
                            "目标设备上 auth.json 的绝对路径"
                        } else {
                            "目标设备上文件或目录的绝对路径"
                        };
                        ui.text_input(&mut self.path)
                            .placeholder(placeholder)
                            .w_fill()
                            .disabled(login_locked);
                    }
                }
                let mut save_enabled = false;
                let mut original_alias = false;
                if self.mode == 1 {
                    let view = SaveView::for_node(model, &self.node, self.provider());
                    let target = CheckedDevice::new(&self.node, &model.preferences);
                    if let Some(row) = view.row() {
                        ui.text(format_args!(
                            "当前登录：{}",
                            row.email.as_deref().unwrap_or(&row.alias)
                        ))
                        .truncate();
                        if self.save_source.is_none() && view.allowed() {
                            self.save_source = Some(row.clone());
                            self.save_target = Some(target.clone());
                        }
                        if view.allowed()
                            && self.save_source.as_ref() == Some(row)
                            && self.save_target.as_ref() == Some(&target)
                        {
                            save_enabled = true;
                            if row.login_save_state == Some(acct_protocol::LoginSaveState::Changed)
                            {
                                self.alias.clone_from(&row.alias);
                                original_alias = true;
                            }
                        }
                    }
                    if !save_enabled && view.allowed() {
                        ui.text("当前登录已变化，请重新选择后再填写别名。")
                            .muted()
                            .text_sm();
                        if ui
                            .button("重新选择当前登录")
                            .outline()
                            .small()
                            .disabled(!enabled)
                            .clicked()
                        {
                            self.save_source = view.row().cloned();
                            self.save_target = Some(target);
                            self.alias.clear();
                        }
                    } else if let Some(row) = view.row().filter(|_| !view.allowed()) {
                        ui.text(format_args!("{}：{}", view.label(), row.alias))
                            .font_medium();
                    }
                    ui.text(view.hint()).text_sm().muted().w_fill();
                }
                if (self.mode != 1 || save_enabled)
                    && (self.mode != 2 || self.provider() == AccountProvider::Codex)
                {
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.text(if self.mode == 2 {
                            "账号别名（可选）"
                        } else if self.region_source.is_some() {
                            "新授权别名"
                        } else {
                            "账号别名"
                        })
                        .font_medium();
                        if self.expected.is_some() || original_alias {
                            ui.text_input(&mut self.alias).read_only().w_fill();
                        } else {
                            ui.text_input(&mut self.alias)
                                .placeholder("例如 work")
                                .w_fill()
                                .disabled(login_locked);
                        }
                    });
                }
                if self.mode == 0 {
                    if self.provider() != AccountProvider::Agy {
                        ui.text(match self.scope() {
                        Some(AccountScope::Headless) => "每个独立 CLI 账号分别保存配置和凭据，不替换桌面端与普通 CLI 的共用登录。",
                        Some(AccountScope::Desktop) => "Codex 桌面端与普通 CLI 使用同一登录。新授权先单独保存，另行应用或切换后生效。",
                        None => "新授权先单独保存，另行应用或切换后生效。",
                    })
                    .text_sm()
                    .muted()
                    .w_fill();
                        if !matches!(self.node.target, NodeTarget::Local) {
                            ui.text("远程 Codex 使用原厂设备码授权。请在目标终端按 Codex 提示，在可信浏览器完成登录；无需复制 localhost 回调。")
                                .text_sm().w_fill();
                            ui.text("若提示未启用设备码授权，请在 Codex 账号的安全设置启用该功能（团队账号可能需管理员允许），之后重新打开登录终端。不要把一次性验证码粘贴到 LoginFerry 或日志。")
                                .text_sm().muted().w_fill();
                        }
                    }
                    let mut agy_route = None;
                    if self.provider() == AccountProvider::Agy {
                        ui.column().w_fill().gap(6).children(|ui| {
                            if self.region_source.is_none() {
                                ui.text("新授权先单独保存，另行应用或切换后生效。").text_sm().muted().w_fill();
                            }
                        if let Some(source) = &self.region_source {
                            ui.text(format_args!("Google Cloud 项目 ID：{}", source.project_id.as_deref().unwrap_or("未确认"))).font_medium().w_fill();
                            ui.text("新地区").font_medium();
                            ui.tabs(&mut self.agy_location, &[(0,"请选择"), (1,"global"), (2,"us"), (3,"eu")]).disabled(login_locked);
                        } else if self.expected.is_none() {
                            ui.text("AGY 计费方式").font_medium();
                            ui.tabs(
                                &mut self.agy_billing,
                                &[(0, "请选择"), (1, "订阅账号"), (2, "GCP 项目")],
                            )
                            .disabled(login_locked);
                            if self.agy_billing == 2 {
                                ui.row().w_fill().gap(10).items_start().children(|ui| {
                                    ui.column().w_fill().gap(5).children(|ui| {
                                        ui.text("Google Cloud 项目 ID").font_medium();
                                        ui.text_input(&mut self.agy_project)
                                            .placeholder("例如 my-project-123").w_fill().disabled(login_locked);
                                    });
                                    ui.column().w(230).gap(5).children(|ui| {
                                        ui.text("地区（可选）").font_medium();
                                        ui.tabs(&mut self.agy_location, &[(0, "不指定"), (1, "global"), (2, "us"), (3, "eu")]).disabled(login_locked);
                                    });
                                });
                            }
                        } else if let Ok(billing) = self.agy_login_billing() {
                            match billing {
                                AgyLoginBilling::Subscription => {
                                    ui.text("计费方式：订阅账号（保持原方式）").font_medium();
                                }
                                AgyLoginBilling::Gcp {
                                    project_id,
                                    location,
                                } => {
                                    ui.text(format_args!("计费方式：GCP 项目 {project_id}"))
                                        .font_medium();
                                    if let Some(region) = location {
                                        ui.text(format_args!("原地区：{region}")).text_sm().muted();
                                    }
                                }
                            }
                        }
                            agy_route = Some(self.agy_login_billing());
                    if let Some(Err(problem)) = agy_route.as_ref() {
                        ui.text(*problem).text_sm().muted().w_fill();
                    }
                    if matches!(agy_route.as_ref(), Some(Ok(AgyLoginBilling::Gcp { .. }))) {
                        ui.text("Continue with Google；若出现计划选择，选 Other plan options → Gemini platform API（PAYG）或 Enterprise。核对项目/地区，完成 /exit，勿 /logout 或发任务。").text_sm().w_fill();
                        if self.expected.is_none() && self.region_source.is_none() {
                            ui.text("1.6.4 若自动选个人计划，退出本次终端，勿改设置/ADC。原厂 App：Settings > Account > Manage → Use a Google Cloud project ID；远端 Connect over SSH 到此设备同一用户，再核对/保存当前登录。").text_sm().muted().w_fill();
                        } else {
                            ui.text("若 1.6.4 自动选择个人计划或没有 GCP 入口，请停止，不改设置/ADC。原厂 App 的 GCP 登录不等于本次独立重授或异区授权。").text_sm().muted().w_fill();
                        }
                    }
                    if agy_route.as_ref().is_some_and(|r| r.is_ok()) {
                        if matches!(agy_route.as_ref(), Some(Ok(AgyLoginBilling::Subscription))) && !matches!(self.node.target,NodeTarget::Local) {
                            ui.text("远端订阅使用原厂手动 URL/验证码流程，在可信浏览器完成后按终端提示操作。").text_sm().muted().w_fill();
                        }
                        ui.text(if matches!(agy_route.as_ref(),Some(Ok(AgyLoginBilling::Gcp{..}))) {"旧 acct 请升级；不回退订阅。保存回执仅核项目/指定地区，不判计费子型。"} else {"旧 acct 不支持计费参数时请升级；不回退其他计费方式。"}).text_sm().muted().w_fill();
                    }
                        });
                    }
                    let gcp_selected = self.provider() == AccountProvider::Agy
                        && self.expected.as_ref().map_or(self.agy_billing == 2, |a| {
                            matches!(a.auth_method.as_deref(), Some("business" | "gcp"))
                        });
                    let route_ready = agy_route.as_ref().is_none_or(|r| r.is_ok());
                    let browser_ready = agy_route
                        .as_ref()
                        .is_none_or(|r| matches!(r, Ok(AgyLoginBilling::Subscription)));
                    ui.row().gap(8).children(|ui| {
                        if matches!(self.node.target, NodeTarget::Local)
                            && browser_ready
                            && ui
                                .button(if self.expected.is_some() {
                                    "在浏览器重新授权"
                                } else {
                                    "在浏览器登录"
                                })
                                .primary()
                                .disabled(!enabled || self.login_unconfirmed || !route_ready)
                                .clicked()
                        {
                            submit = Some(Submit::Browser);
                        }
                        let terminal = ui
                            .button(if self.region_source.is_some() {
                                "授权此地区"
                            } else {
                                match (gcp_selected, self.expected.is_some()) {
                                    (true, false) => "开始 GCP 授权",
                                    (true, true) => "重新授权 GCP 项目",
                                    (false, true) => "打开重新授权终端",
                                    (false, false) => "打开登录终端",
                                }
                            })
                            .tooltip("自动打开所选设备的原生隔离登录终端。");
                        let terminal =
                            if matches!(self.node.target, NodeTarget::Local) && browser_ready {
                                terminal.outline()
                            } else {
                                terminal.primary()
                            };
                        if terminal
                            .disabled(!enabled || self.login_unconfirmed || !route_ready)
                            .clicked()
                        {
                            submit = Some(Submit::Terminal);
                        }
                        if gcp_selected && self.expected.is_none() && self.region_source.is_none() && ui.button("核对 App 当前登录").outline()
                            .tooltip("原厂 App：Settings > Account > Manage → Use a Google Cloud project ID → Gemini platform API（PAYG）；Enterprise 按实际方案。远端通过 Connect over SSH 登录同一设备、同一系统用户。核对后返回设备页，不复制 Token、不自动保存。")
                            .disabled(!route_ready || self.progress.is_some() || model.busy(Some(&self.node.id)) || model.demo || !model.node_matches(&self.node) || !self.node.enabled || self.login_unconfirmed)
                            .clicked() { submit=Some(Submit::CheckNativeGcp); }
                    });
                    if self.login_unconfirmed
                        && ui
                            .button(if self.agy_attempt.is_some() {
                                "核对授权回执"
                            } else {
                                "核对账号列表"
                            })
                            .outline()
                            .disabled(
                                self.progress.is_some()
                                    || model.busy(Some(&self.node.id))
                                    || !model.nodes.iter().any(|n| same_node(n, &self.node))
                                    || model.demo,
                            )
                            .clicked()
                    {
                        submit = Some(Submit::Recheck);
                    }
                } else if self.mode == 1
                    && ui
                        .button(if original_alias {
                            "更新原账号登录"
                        } else {
                            "保存到列表"
                        })
                        .primary()
                        .disabled(!enabled || !save_enabled)
                        .clicked()
                {
                    submit = Some(Submit::Save);
                } else if self.mode == 2
                    && ui.button("确认导入").primary().disabled(!enabled).clicked()
                {
                    submit = Some(Submit::Import);
                }
            }
            Kind::ProjectNote => {
                let project = self.expected.as_ref().and_then(|a| a.project_id.as_deref());
                ui.text(format_args!("项目 ID：{}", project.unwrap_or("未确认")))
                    .font_medium();
                ui.text("仅保存本设备该项目 ID 的名称备注，不查询或修改 Google Cloud 项目名称。留空会清除备注。").text_sm().muted().w_fill();
                ui.text("项目名称备注").font_medium();
                ui.text_input(&mut self.project_note)
                    .placeholder("可填写自己认识的项目名")
                    .w_fill()
                    .disabled(self.progress.is_some());
                let proposed = self.project_note.trim();
                let valid = proposed.is_empty() || acct_protocol::valid_agy_project_note(proposed);
                if !valid {
                    ui.text("备注不得包含控制字符且最多 256 字节。")
                        .muted()
                        .text_sm();
                }
                if ui
                    .button("保存备注")
                    .primary()
                    .disabled(
                        !enabled
                            || !valid
                            || project.is_none_or(|p| !acct_protocol::valid_agy_project_id(p)),
                    )
                    .clicked()
                {
                    submit = Some(Submit::ProjectNote);
                }
            }
            Kind::Rename => {
                ui.text(format_args!("原别名：{}", self.alias)).text_sm();
                ui.text_input(&mut self.new_alias)
                    .placeholder("新的账号别名")
                    .w_fill()
                    .disabled(!enabled);
                if ui
                    .button("确认重命名")
                    .primary()
                    .disabled(!enabled)
                    .clicked()
                {
                    submit = Some(Submit::Rename);
                }
            }
            Kind::Remove => {
                ui.text(format_args!(
                    "移除 {} 的已保存凭据，不会移除其他账号。",
                    self.alias
                ));
                ui.text("请确认目标账号。当前使用的账号或默认独立 CLI 账号不能移除。")
                    .muted()
                    .text_sm();
                if ui
                    .button("确认移除")
                    .danger()
                    .disabled(!enabled || self.expected.as_ref().is_some_and(|a| a.active))
                    .clicked()
                {
                    submit = Some(Submit::Remove);
                }
            }
            Kind::Verify => {
                let codex = self.provider() == AccountProvider::Codex;
                ui.text(format_args!(
                    "{}：{}",
                    self.alias,
                    if codex {
                        "只核对本地保存的登录身份和凭据格式，不确认在线授权或切换账号。"
                    } else {
                        "验证所选账号的凭据，不自动切换当前登录。"
                    }
                ));
                let label = if codex {
                    "核对本地身份"
                } else {
                    "验证账号"
                };
                if ui.button(label).primary().disabled(!enabled).clicked() {
                    submit = Some(Submit::Verify);
                }
                if let Some(verified) = &self.verified {
                    ui.alert("账号需要额外验证。请在匹配的浏览器配置中完成。")
                        .warning();
                    ui.row().gap(8).children(|ui| {
                        if ui
                            .button("打开验证链接")
                            .outline()
                            .disabled(blocked.is_some() || verified.email.is_none())
                            .clicked()
                        {
                            submit = Some(Submit::Chrome);
                        }
                        if ui.button("复制验证链接").outline().clicked() {
                            ui.copy_text(&verified.url);
                        }
                    });
                }
            }
            Kind::Chrome => {
                ui.text("使用本机已有 Chrome 个人资料，不会自动登录或改变浏览器凭据。")
                    .muted()
                    .text_sm();
                if ui
                    .button("打开匹配配置")
                    .primary()
                    .disabled(!enabled)
                    .clicked()
                {
                    submit = Some(Submit::Chrome);
                }
                if ui
                    .button("读取本机 Chrome 个人资料")
                    .outline()
                    .disabled(!enabled)
                    .clicked()
                {
                    submit = Some(Submit::Profiles);
                }
                for (index, p) in self.profiles.iter().enumerate() {
                    if ui
                        .button(format!("{} · {}", p.display_name, p.directory_name))
                        .outline()
                        .disabled(!enabled)
                        .clicked()
                    {
                        self.profile_selection = Some(index);
                    }
                }
                if let Some(index) = self.profile_selection {
                    if let Some(p) = self.profiles.get(index) {
                        ui.text(format_args!("已选：{}", p.display_name)).text_sm();
                    }
                    if ui
                        .button("确认绑定所选配置")
                        .primary()
                        .disabled(!enabled)
                        .clicked()
                    {
                        submit = Some(Submit::BindChrome);
                    }
                }
                if ui
                    .button("解除此邮箱的配置绑定")
                    .outline()
                    .disabled(!enabled)
                    .clicked()
                {
                    submit = Some(Submit::ClearChrome);
                }
            }
            Kind::Switch => submit = self.draw_switch(ui, model, enabled),
        }
        submit
    }
    fn draw_switch(&mut self, ui: &mut Ui<'_>, model: &Model, enabled: bool) -> Option<Submit> {
        let mut submit = None;
        if self.switched {
            ui.alert(if self.apply_saved {
                "新授权已应用"
            } else if self.scope() == Some(AccountScope::Headless) {
                "默认账号已设置"
            } else {
                "切换完成"
            })
            .success();
            let ready = self.open_ready(model);
            if self.provider() == AccountProvider::Codex
                && self.scope() == Some(AccountScope::Desktop)
                && !self.opened
                && ui
                    .button("打开 Codex 桌面端")
                    .primary()
                    .disabled(!ready || model.busy(Some(&self.node.id)) || model.demo)
                    .clicked()
            {
                submit = Some(Submit::Start);
            }
            return submit;
        }
        if let Some(attempt) = &self.intent_attempt {
            ui.text("本次切换结果待核对。不要重复提交。")
                .font_semibold()
                .w_fill();
            if let Some((host, confirmation, provider)) = attempt.review_host_id() {
                let route_current = model
                    .nodes
                    .iter()
                    .any(|node| attempt.device.matches_current(node, &model.preferences));
                let host_current = model
                    .snapshot(&self.node.id)
                    .and_then(|s| s.host.as_ref())
                    .is_some_and(|actual| {
                        host.relation(actual) == acct_protocol::HostRelation::Confirmed
                    });
                ui.text(format_args!("原操作编号：{}", confirmation))
                    .text_sm()
                    .selectable()
                    .w_fill();
                if !route_current {
                    ui.text(
                        "原设备连接或 acct 路径已变。请在原设备人工核对，不要用新连接代替原回执。",
                    )
                    .text_sm()
                    .w_fill();
                } else if !host_current {
                    ui.text("原执行环境未确认，可能已重启或升级。请从原设备终端核对。")
                        .text_sm()
                        .w_fill();
                }
                if ui
                    .button("只读查询原回执")
                    .outline()
                    .disabled(
                        model.demo
                            || self.progress.is_some()
                            || model.busy(Some(&self.node.id))
                            || !route_current
                            || !host_current,
                    )
                    .clicked()
                {
                    submit = Some(Submit::InspectSwitch);
                }
                ui.text(format_args!(
                    "原连接：{} · acct：{}",
                    endpoint(&attempt.device.node),
                    attempt.device.configured_acct_label()
                ))
                .text_sm()
                .selectable()
                .w_fill();
                let args = format!(
                    "--json switch-intent {} inspect {}",
                    if provider == AccountProvider::Codex {
                        "codex"
                    } else {
                        "agy"
                    },
                    confirmation
                );
                ui.text("在原设备、原用户的同一 acct 数据目录，用该 acct 执行以下只读参数。")
                    .muted()
                    .text_sm()
                    .w_fill();
                ui.text(&args).selectable().text_sm().w_fill();
                if ui.button("复制只读查询参数").outline().small().clicked() {
                    ui.copy_text(args);
                }
                ui.checkbox(
                    &mut self.intent_reconciled,
                    "我已在原设备核对实际登录及任务状态",
                )
                .disabled(self.progress.is_some() || model.demo);
                ui.text("结束跟踪不代表这次切换成功，不会重发或接续任务。")
                    .muted()
                    .text_sm()
                    .w_fill();
            }
            return submit;
        }
        let current = model
            .snapshot(&self.node.id)
            .and_then(|s| current_alias(s, self.provider(), self.scope()))
            .unwrap_or("未确认");
        ui.text(format_args!("{} → {}", current, self.alias))
            .font_semibold();
        if self.apply_saved {
            ui.text(if self.scope() == Some(AccountScope::Desktop) {
                "将已保存的新授权应用到桌面端与普通 CLI 的共用登录，仍需通过预检。"
            } else {
                "将已保存的新授权应用到当前登录，仍需通过预检。"
            })
            .muted()
            .text_sm();
        } else if self.scope() == Some(AccountScope::Headless) {
            ui.text("只影响以后用 acct run codex default 启动的独立任务。指定账号、续接已绑定任务、运行中的任务及桌面与普通 CLI 的共用登录不变。")
                .muted()
                .text_sm()
                .w_fill();
        } else if self.scope() == Some(AccountScope::Desktop) {
            ui.text("切换会影响 Codex 桌面端和普通 CLI 的共用登录，独立 CLI 账号保持不变。")
                .muted()
                .text_sm()
                .w_fill();
        }
        let old = self.options.clone();
        if self.provider() == AccountProvider::Agy {
            let file_only = self.agy_layout_hint == Some(AgyIntentLayout::WindowsFileOnly);
            let windows = model
                .snapshot(&self.node.id)
                .and_then(|s| s.host.as_ref())
                .is_some_and(|h| h.os.eq_ignore_ascii_case("windows"));
            if file_only {
                self.options.force = false;
                self.options.reload = false;
            }
            if !windows {
                self.options.reload = false;
            }
            ui.text("普通切换不强制停止外部 CLI。纯文件模式必须先正常退出 AGY Desktop、语言服务器和 CLI。")
                .text_sm().muted().w_fill();
            if file_only {
                ui.text("设备已报告纯文件模式：不允许强停外部 CLI 或重载语言服务器，请手动退出后重新预检。").text_sm().w_fill();
            } else if windows {
                ui.text("Windows 无法仅凭进程存在判断是否有活动 turn；停止 CLI 或重载语言服务器可能中断当前任务。先保存工作并核对原会话。").text_sm().muted().w_fill();
            } else {
                ui.text("Linux daemon、Remote Control 活动未知时不允许强行切换；若预检确认需重启，可能暂时断开远程连接，请先核对原会话。").text_sm().muted().w_fill();
            }
            ui.checkbox(&mut self.options.force, "允许停止预检列出的外部 AGY CLI")
                .disabled(!enabled || file_only);
            if windows {
                ui.checkbox(
                    &mut self.options.reload,
                    "允许重载预检列出的桌面语言服务器（不退出整个 App）",
                )
                .disabled(!enabled || file_only);
            }
            if self.options.force || self.options.reload {
                ui.text(
                    "先保存相关任务。设备还会检查实际存储模式、进程和原登录；未通过时不会执行。",
                )
                .text_sm()
                .muted()
                .w_fill();
            }
        } else if self.scope() == Some(AccountScope::Desktop) {
            ui.text("工作区来源（留空为自动推算）").text_sm();
            ui.text_input(&mut self.options.source)
                .placeholder("来源 owner")
                .w_fill()
                .disabled(self.progress.is_some() || self.deferred.is_some());
            ui.select(
                &mut self.options.backend,
                &[(0, "自动状态后端"), (1, "SQLite"), (2, "JSON")],
            )
            .disabled(self.progress.is_some() || self.deferred.is_some());
            if old.backend != self.options.backend {
                self.options.source.clear();
                self.sources.clear();
            }
            if ui
                .button("读取工作区来源")
                .small()
                .outline()
                .disabled(!enabled)
                .clicked()
            {
                submit = Some(Submit::Sources);
            }
            if !self.sources.is_empty() {
                ui.collapsible("可选工作区来源").children(|ui| {
                    for (owner, label) in &self.sources {
                        if ui
                            .button(label)
                            .outline()
                            .small()
                            .disabled(!enabled)
                            .clicked()
                        {
                            self.options.source = owner.clone();
                        }
                    }
                });
            }
        }
        if old != self.options {
            self.invalidate_plan();
        }
        if self.plan.is_some() && !self.plan_current(model) {
            self.invalidate_plan();
        }
        if let Some(plan) = &self.plan {
            if let Some((_, receipt)) = &plan.intent {
                let binding = &receipt.binding;
                ui.text(format_args!(
                    "设备确认：{} → {}",
                    binding
                        .current
                        .as_ref()
                        .map_or("尚无默认账号", |row| row.alias.as_str()),
                    binding.target.alias
                ))
                .font_medium()
                .w_fill();
                let source_email = binding
                    .current
                    .as_ref()
                    .and_then(|row| row.email.as_deref())
                    .unwrap_or("未提供");
                let target_email = binding.target.email.as_deref().unwrap_or("未提供");
                ui.text(format_args!(
                    "设备确认的邮箱：{source_email} → {target_email}"
                ))
                .text_sm()
                .muted()
                .w_fill();
                if let Some(backend) = binding.effective_backend {
                    ui.text(format_args!(
                        "实际状态后端：{}",
                        match backend {
                            StateBackend::Sqlite => "SQLite",
                            StateBackend::Json => "JSON",
                        }
                    ))
                    .text_sm()
                    .muted();
                }
                if let Some(source) = &binding.effective_source_owner {
                    ui.text(format_args!("实际工作区来源：{source}"))
                        .selectable()
                        .text_sm()
                        .w_fill();
                }
            }
            if let Some((_, receipt)) = &plan.agy_intent {
                let b = &receipt.binding;
                ui.text(format_args!(
                    "设备确认：{} → {}",
                    b.current
                        .as_ref()
                        .map_or("无共用登录", |r| r.alias.as_str()),
                    b.target.alias
                ))
                .font_medium()
                .w_fill();
                if let Some(current) = &b.current {
                    ui.text(format_args!(
                        "原登录：{} · {}",
                        current.email.as_deref().unwrap_or("邮箱未提供"),
                        agy_intent::route_text(&current.route)
                    ))
                    .text_sm()
                    .w_fill();
                }
                ui.text(format_args!(
                    "目标：{} · {}",
                    b.target.email.as_deref().unwrap_or("邮箱未提供"),
                    agy_intent::route_text(&b.target.route)
                ))
                .text_sm()
                .w_fill();
                if let Some(id) = &b.target.credential_id {
                    ui.text(format_args!("目标保存槽：{id}"))
                        .text_sm()
                        .muted()
                        .selectable()
                        .w_fill();
                }
                let layout = match b.layout {
                    AgyIntentLayout::WindowsKeyring => "Windows 凭据管理器",
                    AgyIntentLayout::WindowsFileOnly => "Windows 纯文件",
                    AgyIntentLayout::LinuxLegacy => "Linux 旧布局",
                    AgyIntentLayout::LinuxUnified => "Linux 统一布局",
                };
                ui.text(format_args!("设备确认存储模式：{layout}"))
                    .text_sm()
                    .muted()
                    .w_fill();
                ui.text(format_args!(
                    "预检进程：外部 CLI {} · 桌面 {} · 语言服务器 {} · daemon {}",
                    b.processes.external_pids.len(),
                    b.processes.desktop_pids.len(),
                    b.processes.language_server_pids.len(),
                    if b.processes.restart_daemon {
                        "将重启"
                    } else {
                        "不重启"
                    }
                ))
                .text_sm()
                .w_fill();
                let selected_source = agy_intent::selected_source(b.layout, &b.sources);
                ui.text(format_args!(
                    "原登录采用的来源：{}",
                    selected_source
                        .map(agy_intent::source_label)
                        .unwrap_or("无当前登录来源")
                ))
                .text_sm()
                .w_fill();
                let file_only = b.layout == AgyIntentLayout::WindowsFileOnly;
                if file_only {
                    if b.sources
                        .iter()
                        .any(|s| s.source == acct_protocol::AgyCredentialSource::CredentialManager)
                    {
                        ui.alert("这是旧版核对记录：其中的凭据管理器状态仅代表当次历史观察，不能用于确认或清理当前登录。请重新核对目标。").warning();
                    } else {
                        ui.text("本次纯文件切换只核对并同步统一凭据文件，不读取、不修改 Windows 凭据管理器。如需处理历史残留，请在目标 Windows 用户的交互会话中单独核对。")
                            .text_sm().muted().w_fill();
                    }
                }
                ui.collapsible("核对登录来源与实际进程 PID").children(|ui| {
                    ui.text(format_args!("共用登录目录：{}", b.shared_home))
                        .text_sm()
                        .selectable()
                        .w_fill();
                    for source in &b.sources {
                        let name = agy_intent::source_label(source.source);
                        ui.text(format_args!(
                            "{name}：{}",
                            if file_only
                                && source.source
                                    == acct_protocol::AgyCredentialSource::CredentialManager
                            {
                                "旧版历史观察 · 当前未核对"
                            } else if !source.present {
                                "无记录"
                            } else if Some(source.source) == selected_source {
                                "有记录 · 原登录采用"
                            } else {
                                "有记录 · 其他已检查来源"
                            }
                        ))
                        .text_sm()
                        .w_fill();
                    }
                    for (name, pids) in [
                        ("外部 CLI", &b.processes.external_pids),
                        ("桌面", &b.processes.desktop_pids),
                        ("语言服务器", &b.processes.language_server_pids),
                    ] {
                        let preview = pids
                            .iter()
                            .take(8)
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(", ");
                        ui.text(format!(
                            "{name} PID：{}",
                            if pids.is_empty() {
                                "未列出".into()
                            } else if pids.len() > 8 {
                                format!("{preview}（共 {} 项，请复制完整明细）", pids.len())
                            } else {
                                preview
                            }
                        ))
                        .text_sm()
                        .selectable()
                        .w_fill();
                    }
                    if ui
                        .button("复制完整预检进程清单")
                        .small()
                        .outline()
                        .clicked()
                    {
                        ui.copy_text(
                            serde_json::to_string_pretty(&b.processes).unwrap_or_default(),
                        );
                    }
                });
            }
            ui.alert("预检完成：以下为待执行操作").success();
            for action in &plan.data.actions {
                ui.text(safe_plan_text(action)).text_sm();
            }
            if plan.data.rollback_available {
                ui.text("存在恢复记录；实际恢复需在设备运维 → 恢复与体检确认。")
                    .text_sm()
                    .muted();
            }
            if self.resume_eligible() {
                if ui
                    .button(if self.resume_lookup_requested {
                        "重新查找中断任务"
                    } else {
                        "查找可接续的中断任务（可选）"
                    })
                    .outline()
                    .disabled(!enabled)
                    .clicked()
                {
                    submit = Some(Submit::ResumePlan);
                }
                if let Some(plan) = &self.resume {
                    ui.text("仅已核实来源并获得本轮真实成功回执的原生 CLI 才可能解除原授权围栏。无法核实来源的独立原生程序即使退出，也可能保留围栏；后续受管使用需核对原任务和重新授权。").text_sm().muted().w_fill();
                    ui.text("无法从中断记录判断是否曾主动停止。只有确定希望继续时才选中一条；切换成功后会用目标账号提交一次新指令，可能消耗额度，不重放原请求。")
                        .text_sm()
                        .muted();
                    if ui.button("只切换，不接续").ghost().clicked() {
                        self.candidate = None;
                    }
                    for (index, candidate) in plan.candidates.iter().enumerate() {
                        ui.key(index, |ui| {
                            if ui
                                .button(format!(
                                    "线程 {} · {} · {}",
                                    candidate.thread_id.get(..8).unwrap_or(&candidate.thread_id),
                                    candidate.interrupted_at,
                                    candidate.cwd
                                ))
                                .outline()
                                .disabled(!enabled)
                                .clicked()
                            {
                                self.candidate = Some(index);
                            }
                            if self.candidate == Some(index) {
                                ui.text("已选择此中断轮次").text_sm();
                            }
                            if ui.button("复制交接模板").ghost().small().clicked() {
                                ui.copy_text(format!(
                                    "原线程 {}\n原轮次 {}\n目标\n已完成\n下一步",
                                    candidate.thread_id, candidate.turn_id
                                ));
                            }
                        });
                    }
                    if plan.candidates.is_empty() {
                        ui.text("没有可确认接续的中断轮次，可直接切换账号。")
                            .muted()
                            .text_sm();
                    }
                    if !plan.skipped.is_empty() {
                        ui.collapsible(format!("未确认的轮次（{} 条）", plan.skipped.len()))
                            .children(|ui| {
                                for item in &plan.skipped {
                                    ui.text(format!(
                                        "线程 {} · {}",
                                        item.thread_id,
                                        resume_skip_reason(&item.reason)
                                    ))
                                    .text_sm()
                                    .muted()
                                    .w_fill();
                                }
                            });
                    }
                }
            }
        }
        ui.row().gap(8).children(|ui| {
            if ui
                .button("重新预检")
                .outline()
                .disabled(!enabled || !self.can_switch(model))
                .clicked()
            {
                submit = Some(Submit::Preflight);
            }
            let label = if self.apply_saved {
                "确认应用新授权"
            } else if self.scope() == Some(AccountScope::Headless) {
                "确认设为默认账号"
            } else if self.candidate.is_some() {
                "确认切换并接续"
            } else {
                "确认切换"
            };
            if ui
                .button(label)
                .primary()
                .disabled(!enabled || !self.plan_current(model))
                .clicked()
            {
                submit = Some(Submit::Switch);
            }
        });
        if self.stop_required
            && self.provider() == AccountProvider::Codex
            && self.scope() == Some(AccountScope::Desktop)
            && self.plan.is_none()
            && ui
                .button("停止 Codex 并重新预检")
                .outline()
                .disabled(!enabled)
                .clicked()
        {
            submit = Some(Submit::Stop);
        }
        submit
    }
    fn launch(&mut self, model: &mut Model, quotas: &mut Queries, submit: Submit) {
        if model.demo
            || model.busy(Some(&self.node.id))
            || self.progress.is_some()
            || (!matches!(
                submit,
                Submit::Recheck | Submit::CheckNativeGcp | Submit::InspectSwitch
            ) && !self.ready(model))
        {
            return;
        }
        let Some(current_node) = model
            .nodes
            .iter()
            .find(|n| same_node(n, &self.node))
            .cloned()
        else {
            return;
        };
        self.node = current_node;
        if matches!(submit, Submit::InspectSwitch) {
            let Some(attempt) = self.intent_attempt.clone() else {
                return;
            };
            let Some((host, _, _)) = attempt.review_host_id() else {
                return;
            };
            if !attempt
                .device
                .matches_current(&self.node, &model.preferences)
                || !model
                    .snapshot(&self.node.id)
                    .and_then(|s| s.host.as_ref())
                    .is_some_and(|actual| {
                        host.relation(actual) == acct_protocol::HostRelation::Confirmed
                    })
            {
                self.message =
                    Some("原设备执行上下文已变，无法核对原回执。请在原设备查阅。".into());
                return;
            }
            match model.spawn(Some(&self.node.id), move || {
                if let Some((host, receipt)) = attempt.intent {
                    commands::switch_intent::inspect(&attempt.device, &host, &receipt)
                        .map(|r| Reply::IntentInspected(Box::new(r)))
                } else if let Some((host, receipt)) = attempt.agy_intent {
                    commands::agy_switch_intent::inspect(&attempt.device, &host, &receipt)
                        .map(|r| Reply::AgyIntentInspected(Box::new(r)))
                } else {
                    Err("原预检缺失".into())
                }
            }) {
                Ok(pending) => {
                    self.progress = Some(pending);
                    self.started = Some(Instant::now());
                    self.pending_type = Some(submit);
                    self.message = None;
                }
                Err(_) => self.message = Some("无法开始只读查询。".into()),
            }
            return;
        }
        if self.intent_attempt.is_some() {
            return;
        }
        if matches!(submit, Submit::CheckNativeGcp) {
            if self.kind != Kind::Add
                || self.provider() != AccountProvider::Agy
                || self.expected.is_some()
                || self.region_source.is_some()
                || self.login_unconfirmed
                || !self.node.enabled
            {
                return;
            }
            let Ok(billing @ AgyLoginBilling::Gcp { .. }) = self.agy_login_billing() else {
                self.message = Some("请先选择有效的 GCP 项目和地区。".into());
                return;
            };
            let target = CheckedDevice::new(&self.node, &model.preferences);
            match model.spawn(Some(&self.node.id), move || {
                Ok(Reply::NativeGcpCheck(
                    match commands::list_checked_accounts(&target, AccountProvider::Agy)
                        .and_then(roster_response)
                    {
                        Ok(rows) => native_gcp_check(&billing, &rows),
                        Err(error) => roster_failure(&error).into(),
                    },
                ))
            }) {
                Ok(pending) => {
                    self.progress = Some(pending);
                    self.started = Some(Instant::now());
                    self.pending_type = Some(submit);
                    self.message = None;
                }
                Err(_) => self.message = Some("设备核对无法启动，请刷新后重试。".into()),
            }
            return;
        }
        if !matches!(submit, Submit::Recheck) && !self.switched && !self.bound(model) {
            self.message = Some("目标账号身份已变更，请刷新状态后重新选择。".into());
            return;
        }
        let provider = self.provider();
        let scope = self.scope();
        let node = self.node.clone();
        let id = node.id.clone();
        let expected = self.expected.clone();
        let region_source = self.region_source.clone();
        let project_note = self.project_note.trim().to_owned();
        if matches!(submit, Submit::ProjectNote)
            && !project_note.is_empty()
            && !acct_protocol::valid_agy_project_note(&project_note)
        {
            self.message = Some("备注不得包含控制字符且最多 256 字节。".into());
            return;
        }
        let alias = self.command_alias(submit);
        let new_alias = self.new_alias.trim().to_owned();
        let path = self.path.clone();
        let save_source = if matches!(submit, Submit::Save) {
            let view = SaveView::for_node(model, &node, provider);
            if !view.allowed()
                || self.save_source.as_ref() != view.row()
                || self.save_target.as_ref() != Some(&CheckedDevice::new(&node, &model.preferences))
            {
                self.message = Some("当前登录或保存状态已变化，请刷新后重新选择。".into());
                return;
            }
            self.save_source.clone()
        } else {
            None
        };
        let save_target = self.save_target.clone();
        let login_intent = match self.selected_login_intent(submit) {
            Ok(intent) => intent,
            Err(error) => {
                self.message = Some(error.into());
                return;
            }
        };
        let agy_attempt = if provider == AccountProvider::Agy
            && matches!(submit, Submit::Browser | Submit::Terminal)
        {
            Some(uuid::Uuid::new_v4().to_string())
        } else if matches!(submit, Submit::Recheck) {
            self.agy_attempt.clone()
        } else {
            None
        };
        let action = AccountSaveRequest {
            agy_attempt: agy_attempt.clone(),
            login_intent: login_intent.clone(),
            expected_login: save_source
                .as_ref()
                .and_then(|r| r.login_save_binding.clone()),
            node_id: id.clone(),
            provider,
            alias: alias.clone(),
            scope,
        };
        if matches!(submit, Submit::Browser | Submit::Terminal | Submit::Save) {
            let valid = if save_source.as_ref().is_some_and(|r| {
                r.login_save_state == Some(acct_protocol::LoginSaveState::Changed)
                    && r.alias == alias
                    && !alias.starts_with('-')
                    && !alias.chars().any(char::is_control)
                    && !alias.is_empty()
            }) {
                // Imported aliases need not fit today's naming rules. Updating is not renaming.
                Ok(())
            } else if let Some(a) = &expected {
                reauth_alias_valid(&alias, a)
            } else {
                alias_valid(&alias, scope, &node)
            };
            if let Err(e) = valid {
                self.message = Some(e.into());
                return;
            }
            if let Some(original) = save_source.as_ref() {
                if let Some(s) = model.snapshot(&id) {
                    if let Err(error) = validate_save(&node, accounts(s), original, &alias) {
                        self.message = Some(error);
                        return;
                    }
                }
            } else if expected.is_none() {
                if let Some(s) = model.snapshot(&id) {
                    if reject_alias(&node, accounts(s), provider, scope, &alias, false).is_err() {
                        self.message = Some("该别名已存在，请使用账号行的重新授权入口。".into());
                        return;
                    }
                }
            }
        }
        if matches!(submit, Submit::Import)
            && (path.trim().is_empty()
                || (!alias.is_empty() && alias_valid(&alias, None, &node).is_err()))
        {
            self.message = Some("请填写正确的导入位置与可选别名。".into());
            return;
        }
        if matches!(submit, Submit::Rename)
            && (alias_valid(&new_alias, scope, &node).is_err()
                || alias_matches(&node, &new_alias, &alias))
        {
            self.message = Some("请填写有效且不同的新别名。".into());
            return;
        }
        if matches!(
            submit,
            Submit::Preflight | Submit::Switch | Submit::ResumePlan
        ) && !self.can_switch(model)
        {
            self.message = Some("切换目标已经无效，请重新选择。".into());
            return;
        }
        if matches!(submit, Submit::Switch | Submit::ResumePlan) && !self.plan_current(model) {
            self.invalidate_plan();
            return;
        }
        if matches!(submit, Submit::Remove) && expected.as_ref().is_some_and(|a| a.active) {
            self.message = Some("不能移除正在使用的账号。".into());
            return;
        }
        if matches!(submit, Submit::Start) && (!self.switched || !self.open_ready(model)) {
            return;
        }
        if matches!(submit, Submit::Stop) && !self.stop_required {
            return;
        }
        let mut invalidated = Vec::new();
        if matches!(
            submit,
            Submit::Browser | Submit::Terminal | Submit::Rename | Submit::Remove | Submit::Switch
        ) {
            if let Some(row) = &expected {
                invalidated.push(row.clone());
            }
            if matches!(submit, Submit::Switch) {
                if let Some(snapshot) = model.snapshot(&id) {
                    if let Some(current) = current_alias(snapshot, provider, scope) {
                        if let Some(row) = accounts(snapshot).iter().find(|a| {
                            a.provider == provider && a.scope == scope && a.alias == current
                        }) {
                            invalidated.push(row.clone());
                        }
                    }
                }
            }
        }
        if matches!(submit, Submit::Rename) {
            if let Some(row) = &expected {
                let mut destination = row.clone();
                destination.alias = new_alias.clone();
                invalidated.push(destination);
            }
        }
        // An import with an inferred alias can target a previously saved slot. Invalidate
        // that provider's observations conservatively before authorizing the opaque import.
        if matches!(submit, Submit::Import) && alias.is_empty() {
            if let Some(s) = model.snapshot(&id) {
                invalidated.extend(
                    accounts(s)
                        .iter()
                        .filter(|r| r.provider == provider)
                        .cloned(),
                );
            }
        }
        if let Some(row) = &save_source {
            invalidated.push(row.clone());
        }
        // Invalidation must reach disk before an operation can change a same-identity grant.
        // Re-run this on deferred launch in case an automatic read recreated history meanwhile.
        for row in &invalidated {
            model.forget_quota(&node, row);
            quotas.forget(&node, row);
        }
        if !invalidated.is_empty() && !model.quota_history_ready() {
            self.deferred = Some(submit);
            self.message =
                Some("正在清理旧额度历史。完成后会重新核对目标并执行已确认操作。".into());
            return;
        }
        let options = self.options.clone();
        let codex_intent = if provider == AccountProvider::Codex
            && matches!(submit, Submit::Preflight | Submit::Switch)
        {
            let Some(snapshot) = model.snapshot(&id) else {
                return;
            };
            let Some(host) = intent::strong_snapshot(snapshot).cloned() else {
                self.message = Some("设备身份或 acct 版本无法强核对。请更新目标设备的 acct 并刷新；不会降级为旧切换。".into());
                return;
            };
            let Some(selection) = expected
                .as_ref()
                .and_then(|row| Selection::from_snapshot(snapshot, row))
            else {
                self.message =
                    Some("无法核对原账号、保存状态或登录目录。请刷新后重新选择。".into());
                return;
            };
            Some((host, selection))
        } else {
            None
        };
        let agy_intent = if provider == AccountProvider::Agy
            && matches!(submit, Submit::Preflight | Submit::Switch)
        {
            let Some(snapshot) = model.snapshot(&id) else {
                return;
            };
            let Some(host) = agy_intent::strong_snapshot(snapshot).cloned() else {
                self.message = Some(
                    "AGY 设备身份或账号证据未确认，请升级目标 acct 并刷新；不会降级切换。".into(),
                );
                return;
            };
            let Some(selection) = expected
                .as_ref()
                .and_then(|row| AgySelection::from_snapshot(snapshot, row))
            else {
                self.message = Some(
                    "无法核对 AGY 原登录、目标保存槽或计费路由。请在原设备核对登录并刷新。".into(),
                );
                return;
            };
            Some((host, selection))
        } else {
            None
        };
        let apply_saved = self.apply_saved;
        let submitted_plan = if matches!(submit, Submit::Switch) {
            self.plan.clone()
        } else {
            None
        };
        let worker_plan = submitted_plan.clone();
        let status = model.snapshot(&id).and_then(|s| s.status.data.clone());
        let current = model
            .snapshot(&id)
            .and_then(|s| current_alias(s, provider, scope))
            .map(str::to_owned);
        let candidate = self
            .candidate
            .and_then(|i| self.resume.as_ref().and_then(|p| p.candidates.get(i)))
            .cloned();
        let verified = self
            .verified
            .as_ref()
            .map(|v| (v.url.clone(), v.email.clone()));
        let profile = self
            .profile_selection
            .and_then(|i| self.profiles.get(i))
            .cloned();
        let prefs = model.preferences.clone();
        let selected_endpoint = endpoint(&node);
        let login_target = if matches!(submit, Submit::Recheck) {
            let Some(previous) = self.login_target.clone() else {
                self.message = Some("没有可核对的原授权设备，请重新选择。".into());
                return;
            };
            previous
        } else {
            let target = if matches!(submit, Submit::Switch | Submit::ResumePlan) {
                self.plan
                    .as_ref()
                    .expect("preflight checked")
                    .device
                    .clone()
            } else {
                CheckedDevice::new(&node, &prefs)
            };
            if matches!(submit, Submit::Browser | Submit::Terminal) {
                self.login_target = Some(target.clone());
                self.login_intent = login_intent.clone();
                self.agy_attempt = agy_attempt.clone();
                self.login_baseline = None;
            }
            target
        };
        let prior_receipt_identity = self.receipt_identity.clone();
        let prior_baseline = self.login_baseline.clone();
        let work = move || match submit {
            Submit::InspectSwitch => unreachable!("handled before mutation"),
            Submit::CheckNativeGcp => {
                unreachable!("native GCP checks are read-only and handled before mutations")
            }
            Submit::Pick(kind) => {
                commands::pick_filesystem_path(kind, Some("选择要导入的账号位置".into()), None)
                    .map(Reply::Pick)
            }
            Submit::Recheck => {
                if let (Some(attempt), Some(intent)) =
                    (agy_attempt.as_deref(), login_intent.as_ref())
                {
                    Ok(Reply::RecheckAgy(prior_baseline.as_ref().map_or(
                        RecheckState::ReceiptMismatch,
                        |baseline| {
                            read_agy_login_receipt(
                                &login_target,
                                attempt,
                                &alias,
                                intent,
                                baseline,
                                prior_receipt_identity.as_deref(),
                            )
                        },
                    )))
                } else {
                    Ok(Reply::Recheck(recheck(
                        &login_target,
                        provider,
                        scope,
                        &alias,
                        expected.as_ref(),
                        prior_receipt_identity.as_deref(),
                        login_intent.as_ref(),
                    )))
                }
            }
            Submit::Browser | Submit::Terminal => {
                let roster = match commands::list_checked_accounts(&login_target, provider)
                    .and_then(roster_response)
                {
                    Ok(rows) => rows,
                    Err(error) => {
                        return Ok(Reply::LoginBeforeStart(roster_failure(&error), Some(error)))
                    }
                };
                if let Some(source) = &region_source {
                    if !unique_row(&roster, source).is_some_and(|r| reauth_equal(source, r)) {
                        return Ok(Reply::LoginBeforeStart(
                            "原 GCP 账号或路由已变化，请重新选择。",
                            None,
                        ));
                    }
                }
                if let Some(a) = &expected {
                    if !unique_row(&roster, a).is_some_and(|r| reauth_equal(a, r)) {
                        return Ok(Reply::LoginBeforeStart(
                            "目标账号身份已变更，请重新选择。",
                            None,
                        ));
                    }
                } else if let Err(error) =
                    reject_alias(&node, &roster, provider, scope, &alias, false)
                {
                    return Ok(Reply::LoginBeforeStart(local_failure(&error), Some(error)));
                }
                let baseline = LoginBaseline::capture(&roster, provider, scope);
                if matches!(submit, Submit::Browser) {
                    let response = match commands::account_login(&login_target, action) {
                        Ok(result) => result,
                        Err(error) => {
                            return Ok(Reply::LoginBeforeStart(local_failure(&error), Some(error)))
                        }
                    };
                    let confirmed = if response.result.ok {
                        Some(if provider == AccountProvider::Agy {
                            confirm_agy_browser(
                                agy_attempt.as_deref(),
                                login_intent.as_ref(),
                                response.login_identity.as_deref(),
                                |attempt, intent, identity| {
                                    read_agy_login_receipt(
                                        &login_target,
                                        attempt,
                                        &alias,
                                        intent,
                                        &baseline,
                                        Some(identity),
                                    )
                                },
                            )
                        } else {
                            recheck(
                                &login_target,
                                provider,
                                scope,
                                &alias,
                                expected.as_ref(),
                                response.login_identity.as_deref(),
                                login_intent.as_ref(),
                            )
                        })
                    } else {
                        None
                    };
                    Ok(Reply::Login(response, confirmed, baseline))
                } else {
                    let terminal = match commands::open_node_terminal(
                        &login_target,
                        TerminalOpenRequest {
                            agy_attempt,
                            login_intent,
                            node_id: id,
                            provider: Some(provider),
                            alias: Some(alias),
                            scope,
                        },
                    ) {
                        Ok(session) => session,
                        Err(error) => {
                            return Ok(Reply::LoginBeforeStart(local_failure(&error), Some(error)))
                        }
                    };
                    Ok(Reply::Terminal(baseline, terminal))
                }
            }
            Submit::Save => {
                let target = save_target.ok_or("无法核对原登录。")?;
                let rows = roster_response(commands::list_checked_accounts(&target, provider)?)?;
                validate_save(
                    &node,
                    &rows,
                    save_source.as_ref().ok_or("无法核对原登录。")?,
                    &alias,
                )?;
                validate_action(
                    commands::account_save(target, action)?,
                    AccountAction::Save,
                    provider,
                    Some(&alias),
                    scope,
                    None,
                )
                .map(Reply::Account)
            }
            Submit::Import => {
                let rows = fresh_roster(&node, provider)?;
                if !alias.is_empty() {
                    reject_alias(&node, &rows, provider, scope, &alias, true)?;
                }
                let request = AccountImportRequest {
                    node_id: id,
                    provider,
                    path,
                    alias: (!alias.is_empty()).then(|| alias.clone()),
                };
                let response = commands::account_import(request)?;
                let written = response.ok;
                let receipt = validate_action(
                    response,
                    AccountAction::Import,
                    provider,
                    (!alias.is_empty()).then_some(alias.as_str()),
                    scope,
                    None,
                );
                if provider == AccountProvider::Agy && written {
                    // The successful call may have committed even with a missing
                    // or ambiguous receipt. Never repeat the mutation to
                    // determine its outcome. Read the actual roster once.
                    Ok(Reply::Imported {
                        receipt: receipt.ok(),
                        fresh: commands::refresh_node_state(node.id.clone()).map(Box::new),
                    })
                } else {
                    receipt.map(Reply::Account)
                }
            }
            Submit::ProjectNote => {
                let original = expected.as_ref().ok_or("无法确认项目账号。")?;
                let project = original
                    .project_id
                    .as_deref()
                    .filter(|id| !id.is_empty())
                    .ok_or("无法确认项目 ID。")?;
                let roster = roster_response(commands::list_checked_accounts(
                    &login_target,
                    AccountProvider::Agy,
                )?)?;
                if !unique_row(&roster, original).is_some_and(|r| {
                    reauth_equal(original, r) && r.project_name == original.project_name
                }) {
                    return Err("项目账号或原备注已变化，请刷新后重新编辑。".into());
                }
                let name = (!project_note.is_empty()).then_some(project_note.as_str());
                let response = commands::agy_project_note(&login_target, project, name)?;
                if !response.ok
                    && response.error.as_deref().is_some_and(|e| {
                        e.contains("not supported")
                            || e.contains("不支持")
                            || e.contains("unrecognized subcommand")
                    })
                {
                    return Err("设备不支持项目名称备注，请更新 acct 后重试。".into());
                }
                let note = response
                    .data
                    .filter(|_| response.ok)
                    .ok_or("设备未确认保存项目备注。")?;
                if note.project_id != project || note.project_name.as_deref() != name {
                    return Err("项目备注回执不匹配，请刷新后核对。".into());
                }
                Ok(Reply::ProjectNote)
            }
            Submit::Verify | Submit::Rename | Submit::Remove => {
                let a = expected.as_ref().ok_or("没有选中账号")?;
                let roster =
                    roster_response(commands::list_checked_accounts(&login_target, provider)?)?;
                if !unique_row(&roster, a).is_some_and(|r| binding_equal(a, r)) {
                    return Err("目标账号身份已变更，请重新选择。".into());
                }
                match submit {
                    Submit::Verify => validate_action(
                        commands::account_verify_checked(
                            &login_target,
                            AccountVerifyRequest {
                                node_id: id,
                                provider,
                                alias: alias.clone(),
                                scope,
                            },
                        )?,
                        AccountAction::Verify,
                        provider,
                        Some(&alias),
                        scope,
                        None,
                    )
                    .map(Reply::Account),
                    Submit::Rename => {
                        reject_alias(&node, &roster, provider, scope, &new_alias, false)?;
                        validate_action(
                            commands::account_rename_checked(
                                &login_target,
                                AccountRenameRequest {
                                    node_id: id,
                                    provider,
                                    old_alias: alias.clone(),
                                    new_alias: new_alias.clone(),
                                    scope,
                                },
                            )?,
                            AccountAction::Rename,
                            provider,
                            Some(&new_alias),
                            scope,
                            Some(&alias),
                        )
                        .map(|_| Reply::Renamed)
                    }
                    _ => validate_action(
                        commands::account_remove_checked(
                            &login_target,
                            AccountRemoveRequest {
                                node_id: id,
                                provider,
                                alias: alias.clone(),
                                scope,
                            },
                        )?,
                        AccountAction::Remove,
                        provider,
                        Some(&alias),
                        scope,
                        None,
                    )
                    .map(Reply::Account),
                }
            }
            Submit::Preflight | Submit::Switch => {
                let a = expected.as_ref().ok_or("没有选择账号")?;
                let dry = matches!(submit, Submit::Preflight);
                if provider == AccountProvider::Codex {
                    let (host, selection) = codex_intent.ok_or("设备证据缺失")?;
                    let roster = commands::list_checked_accounts(&login_target, provider)?;
                    if !intent::check_roster(&roster, &host, a, &selection) {
                        return Err(
                            "原设备、当前账号或切换目标已变，未提交切换。请重新核对。".into()
                        );
                    }
                    if dry {
                        let request = SwitchIntentRequest {
                            scope: switch_scope(a).ok_or("缺少切换范围")?,
                            target_alias: alias,
                            source_owner: (!options.source.trim().is_empty())
                                .then(|| options.source.trim().to_owned()),
                            state_backend: options.backend(),
                            apply_saved,
                        };
                        let result = commands::switch_intent::prepare(
                            &login_target,
                            &host,
                            &request,
                            |receipt| intent::valid_prepare(receipt, &selection),
                        )?;
                        return Ok(Reply::IntentPlan(
                            Box::new(result),
                            options,
                            Box::new(status.ok_or("缺少设备状态")?),
                            current,
                            Box::new(login_target),
                            Box::new(host),
                            Box::new(selection),
                        ));
                    }
                    let prepared = worker_plan.and_then(|p| p.intent).ok_or("缺少原设备预检")?;
                    if prepared.0.relation(&host) != acct_protocol::HostRelation::Confirmed
                        || !selection.matches(&prepared.1.binding)
                    {
                        return Err("原预检与当前账号不一致，未提交切换。".into());
                    }
                    let result =
                        commands::switch_intent::commit(&login_target, &host, &prepared.1)?;
                    let resumed = if result.ok {
                        candidate.map(|c| resume_once(node, alias, c))
                    } else {
                        None
                    };
                    return Ok(Reply::IntentCommitted(Box::new(result), resumed));
                }
                let (host, selection) = agy_intent.ok_or("AGY 设备证据缺失")?;
                let roster = commands::list_checked_accounts(&login_target, provider)?;
                if !agy_intent::check_roster(&roster, &host, a, &selection) {
                    return Err("AGY 原设备、登录、目标保存槽或路由已变，未提交切换。".into());
                }
                if dry {
                    let request = AgySwitchIntentRequest {
                        target_alias: alias,
                        credential_id: a.reauth_identity.clone().ok_or("目标 AGY 保存槽缺失")?,
                        force_stop_external: options.force,
                        reload_desktop_servers: options.reload,
                        apply_saved,
                    };
                    let result = commands::agy_switch_intent::prepare(
                        &login_target,
                        &host,
                        &request,
                        |r| agy_intent::valid_prepare(r, &selection),
                    )?;
                    return Ok(Reply::AgyIntentPlan(
                        Box::new(result),
                        options,
                        Box::new(status.ok_or("缺少设备状态")?),
                        current,
                        Box::new(login_target),
                        Box::new(host),
                        Box::new(selection),
                    ));
                }
                let prepared = worker_plan
                    .and_then(|p| p.agy_intent)
                    .ok_or("缺少原 AGY 预检")?;
                if prepared.0.relation(&host) != acct_protocol::HostRelation::Confirmed
                    || !selection.matches(&prepared.1.binding)
                {
                    return Err("原 AGY 预检与当前账号或路由不一致，未提交切换。".into());
                }
                let result =
                    commands::agy_switch_intent::commit(&login_target, &host, &prepared.1)?;
                Ok(Reply::AgyIntentCommitted(Box::new(result)))
            }
            Submit::ResumePlan => {
                let response = commands::maintenance::desktop_resume_plan(node, alias.clone())?;
                match response.data {
                    Some(plan) if response.ok && plan.target_alias == alias => {
                        Ok(Reply::ResumePlan(plan))
                    }
                    _ => Err("无法确认原线程接续计划。".into()),
                }
            }
            Submit::Start | Submit::Stop => {
                let start = matches!(submit, Submit::Start);
                let result = commands::service_codex(ServiceCodexRequest {
                    node_id: id,
                    action: if start {
                        ServiceAction::Start
                    } else {
                        ServiceAction::Stop
                    },
                    state_backend: None,
                    expected_endpoint: Some(selected_endpoint),
                })?;
                let ok = result.ok
                    && result
                        .data
                        .is_some_and(|d| d.service.name == "codex" && d.service.running == start);
                Ok(if start {
                    Reply::Started(ok)
                } else {
                    Reply::Stopped(ok)
                })
            }
            Submit::Chrome => {
                let email = verified
                    .as_ref()
                    .and_then(|(_, e)| e.clone())
                    .or_else(|| expected.as_ref().and_then(|a| a.email.clone()))
                    .ok_or("缺少可核对的账号邮箱")?;
                let url = verified.map(|(url, _)| url);
                if url.as_deref().is_some_and(|u| safe_url(u).is_none()) {
                    return Err("验证链接无法安全打开。".into());
                }
                commands::open_in_chrome_profile(ChromeOpenRequest { email, url })
                    .map(|r| Reply::Chrome(r.ok))
            }
            Submit::Profiles => commands::list_chrome_profiles().map(Reply::Profiles),
            Submit::Sources => {
                let response = commands::service_codex(ServiceCodexRequest {
                    node_id: id,
                    action: ServiceAction::Status,
                    state_backend: options.backend(),
                    expected_endpoint: Some(selected_endpoint),
                })?;
                if !response.ok {
                    return Err("工作区来源读取失败，可重试或手动填写。".into());
                }
                let details = response
                    .data
                    .and_then(|d| d.details)
                    .ok_or("工作区来源读取失败，可重试或手动填写。")?;
                let raw = if options.backend == 2 {
                    details.get("json_state").unwrap_or(&details)
                } else {
                    &details
                };
                let mut sources = Vec::new();
                if let Some(items) = raw.get("sources").and_then(|v| v.as_array()) {
                    for source in items.iter().take(200) {
                        let Some(owner) =
                            source.get("owner").and_then(|v| v.as_str()).filter(|v| {
                                !v.is_empty() && v.len() <= 128 && !v.chars().any(char::is_control)
                            })
                        else {
                            continue;
                        };
                        let alias = source
                            .get("alias")
                            .and_then(|v| v.as_str())
                            .unwrap_or(owner);
                        let email = source.get("email").and_then(|v| v.as_str()).unwrap_or("");
                        let local = source
                            .get("local_projects")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let remote = source
                            .get("remote_projects")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        sources.push((
                            owner.to_owned(),
                            format!("{alias} {email} · 本地 {local} / 远端 {remote}"),
                        ));
                    }
                }
                Ok(Reply::Sources(sources, options.backend))
            }
            Submit::BindChrome | Submit::ClearChrome => {
                let email = expected
                    .and_then(|a| a.email)
                    .ok_or("缺少账号邮箱")?
                    .trim()
                    .to_ascii_lowercase();
                if email.is_empty() {
                    return Err("缺少账号邮箱".into());
                }
                let mut preferences = commands::get_preferences()?;
                if preferences != prefs {
                    return Err("桌面偏好已变更，请刷新设置后重选。".into());
                }
                if matches!(submit, Submit::BindChrome) {
                    let profile = profile.ok_or("尚未选择 Chrome 配置")?;
                    if !commands::list_chrome_profiles()?
                        .iter()
                        .any(|p| p.directory_name == profile.directory_name)
                    {
                        return Err("Chrome 配置已不存在。".into());
                    }
                    preferences
                        .chrome_profile_overrides
                        .insert(email, profile.directory_name);
                } else {
                    preferences.chrome_profile_overrides.remove(&email);
                }
                commands::update_preferences(preferences).map(Reply::Preferences)
            }
        };
        let lock_id = self.node.id.clone();
        match model.spawn(Some(&lock_id), work) {
            Ok(pending) => {
                self.progress = Some(pending);
                self.started = Some(Instant::now());
                self.pending_type = Some(submit);
                self.message = None;
                self.diagnostic = None;
                self.browser_pending = matches!(submit, Submit::Browser);
                if matches!(submit, Submit::Switch) {
                    self.intent_attempt = submitted_plan;
                    self.intent_reconciled = false;
                    self.next_plan = None;
                }
                if matches!(submit, Submit::Preflight) {
                    self.plan = None;
                    self.resume = None;
                    self.resume_lookup_requested = false;
                    self.candidate = None;
                    self.next_plan = None;
                    self.stop_required = false;
                }
                if matches!(submit, Submit::ResumePlan) {
                    self.resume_lookup_requested = true;
                    self.resume = None;
                    self.candidate = None;
                }
            }
            Err(_) => self.message = Some("设备操作无法启动，请稍后重试。".into()),
        }
    }
    fn poll(&mut self, model: &mut Model, watch: &mut Vec<TerminalWatch>) -> bool {
        let Some(result) = self.progress.as_mut().and_then(Pending::poll) else {
            if matches!(self.pending_type, Some(Submit::Preflight))
                && self
                    .started
                    .is_some_and(|t| t.elapsed() > Duration::from_secs(30))
            {
                self.plan = None;
                self.message =
                    Some("预检超过 30 秒，已作废旧计划；等待后台请求收口后重新预检。".into());
            }
            return false;
        };
        let pending_type = self.pending_type.take();
        let elapsed = self.started.take().map(|t| t.elapsed()).unwrap_or_default();
        self.progress = None;
        self.browser_pending = false;
        let Some(current_node) = model
            .nodes
            .iter()
            .find(|n| same_node(n, &self.node))
            .cloned()
        else {
            model.report("设备连接已变更，本次结果未绑定到新设备；请核对原设备。");
            if self.intent_attempt.is_some() {
                self.plan = None;
                self.message = Some("设备连接已变。原切换的结果未确认；请恢复原设备连接后查询原回执，不要重复操作。".into());
                return false;
            }
            self.complete = true;
            return true;
        };
        self.node = current_node;
        match result {
            Err(error) => {
                self.diagnostic = Some(safe_diagnostic(&error));
                self.message = Some(if matches!(pending_type, Some(Submit::ResumePlan)) {
                    "未能核对中断任务；可只切换账号，或重新查找中断任务。".into()
                } else {
                    action_failure_display(&error)
                });
                if matches!(pending_type, Some(Submit::Switch | Submit::InspectSwitch))
                    && self.intent_attempt.is_some()
                {
                    self.message = Some("本次切换没有可核对的最终回执，可能已执行。请读取原回执并核对实际状态，不要重复提交。".into());
                    self.plan = None;
                    if self.provider() == AccountProvider::Agy {
                        model.refresh_provider(&self.node.id, AccountProvider::Agy);
                    } else {
                        model.refresh_node(&self.node.id);
                    }
                    return false;
                }
                if matches!(pending_type, Some(Submit::Browser)) {
                    self.login_unconfirmed = true;
                    self.receipt = false;
                    self.receipt_identity = None;
                }
                if matches!(pending_type, Some(Submit::ResumePlan)) {
                    self.resume = None;
                    self.candidate = None;
                } else {
                    self.plan = None;
                }
                if !matches!(
                    pending_type,
                    Some(Submit::Pick(_) | Submit::Profiles | Submit::Sources | Submit::ResumePlan)
                ) {
                    if matches!(pending_type, Some(Submit::Switch)) {
                        model.refresh_node(&self.node.id);
                    } else {
                        model.refresh_provider(&self.node.id, self.provider());
                    }
                }
            }
            Ok(Reply::Pick(path)) => {
                if let Some(path) = path {
                    self.path = path;
                }
            }
            Ok(Reply::LoginBeforeStart(error, diagnostic)) => {
                self.diagnostic = diagnostic.as_deref().map(safe_diagnostic);
                self.login_unconfirmed = false;
                self.receipt = false;
                self.receipt_identity = None;
                self.message = Some(format!("未开始登录。{error}"));
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::Login(response, confirmed, baseline)) => {
                self.login_baseline = Some(baseline);
                self.receipt = response.result.ok
                    && (self.provider() != AccountProvider::Agy
                        || confirmed == Some(RecheckState::Found));
                self.receipt_identity = response.login_identity.clone();
                self.login_unconfirmed = confirmed != Some(RecheckState::Found);
                if response.result.ok {
                    if confirmed == Some(RecheckState::Found) {
                        self.message = Some(
                            (if self.scope() == Some(AccountScope::Headless) {
                                "独立 CLI 账号的授权已保存。"
                            } else if self.scope() == Some(AccountScope::Desktop) {
                                "授权已保存；如需应用到桌面端与普通 CLI，请另行应用或切换。"
                            } else {
                                "授权已保存；如需启用该登录，请另行应用或切换。"
                            })
                            .into(),
                        );
                        self.complete = true;
                    } else {
                        self.message = Some(format!(
                            "登录命令返回成功。{} 不要立即重复授权。",
                            confirmed
                                .unwrap_or(RecheckState::ReadFailed("设备未返回名单。"))
                                .message()
                        ));
                    }
                } else {
                    self.diagnostic = response.result.error.as_deref().map(safe_diagnostic);
                    let uncertain = response.result.evidence.last().is_some_and(|e| {
                        matches!(
                            e.certainty,
                            acct_transport::fleet::CallCertainty::Uncertain
                                | acct_transport::fleet::CallCertainty::Partial
                        )
                    });
                    self.message = Some(if uncertain {
                        format!(
                            "{} {}",
                            login_error(response.failure_code),
                            commands::call_failure(&response.result)
                        )
                    } else {
                        login_error(response.failure_code).into()
                    });
                    self.login_unconfirmed = uncertain
                        || response
                            .failure_code
                            .is_none_or(LoginFailureCode::requires_recheck);
                }
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::RecheckAgy(found)) => {
                if found == RecheckState::Found {
                    self.receipt = true;
                    self.message =
                        Some("已核对本次 AGY 授权的持久化回执、账号身份和计费路由。".into());
                    self.complete = true;
                } else {
                    self.message = Some(found.message().into());
                }
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::NativeGcpCheck(message)) => {
                self.message = Some(message);
                model.refresh_provider(&self.node.id, self.provider());
                self.complete = true;
            }
            Ok(Reply::Recheck(found)) => {
                if found == RecheckState::Found {
                    self.message = Some(
                        (if self.receipt {
                            "已核对本次授权回执与账号身份。"
                        } else {
                            "已在账号名单中；无法确认本次新授权，请在原生客户端核对登录，或单独查额度。"
                        })
                        .into(),
                    );
                    self.complete = true;
                } else {
                    self.message = Some(found.message().into());
                }
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::Terminal(baseline, session)) => {
                let Some(target) = self.login_target.clone() else {
                    self.message = Some("无法绑定原登录终端的设备；不会自动核对。".into());
                    self.complete = true;
                    return true;
                };
                watch.push(TerminalWatch {
                    node: self.node.clone(),
                    target,
                    provider: self.provider(),
                    scope: self.scope(),
                    alias: self.alias.trim().into(),
                    existing: self.expected.is_some(),
                    baseline,
                    intent: self.login_intent.clone(),
                    attempt: self.agy_attempt.clone(),
                    session: self.agy_attempt.as_ref().map(|_| session),
                    exit_state: TerminalExit::Open,
                    last_check: None,
                    deadline: Instant::now()
                        + if self.agy_attempt.is_some() {
                            AGY_TERMINAL_WATCH_LIMIT
                        } else {
                            TERMINAL_WATCH_LIMIT
                        },
                    next: Instant::now() + Duration::from_secs(2),
                    retry_secs: 5,
                    pending: None,
                    checking: false,
                });
                self.message = Some(if self.agy_attempt.is_some() {
                    "已打开 AGY 原厂终端。完成授权后 /exit；会自动核对本次保存回执。".into()
                } else {
                    "已打开登录终端。请在终端完成授权。".into()
                });
                self.complete = true;
            }
            Ok(Reply::ProjectNote) => {
                self.message = Some("项目名称备注已更新。".into());
                self.complete = true;
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::Account(data)) => {
                if data.action == AccountAction::Verify {
                    if data.action_required == Some(true) {
                        self.verified =
                            data.action_url
                                .as_deref()
                                .and_then(safe_url)
                                .map(|url| Verified {
                                    url: url.to_string(),
                                    email: data.action_email.or_else(|| {
                                        self.expected.as_ref().and_then(|a| a.email.clone())
                                    }),
                                });
                        self.message = Some("账号需要额外验证，请在浏览器中完成。".into());
                    } else if data.verified == Some(true) {
                        self.message = Some(verification_success_message(data.provider).into());
                    } else {
                        self.message = Some("尚无法确认账号凭据可用，请核对原生登录。".into());
                    }
                } else {
                    self.complete = true;
                    self.message = Some(
                        (match data.action {
                            AccountAction::Save => "已保存当前登录",
                            AccountAction::Import => match (data.provider, data.scope) {
                                (AccountProvider::Codex, Some(AccountScope::Headless)) => {
                                    "已导入独立 CLI 账号"
                                }
                                (AccountProvider::Codex, Some(AccountScope::Desktop)) => {
                                    "已导入桌面与 CLI 共用账号"
                                }
                                _ => "导入已完成；请在刷新后的账号列表核对结果",
                            },
                            AccountAction::Rename => "已重命名账号",
                            AccountAction::Remove => "已移除账号",
                            _ => "操作完成",
                        })
                        .into(),
                    );
                }
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::Imported { receipt, fresh }) => {
                self.complete = true;
                let message = agy_import_feedback(receipt.as_ref(), fresh.as_deref().ok());
                let accepted = model
                    .accept_confirmed_import_snapshot(&self.node, fresh.map(|snapshot| *snapshot));
                self.message = Some(if accepted {
                    message
                } else {
                    agy_import_feedback(receipt.as_ref(), None)
                });
            }
            Ok(Reply::Renamed) => {
                self.complete = true;
                self.message = Some("已重命名账号".into());
                // Source and destination quota histories were invalidated before
                // the remote write. Re-read only the confirmed renamed provider;
                // do not synthesize or overwrite the other provider's roster.
                model.refresh_provider(&self.node.id, self.provider());
            }
            Ok(Reply::IntentPlan(result, options, status, current, device, host, selection)) => {
                let result = *result;
                self.plan = None;
                if elapsed > Duration::from_secs(30) {
                    self.message = Some("设备预检已超时，请重新预检。".into());
                } else if !result.ok {
                    self.diagnostic = result.error.as_deref().map(safe_diagnostic);
                    self.stop_required = result.exit_code == Some(3)
                        && result
                            .error
                            .as_deref()
                            .is_some_and(|e| e.contains("Codex processes are still running"));
                    self.message = Some(if self.stop_required {
                        "请结束并正常退出正在使用 Codex 登录的进程，再重新预检。".into()
                    } else {
                        format!(
                            "设备端切换预检未确认。旧版 acct 需更新，不使用旧式切换。{}",
                            commands::call_failure(&result)
                        )
                    });
                } else if let Some(receipt) =
                    result.data.filter(|r| intent::valid_prepare(r, &selection))
                {
                    self.plan = Some(Plan {
                        device: *device,
                        data: receipt.result.clone(),
                        options,
                        status: *status,
                        current,
                        intent: Some((*host, receipt)),
                        agy_intent: None,
                        prepared_at: Instant::now(),
                    });
                    if !self.plan_current(model) {
                        self.invalidate_plan();
                        self.message = Some("设备或账号已变，原预检无效。".into());
                    }
                } else {
                    self.message =
                        Some("预检回执的原账号或目标账号与所选不一致。未提交切换。".into());
                }
            }
            Ok(Reply::IntentCommitted(result, resume)) => {
                let result = *result;
                self.plan = None;
                if result.ok {
                    self.intent_attempt = None;
                    self.switched = true;
                    self.message = resume
                        .or_else(|| Some("已确认设备端切换回执，正在重新读取实际状态。".into()));
                } else {
                    self.diagnostic = result.error.as_deref().map(safe_diagnostic);
                    self.message = Some(format!(
                        "{} 请读取原回执；不重复提交。",
                        commands::call_failure(&result)
                    ));
                }
                model.refresh_node(&self.node.id);
            }
            Ok(Reply::IntentInspected(result)) => {
                let result = *result;
                self.message = Some(if result.ok {
                    match result.data.map(|r| r.state) {
                        Some(SwitchIntentState::Committed) => {
                            // Historical receipt is not authorization to resume or launch Codex.
                            "原切换的提交回执已确认。请刷新核对当前登录；不会自动接续任务。"
                        }
                        Some(SwitchIntentState::Prepared) => "原预检仍可查询，但未确认本次提交结束。请核对实际状态；不会重发。",
                        Some(SwitchIntentState::Expired) => "原预检已过期。请核对实际登录；不会重发。",
                        Some(SwitchIntentState::Consumed) => "原预检已消费，最终回执未确认。可能已执行，请核对当前登录，不要重复提交。",
                        _ => "设备无法确认原切换结果。请在原设备核对，不要重复提交。",
                    }.into()
                } else {
                    format!("无法确认原回执。{}", commands::call_failure(&result))
                });
                model.refresh_node(&self.node.id);
            }
            Ok(Reply::AgyIntentPlan(result, options, status, current, device, host, selection)) => {
                let result = *result;
                self.plan = None;
                if elapsed > Duration::from_secs(30) {
                    self.message = Some("AGY 设备预检已超时，请重新预检。".into());
                } else if !result.ok {
                    self.diagnostic = result.error.as_deref().map(safe_diagnostic);
                    let detail = local_failure(result.error.as_deref().unwrap_or(""));
                    self.message = Some(format!(
                        "AGY 设备预检未确认。{detail} 旧版 acct 需要升级，不回退旧切换。"
                    ));
                    // Explicit force/reload options are not automatic remediation.
                    if result
                        .error
                        .as_deref()
                        .is_some_and(|e| e.contains("file-only") || e.contains("file_only"))
                    {
                        self.options.force = false;
                        self.options.reload = false;
                        self.agy_layout_hint = Some(AgyIntentLayout::WindowsFileOnly);
                    }
                } else if let Some(receipt) = result
                    .data
                    .filter(|r| agy_intent::valid_prepare(r, &selection))
                {
                    self.agy_layout_hint = Some(receipt.binding.layout);
                    self.plan = Some(Plan {
                        device: *device,
                        data: receipt.result.clone(),
                        options,
                        status: *status,
                        current,
                        intent: None,
                        agy_intent: Some((*host, receipt)),
                        prepared_at: Instant::now(),
                    });
                    if !self.plan_current(model) {
                        self.invalidate_plan();
                        self.message = Some("AGY 账号或设备已变，原预检无效。".into());
                    }
                } else {
                    self.message =
                        Some("AGY 预检与原槽、计费路由或明确选项不一致；未提交切换。".into());
                }
            }
            Ok(Reply::AgyIntentCommitted(result)) => {
                self.plan = None;
                if result.ok {
                    self.intent_attempt = None;
                    self.switched = true;
                    let note = result.data.as_ref().and_then(|r| {
                        commands::agy_switch_intent::committed_followup(r, &result.evidence)
                    });
                    self.message=Some(note.unwrap_or_else(||"已确认 AGY 登录切换回执，正在重新读取 AGY 账号状态。请核对原设备进程和会话。".into()));
                } else {
                    self.diagnostic = result.error.as_deref().map(safe_diagnostic);
                    self.message = Some(format!(
                        "{} 请读取原回执；不重复提交。",
                        commands::call_failure(&result)
                    ));
                }
                model.refresh_provider(&self.node.id, AccountProvider::Agy);
            }
            Ok(Reply::AgyIntentInspected(result)) => {
                self.message = Some(if result.ok {
                    match result.data.as_ref().map(|r| r.state) {
                        Some(SwitchIntentState::Committed) => {
                            "原 AGY 提交回执已确认。请刷新核对当前登录；不会重新提交或接续任务。"
                        }
                        Some(SwitchIntentState::Prepared) => {
                            "原预检仍可查询，但提交结束未确认。请核对实际状态；不会重发。"
                        }
                        Some(SwitchIntentState::Expired) => {
                            "原预检已过期。请核对实际登录；不会重发。"
                        }
                        Some(SwitchIntentState::Consumed) => {
                            "原预检已使用，终态未确认。可能已执行，请核对当前登录，不要重复提交。"
                        }
                        _ => "设备无法确认原切换结果。请在原设备核对，不要重复提交。",
                    }
                    .into()
                } else {
                    format!("无法确认原回执。{}", commands::call_failure(&result))
                });
                if result.ok {
                    if let Some(note) = result
                        .data
                        .as_ref()
                        .and_then(|i| i.receipt.as_ref())
                        .and_then(|r| {
                            commands::agy_switch_intent::committed_followup(r, &result.evidence)
                        })
                    {
                        if let Some(message) = self.message.as_mut() {
                            message.push('\n');
                            message.push_str(&note);
                        }
                    }
                }
                model.refresh_provider(&self.node.id, AccountProvider::Agy);
            }
            Ok(Reply::ResumePlan(plan)) => {
                if self.plan_current(model) {
                    self.accept_resume_plan(plan);
                }
            }
            Ok(Reply::Started(ok)) => {
                self.opened = ok;
                self.message = Some(
                    (if ok {
                        "已检测到 Codex 进程，请在应用内核对登录。"
                    } else {
                        "账号已切换，尚未确认 Codex 已启动，请手动打开。"
                    })
                    .into(),
                );
                model.refresh_node(&self.node.id);
            }
            Ok(Reply::Stopped(ok)) => {
                self.message = Some(
                    (if ok {
                        "已停止 Codex，刷新状态后重新预检。"
                    } else {
                        "尚未确认 Codex 停止，请检查进程。"
                    })
                    .into(),
                );
                if ok {
                    self.stop_required = false;
                    self.invalidate_plan();
                }
                model.refresh_node(&self.node.id);
            }
            Ok(Reply::Chrome(ok)) => {
                self.message = Some(
                    (if ok {
                        "已在 Chrome 中请求打开"
                    } else {
                        "未能打开匹配配置，请核对 Chrome 个人资料"
                    })
                    .into(),
                )
            }
            Ok(Reply::Profiles(profiles)) => {
                self.profiles = profiles;
                self.profile_selection = None;
                self.message = Some("请选择已有 Chrome 个人资料。".into());
            }
            Ok(Reply::Sources(sources, backend)) => {
                if backend == self.options.backend {
                    self.sources = sources;
                    self.message = Some(if self.sources.is_empty() {
                        "没有可选来源，可使用自动推算或手动填写。".into()
                    } else {
                        "已读取工作区来源。".into()
                    });
                }
            }
            Ok(Reply::Preferences(preferences)) => {
                model.preferences = preferences;
                self.message = Some("Chrome 配置绑定已更新。".into());
            }
        }
        if self.complete {
            if let Some(message) = &self.message {
                model.report(format!("{} · {}", self.node.name, message));
            }
            return true;
        }
        false
    }
}
fn safe_plan_text(action: &str) -> String {
    if action.contains("://") || action.len() > 320 || action.chars().any(char::is_control) {
        "执行已核对的账号切换步骤".into()
    } else {
        action.to_owned()
    }
}
fn fresh_roster(
    node: &ManagedNode,
    provider: AccountProvider,
) -> Result<Vec<AccountEntry>, String> {
    roster_response(commands::list_node_accounts(node.clone(), Some(provider))?)
}
fn roster_response(response: NodeCallOutcome<AccountsData>) -> Result<Vec<AccountEntry>, String> {
    match response.data {
        Some(AccountsData::List(list)) if response.ok => Ok(list.accounts),
        _ if !response.ok => Err(response
            .error
            .unwrap_or_else(|| "未能核对目标账号名单。".into())),
        _ => Err("未能核对目标账号名单。".into()),
    }
}
fn native_gcp_check(billing: &AgyLoginBilling, rows: &[AccountEntry]) -> String {
    use acct_protocol::LoginSaveState;
    let AgyLoginBilling::Gcp {
        project_id,
        location,
    } = billing
    else {
        return "请选择 GCP 项目，不会发起授权或保存。".into();
    };
    let prefix = format!(
        "核对项目 {project_id}（{}）：",
        location.as_deref().unwrap_or("地区未指定")
    );
    let Some(row) = shared_active(rows, AccountProvider::Agy) else {
        return format!("{prefix}当前共用登录未确认或不唯一。请核对原厂 App 是否已在相同设备/用户完成登录；不自动保存。");
    };
    if !billing.matches(
        row.auth_method.as_deref(),
        row.project_id.as_deref(),
        row.location.as_deref(),
    ) {
        return format!("{prefix}当前登录不是所选 GCP 路由，或项目/指定地区尚未核实。不要保存为这个 GCP 项目；先核对原厂 App 的计费方式和目标设备。");
    }
    let state = match row.login_save_state {
        Some(LoginSaveState::Saved) => "设备确认当前登录已保存，无需重复保存。",
        Some(LoginSaveState::Unsaved | LoginSaveState::Changed)
            if row
                .login_save_binding
                .as_deref()
                .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())) =>
        {
            "返回设备页，待刷新完成后核对项目/地区，再使用“保存当前登录”；不会自动保存。"
        }
        Some(LoginSaveState::AccountOnly) => {
            "账号已收录但登录不同，普通保存不能覆盖。请核对原授权。"
        }
        Some(LoginSaveState::PendingReauth) => "此账号仍有待应用的新授权，请核对后另行应用。",
        _ => "保存状态尚未核实；刷新设备后重新核对。不自动保存。",
    };
    format!("{prefix}当前登录的路由元数据符合。{state} 不代表本次独立授权成功或确认计费子型。")
}
fn reject_alias(
    node: &ManagedNode,
    rows: &[AccountEntry],
    provider: AccountProvider,
    scope: Option<AccountScope>,
    alias: &str,
    any_scope: bool,
) -> Result<(), String> {
    if rows.iter().any(|a| {
        a.provider == provider
            && (any_scope || a.scope == scope)
            && alias_matches(node, &a.alias, alias)
    }) {
        Err("该别名已存在，请使用账号行的重新授权入口。".into())
    } else {
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecheckState {
    Found,
    Missing,
    OtherScope,
    Ambiguous,
    IdentityUnknown,
    IdentityChanged,
    BillingRouteChanged,
    ReceiptPending,
    ReceiptUnsupported,
    ReceiptMismatch,
    ReadFailed(&'static str),
}
impl RecheckState {
    fn message(self) -> &'static str {
        match self {
            Self::Found=>"已找到与本次目标匹配的账号记录。",
            Self::Missing=>"该设备最新名单没有这个别名；本次授权可能尚未保存。查看登录终端结果，或再次核对名单；不要把刷新当成授权。",
            Self::OtherScope=>"找到了同名账号，但不在刚选的登录范围（共用或独立 CLI）中。请回到设备页检查账号所属范围。",
            Self::Ambiguous=>"目标范围出现多个同名记录，无法唯一识别该账号。请先在设备账号列表消除别名冲突。",
            Self::IdentityUnknown=>"名单已找到目标别名，但设备未返回可核对的账号身份。请更新 acct，再核对原生授权状态。",
            Self::IdentityChanged=>"名单中的账号身份与本次授权回执或原账号不一致。请勿覆盖或再次授权，先检查该设备的实际账号记录。",
            Self::BillingRouteChanged => "账号名单中的 AGY 计费方式、项目或地区与本次所选信息不符或无法确认。请核对原生授权；不能据此判定本次保存成功。",
            Self::ReceiptPending => "本次 AGY 授权尚未返回保存回执，无法确认保存成功；不会用旧名单判定成功。",
            Self::ReceiptUnsupported => "目标设备不支持本次 AGY 授权回执，请更新 acct 后重试核对；不会将旧账号名单当成功。",
            Self::ReceiptMismatch => "本次 AGY 保存回执与所选尝试、账号身份或计费路由不符，请核对设备实际状态。",
            Self::ReadFailed(reason)=>reason,
        }
    }
}
fn roster_failure(raw: &str) -> &'static str {
    if raw.contains("command timed out") {
        "读取该设备账号列表超时；不能确认有没有保存。请检查设备连接后重读名单。"
    } else if raw.contains("failed to run a command") || raw.contains("could not open a terminal") {
        "无法启动目标设备的 acct 或终端；请确认设备在线、SSH/WSL 可连接且 acct 路径正确。"
    } else if raw.contains("AGY_CREDENTIAL_SESSION_UNAVAILABLE") {
        "此 Windows 登录会话无法访问 AGY 凭据管理器（1312）。请使用交互式 Windows 会话，或确认已配置的纯文件模式。"
    } else if raw.contains("schema")
        || raw.contains("JSON envelope")
        || raw.contains("NOT_IMPLEMENTED")
    {
        "设备未返回兼容的账号列表，请先核对并更新该设备的 acct 版本。"
    } else if raw.contains("设备已停用")
        || raw.contains("设备已移除")
        || raw.contains("本机 acct 程序配置已变化")
        || raw.contains("目标设备已变化")
    {
        "目标设备配置已改变，无法继续核对；请重新选择原设备。"
    } else if raw.starts_with("IO_ERROR") {
        "目标设备读取账号目录失败；请检查账号目录访问权限和存储状态。"
    } else if raw.starts_with("CREDENTIAL_INVALID") {
        "目标设备无法解析当前登录或已保存的凭据；请先检查原生客户端的登录状态。"
    } else if raw.contains("Another account operation is already running") {
        "另一项账号操作仍在进行；等待完成后再读取名单。"
    } else if raw.starts_with("RECOVERY_REQUIRED") {
        "上次账号切换需要恢复，设备未能提供可核对的名单；请先到设备运维页恢复。"
    } else {
        "设备没有返回有效账号名单。请在该设备终端执行 acct accounts list，查看具体错误；不能据此认定授权未保存。"
    }
}
fn recheck_rows(
    node: &ManagedNode,
    target_scope: (AccountProvider, Option<AccountScope>),
    alias: &str,
    expected: Option<&AccountEntry>,
    receipt_owner: Option<&str>,
    intent: Option<&SharedLoginIntent>,
    rows: &[AccountEntry],
) -> RecheckState {
    let (provider, scope) = target_scope;
    let same_alias =
        |a: &&AccountEntry| a.provider == provider && alias_matches(node, &a.alias, alias);
    let mut matched = rows.iter().filter(same_alias).filter(|a| a.scope == scope);
    let Some(row) = matched.next() else {
        return if rows.iter().any(|a| same_alias(&a)) {
            RecheckState::OtherScope
        } else {
            RecheckState::Missing
        };
    };
    if matched.next().is_some() {
        return RecheckState::Ambiguous;
    }
    if row.reauth_identity.as_deref().is_none_or(str::is_empty) {
        return RecheckState::IdentityUnknown;
    }
    if expected.is_some_and(|target| !reauth_receipt(target, row))
        || receipt_owner.is_some_and(|owner| row.reauth_identity.as_deref() != Some(owner))
    {
        return RecheckState::IdentityChanged;
    }
    let route = match intent {
        Some(SharedLoginIntent::Agy {
            billing,
            expected_identity,
        }) => Some((billing, expected_identity.as_deref())),
        Some(SharedLoginIntent::AgyRegion { billing, .. }) => Some((billing, None)),
        _ => None,
    };
    if let Some((billing, expected_identity)) = route {
        let identity = row.reauth_identity.as_deref().unwrap_or("");
        if !acct_protocol::valid_agy_credential_identity(identity) {
            return RecheckState::IdentityUnknown;
        }
        if rows
            .iter()
            .filter(|r| {
                r.provider == provider
                    && r.scope == scope
                    && r.reauth_identity.as_deref() == Some(identity)
            })
            .count()
            != 1
        {
            return RecheckState::Ambiguous;
        }
        if expected_identity.is_some_and(|expected| expected != identity) {
            return RecheckState::IdentityChanged;
        }
        if !billing.matches(
            row.auth_method.as_deref(),
            row.project_id.as_deref(),
            row.location.as_deref(),
        ) {
            return RecheckState::BillingRouteChanged;
        }
    }
    RecheckState::Found
}
fn check_agy_login_receipt(
    node: &ManagedNode,
    attempt: &str,
    alias: &str,
    intent: &SharedLoginIntent,
    baseline: &LoginBaseline,
    receipt: &AgyLoginReceipt,
    rows: &[AccountEntry],
) -> RecheckState {
    let (billing, expected_identity, source_identity) = match intent {
        SharedLoginIntent::Agy {
            billing,
            expected_identity,
        } => (billing, expected_identity.as_deref(), None),
        SharedLoginIntent::AgyRegion {
            billing,
            source_identity,
        } => (billing, None, Some(source_identity.as_str())),
        _ => return RecheckState::ReceiptMismatch,
    };
    let credential = receipt.credential_identity.as_str();
    if receipt.attempt != attempt
        || !alias_matches(node, &receipt.alias, alias)
        || !acct_protocol::valid_agy_credential_identity(credential)
        || receipt.source_identity.as_deref() != source_identity
        || expected_identity.is_some_and(|id| id != credential)
        || receipt.saved_at <= 0
        || !billing.matches(
            Some(receipt.auth_method.as_str()),
            receipt.project_id.as_deref(),
            receipt.location.as_deref(),
        )
        || (expected_identity.is_none()
            && (baseline.identities.iter().any(|id| id == credential)
                || baseline
                    .aliases
                    .iter()
                    .any(|a| alias_matches(node, a, alias))))
        || source_identity == Some(credential)
    {
        return RecheckState::ReceiptMismatch;
    }
    let checked = recheck_rows(
        node,
        (AccountProvider::Agy, None),
        alias,
        None,
        Some(credential),
        Some(intent),
        rows,
    );
    if checked != RecheckState::Found {
        return RecheckState::ReceiptMismatch;
    }
    let matched = rows.iter().find(|r| {
        r.provider == AccountProvider::Agy
            && r.scope.is_none()
            && alias_matches(node, &r.alias, alias)
    });
    if matched.is_none_or(|row| {
        row.auth_method.as_deref() != Some(receipt.auth_method.as_str())
            || row.project_id != receipt.project_id
            || row.location != receipt.location
    }) {
        return RecheckState::ReceiptMismatch;
    }
    RecheckState::Found
}
fn read_agy_login_receipt(
    target: &CheckedDevice,
    attempt: &str,
    alias: &str,
    intent: &SharedLoginIntent,
    baseline: &LoginBaseline,
    action_identity: Option<&str>,
) -> RecheckState {
    let result = match commands::agy_login_receipt(target, attempt) {
        Ok(result) => result,
        Err(error) => return receipt_read_failure(&error),
    };
    if !result.ok {
        return receipt_read_failure(result.error.as_deref().unwrap_or(""));
    }
    let Some(data) = result.data else {
        return RecheckState::ReceiptMismatch;
    };
    if data.attempt != attempt {
        return RecheckState::ReceiptMismatch;
    }
    let Some(receipt) = data.receipt else {
        return RecheckState::ReceiptPending;
    };
    if action_identity.is_some_and(|id| id != receipt.credential_identity) {
        return RecheckState::ReceiptMismatch;
    }
    match commands::list_checked_accounts(target, AccountProvider::Agy).and_then(roster_response) {
        Ok(rows) => check_agy_login_receipt(
            &target.node,
            attempt,
            alias,
            intent,
            baseline,
            &receipt,
            &rows,
        ),
        Err(error) => RecheckState::ReadFailed(roster_failure(&error)),
    }
}
fn confirm_agy_browser(
    attempt: Option<&str>,
    intent: Option<&SharedLoginIntent>,
    identity: Option<&str>,
    read: impl FnOnce(&str, &SharedLoginIntent, &str) -> RecheckState,
) -> RecheckState {
    match (attempt, intent, identity) {
        (Some(attempt), Some(intent), Some(identity))
            if acct_protocol::valid_agy_credential_identity(attempt)
                && acct_protocol::valid_agy_credential_identity(identity) =>
        {
            read(attempt, intent, identity)
        }
        _ => RecheckState::ReceiptMismatch,
    }
}
fn receipt_read_failure(raw: &str) -> RecheckState {
    if raw.contains("设备返回了不属于本次操作的 AGY 登录回执") {
        return RecheckState::ReceiptMismatch;
    }
    if raw.contains("not supported")
        || raw.contains("不支持")
        || raw.contains("unexpected argument")
        || raw.contains("unrecognized subcommand")
        || raw.contains("AGY login receipt unsupported")
        || raw.contains("没有返回可解析")
        || raw.contains("no JSON envelope")
        || raw.starts_with("NOT_IMPLEMENTED")
    {
        RecheckState::ReceiptUnsupported
    } else {
        RecheckState::ReadFailed(
            "暂时无法读取本次 AGY 保存回执，请核对设备连接后重试；不会以旧名单判定成功。",
        )
    }
}
fn recheck(
    target: &CheckedDevice,
    provider: AccountProvider,
    scope: Option<AccountScope>,
    alias: &str,
    expected: Option<&AccountEntry>,
    receipt_owner: Option<&str>,
    intent: Option<&SharedLoginIntent>,
) -> RecheckState {
    match commands::list_checked_accounts(target, provider).and_then(roster_response) {
        Ok(rows) => recheck_rows(
            &target.node,
            (provider, scope),
            alias,
            expected,
            receipt_owner,
            intent,
            &rows,
        ),
        Err(error) => RecheckState::ReadFailed(roster_failure(&error)),
    }
}
fn validate_action(
    response: NodeCallOutcome<AccountsData>,
    action: AccountAction,
    provider: AccountProvider,
    alias: Option<&str>,
    scope: Option<AccountScope>,
    previous: Option<&str>,
) -> Result<AccountActionData, String> {
    let verification_challenge = action == AccountAction::Verify
        && matches!(&response.data, Some(AccountsData::Action(data)) if data.action_required == Some(true));
    if !response.ok && !verification_challenge {
        // CLI failures often contain no result data. Preserve their classified
        // cause instead of misreporting a missing success receipt.
        return Err(if response.evidence.is_empty() {
            response.error.unwrap_or_else(|| fixed_error(None).into())
        } else {
            let classify = |code: &str, message: &str| {
                match (commands::known_error_code(code), message.trim()) {
                    ("PREFLIGHT_BLOCKED", message) if message.contains("current shared Codex login and its saved account use different authorizations") => Some("LF_ACTION_REAUTHORIZE"),
                    ("PREFLIGHT_BLOCKED", message) if message.contains("The shared login or its saved record changed; refresh before saving") || message.contains("The AGY login or its saved record changed; refresh before saving") => Some("LF_ACTION_REFRESH_BINDING"),
                    ("INVALID_ARGS", "A multi-account AGY import cannot have a single alias") => Some("LF_ACTION_IMPORT_ALIASES"),
                    ("IO_ERROR", _) => Some("LF_ACTION_IO"),
                    ("AGY_CREDENTIAL_SESSION_UNAVAILABLE", _) => Some("LF_ACTION_AGY_SESSION"),
                    ("TRANSPORT_TIMEOUT" | "TRANSPORT_ROUTE_UNAVAILABLE" | "TRANSPORT_UNCONFIRMED" | "TRANSPORT_RESPONSE_UNVERIFIED", _) => Some("LF_ACTION_CONNECTION"),
                    ("SSH_HOST_KEY_UNVERIFIED", _) => Some("LF_ACTION_SSH_KEY"),
                    ("SSH_AUTH_UNVERIFIED", _) => Some("LF_ACTION_SSH_AUTH"),
                    _ => None,
                }
            };
            let reason = response
                .evidence
                .iter()
                .rev()
                .filter_map(|e| e.error.as_ref())
                .find_map(|error| classify(&error.code, &error.message))
                .or_else(|| {
                    response
                        .error
                        .as_deref()
                        .and_then(|e| e.split_once(':'))
                        .and_then(|(code, message)| classify(code, message))
                });
            let certainty = commands::call_failure(&response);
            reason.map_or_else(
                || certainty.clone(),
                |reason| format!("{reason}: {certainty}"),
            )
        });
    }
    let Some(AccountsData::Action(data)) = response.data else {
        return Err("未收到完整的账号操作回执，请先刷新账号列表核对结果。".into());
    };
    // Import has no scope argument. Codex routes by resolved source path;
    // the receipt must identify the actual scope instead of inheriting a hidden tab.
    let scope_matches = match (action, provider) {
        (AccountAction::Import, AccountProvider::Codex) => matches!(
            data.scope,
            Some(AccountScope::Desktop | AccountScope::Headless)
        ),
        _ => data.scope == scope,
    };
    if data.action != action
        || data.provider != provider
        || alias.is_some_and(|a| data.alias != a)
        || !scope_matches
        || previous.is_some_and(|a| data.previous_alias.as_deref() != Some(a))
    {
        return Err("账号操作回执与所选目标不符，请先刷新账号列表核对结果。".into());
    }
    Ok(data)
}
// Only the typed receipt describes exact aliases (an alias can contain a
// comma itself). Match its unique identities to a fresh, authoritative roster.
// Never split the legacy display string, nor infer success from a stale list.
fn agy_import_feedback(
    receipt: Option<&AccountActionData>,
    fresh: Option<&NodeSnapshot>,
) -> String {
    let Some(receipt) = receipt else {
        return "导入已返回成功状态，但未收到可核对的回执。请检查实际账号列表，不要重复导入。"
            .into();
    };
    let Some(aliases) = receipt.imported_aliases.as_ref() else {
        return "导入已返回成功回执，此设备未提供逐项别名，需手动核对实际账号列表。不要重复导入。"
            .into();
    };
    let mut unique = std::collections::BTreeSet::new();
    if aliases.is_empty()
        || aliases.iter().any(|alias| {
            alias.trim().is_empty()
                || alias.trim() != alias
                || alias.chars().any(char::is_control)
                || !unique.insert(alias)
        })
    {
        return "导入已返回成功状态，但逐项回执为空或不明确。请核对实际账号列表，不要重复导入。"
            .into();
    }
    let Some(snapshot) =
        fresh.filter(|s| crate::quota_history::provider_ready(s, AccountProvider::Agy))
    else {
        return format!(
            "导入回执列出 {} 项，但未能确认最新账号列表；请刷新名单核对，不要重复导入。",
            aliases.len()
        );
    };
    let rows = accounts(snapshot);
    let found = aliases
        .iter()
        .filter(|alias| {
            rows.iter()
                .filter(|row| {
                    row.provider == AccountProvider::Agy
                        && row.scope.is_none()
                        && &row.alias == *alias
                })
                .count()
                == 1
        })
        .count();
    if found == aliases.len() {
        format!("导入回执列出 {} 项，已逐项核对账号列表。", found)
    } else {
        format!(
            "导入回执列出 {} 项，最新账号列表仅确认 {} 项；请核对后处理，不要重复导入。",
            aliases.len(),
            found
        )
    }
}
fn resume_skip_reason(reason: &str) -> &'static str {
    match reason {
        "unsupported_session" => "不是可核对的桌面根线程",
        "identity_unknown" => "原账号身份未确认",
        "identity_mismatch" => "原账号与本次切换不匹配",
        "workdir_unavailable" => "项目目录不可用",
        "already_submitted" => "该轮次已尝试接续，禁止重发",
        "ambiguous_rollout" => "同一线程编号对应多个记录",
        _ => "未能确认唯一中断轮次或当前状态",
    }
}
fn resume_once(node: ManagedNode, alias: String, candidate: DesktopResumeCandidate) -> String {
    let thread = candidate.thread_id.clone();
    let turn = candidate.turn_id.clone();
    match commands::maintenance::desktop_resume(node, alias, candidate) {
        Ok(r) if r.ok => match r
            .data
            .filter(|d| d.thread_id == thread && d.turn_id == turn)
        {
            Some(d) => crate::commands::maintenance::resume_dispatch_text(&d).into(),
            None => "回执与原轮次不符。请检查原线程，不要重发。".into(),
        },
        _ => "无法确认接续结果，请查看原线程；应用不会自动重试。".into(),
    }
}
// These complete messages are produced locally by terminal.rs only after
// the capability probe refused to launch; external stdout/stderr is never
// interpolated into them. Match the full TransportError display value.
fn remote_codex_capability_failure(error: &str) -> Option<(&'static str, &'static str)> {
    match error {
        "invalid target: The selected device's acct does not support native Codex device-code login. Update acct on that device, refresh its status, then try again; no login terminal was opened" =>
            Some(("REMOTE_CODEX_DEVICE_AUTH_UNSUPPORTED", "所选设备的 acct 不支持 Codex 设备码授权，未打开登录终端。请在设置 → 维护 → 设备安装 → 批量更新 acct 更新该设备，刷新设备状态后重试。")),
        "invalid target: Could not check the selected device's acct login capability. Check that device's connection and CLI path; no login terminal was opened" =>
            Some(("REMOTE_CODEX_DEVICE_AUTH_UNCONFIRMED", "无法核对所选设备的 acct 登录能力，未打开登录终端。请检查设备连接和 acct 路径，刷新设备状态后重试。")),
        _ => None,
    }
}
// Clipboard can be synchronized by Windows. Never copy an arbitrary
// upstream error body. Keep the allowlisted machine code and the recognized
// local classification; exact provider details use separate typed fields.
fn safe_diagnostic(raw: &str) -> String {
    if let Some((code, message)) = remote_codex_capability_failure(raw) {
        return format!("错误类别：{code}；{message}");
    }
    let code = raw.split_once(':').map_or(raw, |(code, _)| code);
    let code = match code {
        "PREFLIGHT_BLOCKED"
        | "CREDENTIAL_INVALID"
        | "CREDENTIAL_MISSING"
        | "AUTH_REQUIRED"
        | "AGY_CREDENTIAL_SESSION_UNAVAILABLE"
        | "QUOTA_FORBIDDEN"
        | "QUOTA_RATE_LIMITED"
        | "QUOTA_TIMEOUT"
        | "TIMEOUT"
        | "QUOTA_RESPONSE"
        | "QUOTA_NETWORK"
        | "INVALID_ARGS"
        | "ACCOUNT_NOT_FOUND"
        | "IO_ERROR"
        | "INVALID_CONFIG"
        | "NOT_IMPLEMENTED"
        | "LOGIN_NO_CREDENTIAL"
        | "LOGIN_SAVE_FAILED"
        | "LOGIN_PROVIDER_EXIT"
        | "LOGIN_PROVIDER_START_FAILED"
        | "PARTIAL_FAILURE"
        | "RECOVERY_REQUIRED"
        | "COMMAND_FAILED"
        | "INTERNAL_ERROR"
        | "ACTION_REQUIRED"
        | "VERIFICATION_REQUIRED" => code,
        _ if raw.starts_with("command timed out") => "TRANSPORT_TIMEOUT",
        _ if raw.starts_with("failed to run a command") => "TRANSPORT_START_FAILED",
        _ if raw.contains("no JSON envelope") || raw.contains("unexpected acct envelope") => {
            "ACCT_PROTOCOL_MISMATCH"
        }
        _ => "UNCLASSIFIED",
    };
    format!("错误类别：{code}；{}", local_failure(raw))
}
fn action_failure_display(error: &str) -> String {
    // Internal reason codes and certainty are interpreted independently. Never
    // render the text after a marker as arbitrary external output.
    let reason = if error.starts_with("LF_ACTION_REAUTHORIZE:") {
        Some("当前共享登录与存档授权不同；请在原账号菜单重新授权。")
    } else if error.starts_with("LF_ACTION_REFRESH_BINDING:") {
        Some("当前登录或存档的核对时效已变化；请刷新设备重新选择。")
    } else if error.starts_with("LF_ACTION_IMPORT_ALIASES:") {
        Some("多账号导入不支持统一别名；请保留各账号名称后重新导入。")
    } else if error.starts_with("LF_ACTION_IO:") {
        Some("设备读写失败，请检查目录权限与连接。")
    } else if error.starts_with("LF_ACTION_AGY_SESSION:") {
        Some("此 Windows 登录会话无法访问 AGY 凭据管理器（1312）。请使用交互式 Windows 会话，或确认已配置的纯文件模式。")
    } else if error.starts_with("LF_ACTION_CONNECTION:") {
        Some("设备连接或回执未确认，请核对网络、设备和程序配置。")
    } else if error.starts_with("LF_ACTION_SSH_KEY:") {
        Some("SSH 主机密钥未通过验证，请核对可信主机身份。")
    } else if error.starts_with("LF_ACTION_SSH_AUTH:") {
        Some("SSH 登录未通过验证，请核对用户名及认证配置。")
    } else {
        None
    };
    let certainty = if error.contains("设备返回失败。请先核对") {
        "设备返回失败；请先核对状态再决定是否重试。"
    } else {
        local_failure(error)
    };
    reason.map_or_else(
        || certainty.to_owned(),
        |reason| format!("{reason} {certainty}"),
    )
}
fn local_failure(error: &str) -> &'static str {
    if let Some((_, message)) = remote_codex_capability_failure(error) {
        return message;
    }
    // The centralized typed summary has fixed, safe advice. Preserve its
    // certainty without ever rendering the arbitrary source diagnostics.
    if error.contains("可能已执行") && error.contains("勿重复操作") {
        return "操作可能已执行，请先重新读取，勿重复操作。";
    }
    if error.contains("请求未发送") {
        return "请求未发送，请核对设备、账号或配置后再操作。";
    }
    if error.contains("仅确认部分结果") {
        return "设备仅确认部分结果，请重新读取实际状态。";
    }
    // Only fixed UI messages generated in this module, or fixed code classifications.
    match error {
        "该别名已存在，请使用账号行的重新授权入口。" => {
            "该别名已存在，请使用账号行的重新授权入口。"
        }
        "当前登录已变化，请刷新设备状态并重新选择。" => "当前登录已变化，请刷新设备状态并重新选择。",
        "此登录不需要保存，或原账号别名已变化。请刷新状态。" => "此登录不需要保存，或原账号别名已变化。请刷新状态。",
        "该别名已由其他账号使用，请换一个别名。" => "该别名已由其他账号使用，请换一个别名。",
        "无法核对当前登录身份，请刷新设备状态。" => "无法核对当前登录身份，请刷新设备状态。",
        "设备已停用或连接已更改，请刷新设备后重试。" => "设备已停用或连接已更改，请刷新设备后重试。",
        "本机 acct 程序配置已变化，请刷新设备后重试。" => "本机 acct 程序配置已变化，请刷新设备后重试。",
        "目标账号身份已变更，请重新选择。" => "目标账号身份已变更，请重新选择。",
        "切换目标已变更，请重新预检。" => "切换目标已变更，请重新预检。",
        "当前登录已变更，请刷新状态并重新预检。" => {
            "当前登录已变更，请刷新状态并重新预检。"
        }
        "切换回执与所选目标不一致。" => "切换回执与所选目标不一致，请刷新状态。",
        "桌面偏好已变更，请刷新设置后重选。" => {
            "桌面偏好已变更，请刷新设置后重选。"
        }
        "Chrome 配置已不存在。" => "Chrome 配置已不存在，请重新读取。",
        "工作区来源读取失败，可重试或手动填写。" => {
            "工作区来源读取失败，可重试或手动填写。"
        }
        "需重新登录" => "需重新登录",
        "有待恢复事务，请先恢复" => "有待恢复事务，请先恢复",
        "账号使用中或未通过检查，请先检查" => fixed_error(Some("PREFLIGHT_BLOCKED")),
        "请刷新状态，核对账号" => "请刷新状态，核对账号",
        "未能核对目标账号名单。" => "目标设备未返回账号名单，无法开始操作；请在设备终端运行 acct accounts list 查看错误。",
        "项目账号或原备注已变化，请刷新后重新编辑。" => "项目账号或原备注已变化，请刷新后重新编辑。",
        "设备未确认保存项目备注。" => "设备未确认保存项目备注，请刷新状态后核对。",
        "设备不支持项目名称备注，请更新 acct 后重试。" => "设备不支持项目名称备注，请更新 acct 后重试。",
        "项目备注回执不匹配，请刷新后核对。" => "项目备注回执不匹配，请刷新后核对。",
        "AGY GCP 项目登录必须使用交互式终端。" => "AGY GCP 项目登录必须使用交互式终端。",
        "请明确选择 AGY 计费方式并核对原账号身份。" => "请明确选择 AGY 计费方式并核对原账号身份。",
        "浏览器登录仅支持当前本机，远端请使用终端登录。" => "远端设备需打开登录终端授权；本机浏览器不能修改远端账号。",
        "所选登录范围与账号类型不匹配。" => "账号类型与登录范围不一致，请重新选择共用或独立 CLI。",
        "未收到完整的账号操作回执，请先刷新账号列表核对结果。" => {
            "未收到完整的账号操作回执，请先刷新账号列表核对结果。"
        }
        "账号操作回执与所选目标不符，请先刷新账号列表核对结果。" => {
            "账号操作回执与所选目标不符，请先刷新账号列表核对结果。"
        }
        _ if error.starts_with("PREFLIGHT_BLOCKED:") && error.contains("current shared Codex login and its saved account use different authorizations") =>
            "当前共用登录与已保存账号不是同一次授权；切换前请在该账号菜单选择重新授权，现有记录未改动。",
        _ if error.starts_with("PREFLIGHT_BLOCKED:")
            && (error.contains("The shared login or its saved record changed; refresh before saving")
                || error.contains("The AGY login or its saved record changed; refresh before saving")) =>
            "当前登录、保存状态或核对时效已变化，请刷新设备后重新选择。",
        _ if error.contains("command timed out") || error.contains("could not open a terminal")
              || error.contains("failed to run a command") || error.contains("JSON envelope")
              || error.starts_with("AGY_CREDENTIAL_SESSION_UNAVAILABLE") => roster_failure(error),
        _ => fixed_error(Some(error)),
    }
}
fn verification_success_message(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Codex => "本地登录身份与凭据格式已核对，在线授权和客户端登录状态尚未验证。可单独查额度或在原生客户端核对。",
        AccountProvider::Agy => "已确认该 AGY 凭据通过验证。",
    }
}
fn login_error(code: Option<LoginFailureCode>) -> &'static str {
    code.unwrap_or(LoginFailureCode::ReceiptInvalid).message()
}

const TERMINAL_WATCH_LIMIT: Duration = Duration::from_secs(5 * 60);
const AGY_TERMINAL_WATCH_LIMIT: Duration = Duration::from_secs(15 * 60);

struct TerminalWatch {
    node: ManagedNode,
    target: CheckedDevice,
    provider: AccountProvider,
    scope: Option<AccountScope>,
    alias: String,
    existing: bool,
    baseline: LoginBaseline,
    intent: Option<SharedLoginIntent>,
    attempt: Option<String>,
    session: Option<acct_transport::terminal::TerminalSession>,
    exit_state: TerminalExit,
    last_check: Option<RecheckState>,
    deadline: Instant,
    next: Instant,
    retry_secs: u64,
    pending: Option<Pending<RecheckState>>,
    checking: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum TerminalExit {
    Open,
    Unavailable,
    FinalRequired,
    FinalInFlight,
    Finished,
}
impl TerminalWatch {
    fn observe_exit(&mut self, now: Instant) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        match session.exited() {
            Ok(false) => {}
            Ok(true) => self.closed(now),
            Err(_) => {
                self.session = None;
                self.exit_state = TerminalExit::Unavailable;
            }
        }
    }
    fn closed(&mut self, now: Instant) {
        self.session = None;
        self.exit_state = TerminalExit::FinalRequired;
        self.deadline = now;
        self.next = now;
    }
    fn is_closed(&self) -> bool {
        matches!(
            self.exit_state,
            TerminalExit::FinalRequired | TerminalExit::FinalInFlight | TerminalExit::Finished
        )
    }
    fn conflicts(&self, flow: &Flow, submit: Submit, model: &Model) -> bool {
        matches!(submit, Submit::Browser | Submit::Terminal)
            && self.target.matches_current(&flow.node, &model.preferences)
            && self.provider == flow.provider()
            && self.scope == flow.scope()
            && alias_matches(&flow.node, &self.alias, &flow.command_alias(submit))
    }
    fn automatic(&self, now: Instant) -> bool {
        (self.attempt.is_some() || !self.existing) && now < self.deadline
    }

    fn due(&self, now: Instant) -> bool {
        self.pending.is_none()
            && now >= self.next
            && (self.checking
                || self.exit_state == TerminalExit::FinalRequired
                || self.automatic(now))
    }

    fn schedule_at(&self, now: Instant) -> Option<Instant> {
        let read = if self.pending.is_some() {
            None
        } else if self.checking || self.exit_state == TerminalExit::FinalRequired {
            Some(self.next)
        } else if self.automatic(now) {
            Some(self.next.min(self.deadline))
        } else {
            None
        };
        let observe = self.session.as_ref().map(|_| now + Duration::from_secs(2));
        match (read, observe) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn after_read(&mut self, now: Instant, confirmed_list: bool) {
        self.retry_secs = if confirmed_list {
            5
        } else {
            (self.retry_secs * 2).min(60)
        };
        self.next = now + Duration::from_secs(self.retry_secs);
    }
}
#[derive(Default)]
pub(super) struct Actions {
    front: Option<Flow>,
    background: Vec<Flow>,
    watch: Vec<TerminalWatch>,
    repair_request: Option<CheckedDevice>,
}
impl Actions {
    pub fn take_repair_request(&mut self) -> Option<CheckedDevice> {
        self.repair_request.take()
    }
    pub fn next_wake(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut next = None::<Duration>;
        let mut schedule = |deadline: Instant| {
            let delay = deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(100));
            next = Some(next.map_or(delay, |prior| prior.min(delay)));
        };
        if let Some(flow) = &self.front {
            if flow.deferred.is_some() {
                schedule(now + Duration::from_millis(150));
            }
            if let Some(deadline) = flow
                .next_plan
                .filter(|_| flow.progress.is_none() && flow.deferred.is_none() && !flow.switched)
            {
                schedule(deadline);
            }
            if matches!(flow.pending_type, Some(Submit::Preflight)) {
                if let Some(started) = flow.started {
                    if started.elapsed() <= Duration::from_secs(30) {
                        schedule(started + Duration::from_secs(30));
                    }
                }
            }
        }
        for watch in &self.watch {
            if let Some(at) = watch.schedule_at(now) {
                schedule(at);
            }
        }
        next
    }
    pub fn open(&mut self, flow: Flow) {
        if self.front.is_none() {
            if flow.kind == Kind::Switch {
                if let Some(index) = self.background.iter().position(|prior| {
                    prior.node.id == flow.node.id
                        && prior.provider() == flow.provider()
                        && prior.intent_attempt.is_some()
                }) {
                    let mut prior = self.background.remove(index);
                    prior.open = true;
                    self.front = Some(prior);
                    return;
                }
            }
            self.front = Some(flow);
        }
    }
    pub fn update(&mut self, model: &mut Model, quotas: &mut Queries) {
        if let Some(mut flow) = self.front.take() {
            let done = flow.poll(model, &mut self.watch);
            if !done {
                if let Some(submit) = flow.deferred {
                    if model.history_needs_retry() {
                        flow.deferred = None;
                        flow.plan = None;
                        flow.message = Some(
                            "无法安全清理旧额度历史。请在主壳重试历史写入，之后重新确认操作。"
                                .into(),
                        );
                    } else if !flow.ready(model)
                        || !flow.bound(model)
                        || (matches!(submit, Submit::Switch) && !flow.plan_current(model))
                    {
                        flow.deferred = None;
                        flow.plan = None;
                        flow.message =
                            Some("等待期间设备或账号已变更，未执行已确认操作。请重新核对。".into());
                    } else if model.quota_history_ready() && !model.busy(Some(&flow.node.id)) {
                        flow.deferred = None;
                        flow.launch(model, quotas, submit);
                    }
                }
                if flow.kind == Kind::Switch
                    && !flow.switched
                    && flow.intent_attempt.is_none()
                    && flow.progress.is_none()
                    && flow.deferred.is_none()
                    && flow.next_plan.is_some_and(|t| t <= Instant::now())
                    && !model.busy(Some(&flow.node.id))
                {
                    if flow.blocked(model).is_none() && flow.can_switch(model) {
                        flow.launch(model, quotas, Submit::Preflight);
                    } else {
                        flow.next_plan = None;
                        flow.message = Some("切换目标或设备状态未确认，请刷新后重新选择。".into());
                    }
                }
                if flow.resume_eligible()
                    && !flow.switched
                    && !flow.resume_lookup_requested
                    && flow.progress.is_none()
                    && flow.deferred.is_none()
                    && flow.plan_current(model)
                    && flow.blocked(model).is_none()
                {
                    // Discover once per successful preflight, but never
                    // select or dispatch an interrupted turn automatically.
                    flow.resume_lookup_requested = true;
                    flow.launch(model, quotas, Submit::ResumePlan);
                }
                self.front = Some(flow);
            }
        }
        self.background
            .retain_mut(|flow| !flow.poll(model, &mut self.watch));
        let mut index = 0;
        while index < self.watch.len() {
            let w = &mut self.watch[index];
            // Rename/regroup retains the same terminal; connection changes invalidate the watch.
            let current = model
                .nodes
                .iter()
                .find(|node| w.target.matches_current(node, &model.preferences))
                .cloned();
            let Some(current) = current else {
                model.report("登录终端对应设备已变更，本次不再追踪。");
                self.watch.remove(index);
                continue;
            };
            w.node = current;
            w.observe_exit(Instant::now());
            if let Some(result) = w.pending.as_mut().and_then(Pending::poll) {
                w.pending = None;
                let checked =
                    result.unwrap_or_else(|error| RecheckState::ReadFailed(roster_failure(&error)));
                w.last_check = Some(checked);
                w.after_read(
                    Instant::now(),
                    !matches!(
                        checked,
                        RecheckState::ReadFailed(_) | RecheckState::ReceiptUnsupported
                    ),
                );
                let found = checked == RecheckState::Found;
                let agy_confirmed =
                    found && w.provider == AccountProvider::Agy && w.attempt.is_some();
                let codex_added = found
                    && w.provider == AccountProvider::Codex
                    && !w.existing
                    && !w
                        .baseline
                        .aliases
                        .iter()
                        .any(|a| alias_matches(&w.node, a, &w.alias));
                let manual = w.checking;
                let final_check = w.exit_state == TerminalExit::FinalInFlight;
                if final_check {
                    w.exit_state = TerminalExit::Finished;
                } else if w.exit_state == TerminalExit::FinalRequired {
                    w.next = Instant::now();
                }
                w.checking = false;
                if agy_confirmed || codex_added {
                    let id = w.node.id.clone();
                    let message = if agy_confirmed {
                        if w.existing {
                            "已核对本次 AGY 重新授权保存回执及账号路由。"
                        } else {
                            "已核对本次 AGY 新增保存回执及账号路由；需启用时可另行切换。"
                        }
                    } else {
                        "账号列表已出现新增别名；在线授权状态请在原生客户端核对。"
                    };
                    model.report(format!("{} · {message}", w.node.name));
                    self.watch.remove(index);
                    model.refresh_node(&id);
                    continue;
                }
                if final_check {
                    model.report(format!(
                        "{} · 登录终端已关闭，本次授权结果仍未确认。{} 可手动再次核对。",
                        w.node.name,
                        checked.message()
                    ));
                    model.refresh_node(&w.node.id);
                } else if matches!(
                    checked,
                    RecheckState::ReceiptUnsupported | RecheckState::ReceiptMismatch
                ) {
                    w.deadline = Instant::now();
                    model.report(checked.message());
                } else if manual {
                    if found {
                        model.report(
                            "已找到目标别名；旧账号重新授权无法从名单证明，请核对原生授权状态。",
                        );
                    } else {
                        model.report(checked.message());
                    }
                    model.refresh_node(&w.node.id);
                }
            }
            let now = Instant::now();
            if w.due(now) && !model.demo {
                if model.busy(Some(&w.node.id)) {
                    // Avoid 100 ms wake cycles while another task owns the node.
                    w.next = now + Duration::from_secs(1);
                } else {
                    let target = w.target.clone();
                    let id = w.node.id.clone();
                    let provider = w.provider;
                    let scope = w.scope;
                    let alias = w.alias.clone();
                    let intent = w.intent.clone();
                    let attempt = w.attempt.clone();
                    let baseline = w.baseline.clone();
                    match model.spawn(Some(&id), move || {
                        if provider == AccountProvider::Agy {
                            let result = match (attempt.as_deref(), intent.as_ref()) {
                                (Some(attempt), Some(intent)) => read_agy_login_receipt(
                                    &target, attempt, &alias, intent, &baseline, None,
                                ),
                                _ => RecheckState::ReceiptUnsupported,
                            };
                            Ok(result)
                        } else {
                            Ok(
                                match commands::list_checked_accounts(&target, provider)
                                    .and_then(roster_response)
                                {
                                    Ok(rows) => recheck_rows(
                                        &target.node,
                                        (provider, scope),
                                        &alias,
                                        None,
                                        None,
                                        intent.as_ref(),
                                        &rows,
                                    ),
                                    Err(error) => RecheckState::ReadFailed(roster_failure(&error)),
                                },
                            )
                        }
                    }) {
                        Ok(pending) => {
                            w.pending = Some(pending);
                            if w.exit_state == TerminalExit::FinalRequired {
                                w.exit_state = TerminalExit::FinalInFlight;
                            }
                        }
                        Err(_) => {
                            w.after_read(now, false);
                            if w.checking {
                                w.checking = false;
                                model.report("未能开始核对，请检查设备状态后手动重试。");
                            }
                        }
                    }
                }
            }
            index += 1;
        }
    }
    pub fn banners(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        let mut remove = None;
        for (index, w) in self.watch.iter_mut().enumerate() {
            let key = (
                "terminal",
                w.node.id.clone(),
                provider_name(w.provider),
                scope_label(w.scope),
                w.alias.clone(),
            );
            let automatic = w.automatic(Instant::now());
            ui.key(key, |ui| {
                ui.column()
                    .gap(4)
                    .w_fill()
                    .p(8)
                    .bordered()
                    .rounded_md()
                    .children(|ui| {
                        ui.text(format_args!(
                            "{} · {} · {}",
                            w.node.name,
                            w.alias,
                            if w.is_closed() {
                                "登录终端已关闭"
                            } else if w.exit_state == TerminalExit::Unavailable {
                                "终端状态无法读取"
                            } else {
                                "已打开登录终端"
                            }
                        ))
                        .font_medium();
                        ui.text(if w.provider == AccountProvider::Agy {
                            if w.exit_state == TerminalExit::Finished {
                                "终端已关闭；仍未确认本次保存结果。可手动核对回执，不要重复授权。"
                            } else if w.is_closed() {
                                "终端已关闭，正在进行最后一次回执与账号名单核对。"
                            } else if matches!(
                                w.last_check,
                                Some(
                                    RecheckState::ReceiptUnsupported
                                        | RecheckState::ReceiptMismatch
                                )
                            ) {
                                w.last_check.unwrap().message()
                            } else if automatic {
                                "等待本次 AGY 保存回执，自动核对最多 15 分钟；完成授权后 /exit。"
                            } else {
                                "自动检查已结束，可手动核对本次 AGY 保存回执。"
                            }
                        } else if w.existing {
                            "旧账号重新授权无法自动确认，请在终端完成后核对列表。"
                        } else if automatic {
                            "等待新增别名，自动检查最多 5 分钟。"
                        } else {
                            "自动检查已结束；完成终端授权后可手动核对账号列表。"
                        })
                        .text_sm()
                        .muted();
                        if matches!(&w.intent,Some(SharedLoginIntent::Agy{billing:AgyLoginBilling::Gcp{..},expected_identity:None})) {
                            ui.text("若原厂只提供个人计划，请退出此次隔离终端，勿改设置/ADC。可先在原厂 App 选择 GCP（远端用 Connect over SSH），再从添加账号核对该设备当前登录；这不是本次授权回执。").text_sm().muted().w_fill();
                        } else if matches!(&w.intent,Some(SharedLoginIntent::Agy{billing:AgyLoginBilling::Gcp{..},..}|SharedLoginIntent::AgyRegion{..})) {
                            ui.text("若没有 GCP 计划入口，请退出此次终端，不改变原账号或设置/ADC；当前登录不能替代本次独立重授或异区授权。").text_sm().muted().w_fill();
                        }
                        ui.row().gap(8).children(|ui| {
                            if ui
                                .button(if w.provider == AccountProvider::Agy {
                                    "核对授权回执"
                                } else {
                                    "核对账号列表"
                                })
                                .small()
                                .outline()
                                .disabled(
                                    model.busy(Some(&w.node.id))
                                        || w.pending.is_some()
                                        || w.checking
                                        || model.demo,
                                )
                                .clicked()
                            {
                                w.checking = true;
                                w.next = Instant::now();
                            }
                            if ui.button("停止跟踪").small().ghost().clicked() {
                                remove = Some(index);
                            }
                        });
                    });
            });
        }
        if let Some(index) = remove {
            self.watch.remove(index);
        }
        if !self.background.is_empty() {
            ui.text(format_args!(
                "{} 项后台授权或待核对结果",
                self.background.len()
            ))
            .muted()
            .text_sm();
            if self.front.is_none() && ui.button("查看后台操作").outline().small().clicked() {
                if let Some(mut flow) = self.background.pop() {
                    flow.open = true;
                    self.front = Some(flow);
                }
            }
        }
    }
    pub fn overlays(&mut self, ui: &mut Ui<'_>, model: &mut Model, quotas: &mut Queries) {
        const KEY: &str = "native-workbench-dialog";
        let Some(mut flow) = self.front.take() else {
            if ui.is_dialog_open(KEY) {
                ui.close_dialog(KEY);
            }
            return;
        };
        let newly_opened = flow.open;
        if flow.open {
            ui.open_dialog(KEY);
            flow.open = false;
        }
        if !ui.is_dialog_open(KEY) {
            if flow.progress.is_some() {
                ui.open_dialog(KEY);
            } else {
                if flow.intent_attempt.is_some() {
                    self.background.push(flow);
                }
                return;
            }
        }
        let title = flow.title();
        let mut dismiss = false;
        let mut background = false;
        let mut reconciled = false;
        let mut requested = None;
        let dialog_height = ui.window_size().1;
        let recovery_context = flow.kind == Kind::Switch
            && flow.provider() == AccountProvider::Agy
            && !flow.switched
            && flow.progress.is_none();
        let recovery_target = recovery_context
            .then(|| flow.checked_recovery_target(model))
            .flatten();
        ui.dialog(KEY).title(title).children(|ui| {
            if flow.kind == Kind::Add {
                // The form can grow when an authorization route or a receipt
                // is shown. Keep its own scrollbar so the close/cancel and
                // background actions are always within the dialog viewport.
                let height = (dialog_height - 200.0).clamp(130.0, 420.0);
                let (_, body) = ui
                    .scroll()
                    .w_fill()
                    .max_h(height)
                    .gap(8)
                    .pr(5)
                    .children_with_response(|ui| {
                        requested = flow.draw(ui, model);
                    });
                if newly_opened {
                    ui.set_scroll_offset(&body, 0);
                }
                ui.separator();
            } else {
                requested = flow.draw(ui, model);
            }
            if recovery_context && recovery_target.is_none() {
                ui.text("原请求设备已移除或连接配置已变化，不能打开原操作的恢复入口。请重新核对原设备。").muted().w_fill();
            }
            ui.row().gap(8).justify_end().children(|ui| {
                if ui
                    .button(if flow.switched { "关闭" } else { "取消" })
                    .outline()
                    .disabled(flow.progress.is_some())
                    .clicked()
                {
                    dismiss = true;
                }
                if recovery_context && ui.button("打开恢复与体检").outline().disabled(recovery_target.is_none()).clicked() {
                    if let Some(target) = recovery_target.clone() {
                        self.repair_request = Some(target);
                        dismiss = true;
                        ui.request_repaint_after(Duration::from_millis(20));
                    }
                }
                if flow.intent_attempt.is_some() {
                    let can_reconcile = flow.intent_reconciled
                        && flow.progress.is_none()
                        && !model.demo
                        && !model.busy(Some(&flow.node.id));
                    if ui
                        .button("结束原操作跟踪")
                        .outline()
                        .disabled(!can_reconcile)
                        .clicked()
                    {
                        reconciled = true;
                        dismiss = true;
                    }
                }
                if flow.browser_pending && ui.button("转到后台等待").outline().clicked() {
                    background = true;
                }
            });
        });
        if let Some(submit) = requested {
            if self.watch.iter().any(|w| w.conflicts(&flow, submit, model)) {
                flow.message=Some("此账号已有授权待核对。请返回设备页核对原授权回执，或明确停止跟踪后再发起新授权。".into());
            } else {
                flow.launch(model, quotas, submit);
            }
        }
        if background {
            ui.close_dialog(KEY);
            self.background.push(flow);
            return;
        }
        if dismiss || (ui.dialog_dismissed(KEY) && flow.progress.is_none()) {
            ui.close_dialog(KEY);
            if flow.intent_attempt.is_some() && !reconciled {
                self.background.push(flow);
            }
            return;
        }
        if flow.progress.is_some() && ui.dialog_dismissed(KEY) {
            ui.open_dialog(KEY);
        }
        self.front = Some(flow);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn add_overlay_keeps_close_visible_even_for_long_remote_login() {
        use cpui_test::{Harness, Role, Setup};
        struct Fixture {
            actions: Actions,
            model: Model,
            queries: Queries,
        }
        impl cpui::App for Fixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.heading("合成账号总览");
                self.actions
                    .overlays(ui, &mut self.model, &mut self.queries);
            }
        }
        for (width, height) in [(900., 600.), (1200., 780.)] {
            let model = Model::new(true);
            let node = model
                .nodes
                .iter()
                .find(|n| matches!(n.target, NodeTarget::Ssh { .. }))
                .expect("synthetic SSH fixture");
            let mut actions = Actions::default();
            actions.open(Flow::add(
                node,
                AccountProvider::Codex,
                Some(AccountScope::Headless),
                0,
            ));
            let mut h = Harness::with(
                Setup::new().size(width, height),
                Fixture {
                    actions,
                    model,
                    queries: Queries::default(),
                },
            );
            h.frame();
            assert!(h.find(Role::Label,"远程 Codex 使用原厂设备码授权。请在目标终端按 Codex 提示，在可信浏览器完成登录；无需复制 localhost 回调。").is_some());
            let cancel = h.get(Role::Button, "取消").rect();
            assert!(
                cancel.w > 0.
                    && cancel.h > 0.
                    && cancel.x >= 0.
                    && cancel.y >= 0.
                    && cancel.x + cancel.w <= width + 1.
                    && cancel.y + cancel.h <= height + 1.,
                "cancel clipped {cancel:?}"
            );
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir)
                        .join(format!("add-codex-remote-{width}x{height}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
            h.click(Role::Button, "取消");
            assert!(h.app.actions.front.is_none());
            assert!(h.app.actions.background.is_empty());
            let node = h.app.model.nodes[0].clone();
            let mut flow = Flow::add(&node, AccountProvider::Agy, None, 0);
            flow.agy_billing = 2;
            flow.agy_project = "synthetic-project".into();
            h.app.actions.open(flow);
            h.frame();
            let cancel = h.get(Role::Button, "取消").rect();
            assert!(cancel.y >= 0. && cancel.y + cancel.h <= height + 1.);
            let input = h.get(Role::Label, "账号别名").rect();
            h.scroll_at((input.x + 12., input.y + 12.), 0., 1000.);
            h.frame();
            assert_eq!(h.get(Role::Button, "取消").rect().y, cancel.y);
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir)
                        .join(format!("add-agy-gcp-scroll-{width}x{height}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
            h.click(Role::Button, "取消");
            assert!(h.app.actions.front.is_none());
        }
    }

    #[test]
    fn agy_terminal_receipt_matches_attempt_route_and_new_identity_never_old_roster_alone() {
        let model = Model::new(true);
        let node = &model.nodes[0];
        let mut row = accounts(model.snapshot(&node.id).unwrap())
            .iter()
            .find(|r| r.provider == AccountProvider::Agy && !r.active)
            .unwrap()
            .clone();
        let previous = "00000000-1234-4567-890a-abcdef012345";
        let fresh = "11111111-1234-4567-890a-abcdef012345";
        let attempt = "22222222-1234-4567-890a-abcdef012345";
        row.reauth_identity = Some(fresh.into());
        row.auth_method = Some("gcp".into());
        row.project_id = Some("fixture-project".into());
        row.location = Some("us".into());
        let billing = AgyLoginBilling::Gcp {
            project_id: "fixture-project".into(),
            location: Some("us".into()),
        };
        let baseline = LoginBaseline {
            aliases: vec!["earlier-alias".into()],
            identities: vec![previous.into()],
        };
        let intent = SharedLoginIntent::AgyRegion {
            billing: billing.clone(),
            source_identity: previous.into(),
        };
        let mut receipt = AgyLoginReceipt {
            attempt: attempt.into(),
            alias: row.alias.clone(),
            credential_identity: fresh.into(),
            source_identity: Some(previous.into()),
            auth_method: "gcp".into(),
            project_id: row.project_id.clone(),
            location: row.location.clone(),
            saved_at: 1,
        };
        let check = |receipt: &AgyLoginReceipt,
                     candidate: &AccountEntry,
                     intent: &SharedLoginIntent,
                     baseline: &LoginBaseline| {
            check_agy_login_receipt(
                node,
                attempt,
                &row.alias,
                intent,
                baseline,
                receipt,
                std::slice::from_ref(candidate),
            )
        };
        assert_eq!(
            check(&receipt, &row, &intent, &baseline),
            RecheckState::Found
        );
        receipt.attempt = previous.into();
        assert_eq!(
            check(&receipt, &row, &intent, &baseline),
            RecheckState::ReceiptMismatch
        );
        receipt.attempt = attempt.into();
        receipt.source_identity = None;
        assert_eq!(
            check(&receipt, &row, &intent, &baseline),
            RecheckState::ReceiptMismatch
        );
        let existing = SharedLoginIntent::Agy {
            billing,
            expected_identity: Some(fresh.into()),
        };
        assert_eq!(
            check(&receipt, &row, &existing, &LoginBaseline::default()),
            RecheckState::Found
        );
        receipt.location = Some("eu".into());
        assert_eq!(
            check(&receipt, &row, &existing, &LoginBaseline::default()),
            RecheckState::ReceiptMismatch
        );
        assert_eq!(
            receipt_read_failure("unrecognized subcommand"),
            RecheckState::ReceiptUnsupported
        );
    }

    #[test]
    fn agy_region_form_locks_project_and_requires_a_different_explicit_region() {
        let model = Model::new(true);
        let node = &model.nodes[0];
        let mut row = accounts(model.snapshot(&node.id).unwrap())
            .iter()
            .find(|r| r.provider == AccountProvider::Agy && !r.active)
            .unwrap()
            .clone();
        row.auth_method = Some("business".into());
        row.project_id = Some("fixture-project".into());
        row.location = Some("global".into());
        row.reauth_identity = Some("00000000-1234-4567-890a-abcdef012345".into());
        let mut flow = Flow::add_region(node, &row);
        assert!(flow.selected_login_intent(Submit::Terminal).is_err());
        flow.agy_location = 1;
        assert!(flow.selected_login_intent(Submit::Terminal).is_err());
        flow.agy_location = 2;
        flow.agy_project = "another-project".into();
        assert_eq!(
            flow.selected_login_intent(Submit::Terminal).unwrap(),
            Some(SharedLoginIntent::AgyRegion {
                billing: AgyLoginBilling::Gcp {
                    project_id: "fixture-project".into(),
                    location: Some("us".into())
                },
                source_identity: row.reauth_identity.clone().unwrap(),
            })
        );
        assert!(flow.selected_login_intent(Submit::Browser).is_err());
    }

    #[test]
    fn agy_region_and_local_project_note_modal_keep_scope_read_only_in_900x600() {
        use cpui_test::{Harness, Role, Setup};
        struct Form(Flow, Model, Option<cpui::Rect>);
        impl cpui::App for Form {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.heading("本机 · Windows（合成设备）");
                if !ui.is_dialog_open("test-agy-project-dialog") {
                    ui.open_dialog("test-agy-project-dialog");
                }
                ui.dialog("test-agy-project-dialog")
                    .title(self.0.title())
                    .children_with_viewport(|ui, viewport| {
                        self.2 = viewport;
                        let _ = self.0.draw(ui, &self.1);
                        ui.row().w_fill().justify_end().children(|ui| {
                            ui.button("取消").outline();
                        });
                    });
            }
        }
        let mut model = Model::new(true);
        model.demo = false;
        let node = model.nodes[0].clone();
        let snapshot = model.snapshots.get_mut(&node.id).unwrap();
        let Some(AccountsData::List(list)) = snapshot.accounts.data.as_mut() else {
            panic!()
        };
        let row = list
            .accounts
            .iter_mut()
            .find(|r| r.provider == AccountProvider::Agy && !r.active)
            .unwrap();
        row.auth_method = Some("gcp".into());
        row.project_id = Some("demo-project".into());
        row.location = Some("global".into());
        row.reauth_identity = Some("00000000-1234-4567-890a-abcdef012345".into());
        row.quota_identity = row.reauth_identity.clone();
        row.project_name = Some("本地演示项目".into());
        let source = row.clone();
        snapshot.status.data.as_mut().unwrap().accounts = Some(list.accounts.clone());
        let mut region = Flow::add_region(&node, &source);
        region.alias = "demo-project-us".into();
        let mut h = Harness::with(Setup::new().size(900, 600), Form(region, model, None));
        h.frame();
        assert!(h
            .find(Role::Label, "Google Cloud 项目 ID：demo-project")
            .is_some());
        assert!(h.find(Role::Tab, "订阅账号").is_none());
        assert!(h.get(Role::Button, "授权此地区").node.is_disabled());
        h.app.0.agy_location = 2;
        h.frame();
        assert!(h.find(Role::Button, "在浏览器登录").is_none());
        let button = h.get(Role::Button, "授权此地区");
        assert!(!button.node.is_disabled());
        assert_eq!(h.app.2.unwrap().intersect(button.rect()), button.rect());
        let capture = |h: &Harness<Form>, name: &str| {
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let snapshot = h.snapshot();
                let rgba = snapshot
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir).join(format!("{name}.png")),
                    cpui_render::png::encode(snapshot.width, snapshot.height, &rgba),
                )
                .unwrap();
            }
        };
        capture(&h, "agy-add-region-900x600");
        h.app.0 = Flow::new(&node, Kind::ProjectNote, Some(&source));
        h.frame();
        assert!(h.find(Role::Label, "项目 ID：demo-project").is_some());
        assert!(!h.get(Role::Button, "保存备注").node.is_disabled());
        assert_eq!(h.app.0.project_note, "本地演示项目");
        capture(&h, "agy-project-note-900x600");
        h.app.0.project_note = "x".repeat(257);
        h.frame();
        assert!(h.get(Role::Button, "保存备注").node.is_disabled());
    }

    #[test]
    fn agy_form_requires_billing_choice_and_gcp_is_terminal_only_with_exact_project() {
        use cpui_test::{Harness, Role, Setup};
        struct Form(Flow, Model);
        impl cpui::App for Form {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                let _ = self.0.draw(ui, &self.1);
            }
        }
        let mut m = Model::new(true);
        m.demo = false; // interactive synthetic controls; no dispatch or update
        let node = m.nodes[0].clone();
        let mut h = Harness::with(
            Setup::new().size(720, 680),
            Form(Flow::add(&node, AccountProvider::Agy, None, 0), m),
        );
        assert!(h.find(Role::Button, "在浏览器登录").is_none());
        assert!(h.get(Role::Button, "打开登录终端").node.is_disabled());
        h.app.0.agy_billing = 1;
        h.frame();
        assert!(h.find(Role::Button, "在浏览器登录").is_some());
        assert!(!h.get(Role::Button, "打开登录终端").node.is_disabled());
        assert!(matches!(
            h.app.0.selected_login_intent(Submit::Browser).unwrap(),
            Some(SharedLoginIntent::Agy {
                billing: AgyLoginBilling::Subscription,
                expected_identity: None
            })
        ));
        h.app.0.agy_billing = 2;
        h.frame();
        assert!(h.find(Role::Button, "在浏览器登录").is_none());
        assert!(h.get(Role::Button, "开始 GCP 授权").node.is_disabled());
        h.app.0.agy_project = "fixture-project".into();
        h.app.0.agy_location = 2;
        h.frame();
        assert!(!h.get(Role::Button, "开始 GCP 授权").node.is_disabled());
        assert!(h.app.0.selected_login_intent(Submit::Browser).is_err());
        assert_eq!(
            h.app.0.selected_login_intent(Submit::Terminal).unwrap(),
            Some(SharedLoginIntent::Agy {
                billing: AgyLoginBilling::Gcp {
                    project_id: "fixture-project".into(),
                    location: Some("us".into())
                },
                expected_identity: None
            })
        );
    }

    #[test]
    fn agy_billing_dialog_renders_empty_and_gcp_choices_in_real_modal() {
        use cpui_test::{Harness, Role, Setup};
        struct Form(Flow, Model, Option<cpui::Rect>);
        impl cpui::App for Form {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.heading("本机 · Windows（合成设备）");
                if !ui.is_dialog_open("test-agy-billing-dialog") {
                    ui.open_dialog("test-agy-billing-dialog");
                }
                let title = self.0.title();
                ui.dialog("test-agy-billing-dialog")
                    .title(title)
                    .children_with_viewport(|ui, viewport| {
                        self.2 = viewport;
                        let _ = self.0.draw(ui, &self.1);
                        ui.row().w_fill().justify_end().children(|ui| {
                            ui.button("取消").outline();
                        });
                    });
            }
        }
        let mut model = Model::new(true);
        model.demo = false; // synthetic widget states only; no launch/update
        let node = model.nodes[0].clone();
        let mut flow = Flow::add(&node, AccountProvider::Agy, None, 0);
        flow.alias = "demo-account".into();
        let mut h = Harness::with(Setup::new().size(900, 600), Form(flow, model, None));
        let capture = |h: &Harness<Form>, name: &str| {
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let snapshot = h.snapshot();
                let rgba = snapshot
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir).join(format!("{name}.png")),
                    cpui_render::png::encode(snapshot.width, snapshot.height, &rgba),
                )
                .unwrap();
            }
        };
        h.frame();
        assert!(h.find(Role::Button, "在浏览器登录").is_none());
        assert!(h.get(Role::Button, "打开登录终端").node.is_disabled());
        capture(&h, "agy-billing-empty-900x600");
        h.app.0.agy_billing = 2;
        h.app.0.agy_project = "demo-project".into();
        h.app.0.agy_location = 1;
        h.frame();
        assert!(h.find(Role::Button, "在浏览器登录").is_none());
        let terminal = h.get(Role::Button, "开始 GCP 授权");
        assert!(!terminal.node.is_disabled());
        let native = h.get(Role::Button, "核对 App 当前登录");
        assert!(!native.node.is_disabled());
        let rect = terminal.rect();
        let cancel = h.get(Role::Button, "取消").rect();
        let viewport = h.app.2.expect("measured modal viewport");
        assert!(
            viewport.intersect(rect) == rect,
            "terminal clipped: {rect:?}, viewport {viewport:?}"
        );
        assert!(
            viewport.intersect(cancel) == cancel,
            "cancel clipped: {cancel:?}, viewport {viewport:?}"
        );
        assert_eq!(viewport.intersect(native.rect()), native.rect());
        capture(&h, "agy-billing-gcp-900x600");
    }

    #[test]
    fn agy_native_app_check_requires_unique_current_gcp_route_and_exact_selected_region() {
        let model = Model::new(true);
        let node = &model.nodes[0];
        let mut row = accounts(model.snapshot(&node.id).unwrap())
            .iter()
            .find(|r| r.provider == AccountProvider::Agy)
            .unwrap()
            .clone();
        row.active = true;
        row.scope = None;
        row.auth_method = Some("gcp".into());
        row.project_id = Some("fixture-project".into());
        row.location = Some("us".into());
        row.login_save_state = Some(acct_protocol::LoginSaveState::Unsaved);
        row.login_save_binding = Some("f".repeat(64));
        let billing = AgyLoginBilling::Gcp {
            project_id: "fixture-project".into(),
            location: Some("us".into()),
        };
        let checked = native_gcp_check(&billing, std::slice::from_ref(&row));
        assert!(checked.contains("路由元数据符合"));
        assert!(checked.contains("保存当前登录"));
        assert!(checked.contains("不会自动保存"));
        assert!(native_gcp_check(&billing, &[row.clone(), row.clone()]).contains("不唯一"));
        row.location = Some("eu".into());
        assert!(native_gcp_check(&billing, std::slice::from_ref(&row)).contains("不要保存"));
        row.location = Some("us".into());
        row.project_id = Some("different-project".into());
        assert!(native_gcp_check(&billing, std::slice::from_ref(&row)).contains("不要保存"));
        row.project_id = None;
        row.auth_method = Some("consumer".into());
        assert!(native_gcp_check(&billing, std::slice::from_ref(&row)).contains("不要保存"));
        row.project_id = Some("fixture-project".into());
        row.auth_method = Some("gcp".into());
        row.login_save_binding = None;
        assert!(native_gcp_check(&billing, std::slice::from_ref(&row)).contains("保存状态尚未核实"));
    }

    #[test]
    fn agy_reauthorization_is_bound_to_original_route_and_slot_and_recheck_rejects_wrong_billing() {
        let model = Model::new(true);
        let node = &model.nodes[0];
        let mut row = accounts(model.snapshot(&node.id).unwrap())
            .iter()
            .find(|r| r.provider == AccountProvider::Agy && !r.active)
            .unwrap()
            .clone();
        let identity = "00000000-1234-4567-890a-abcdef012345";
        row.reauth_identity = Some(identity.into());
        row.auth_method = Some("business".into());
        row.project_id = Some("fixture-project".into());
        row.location = Some("eu".into());
        let mut flow = Flow::new(node, Kind::Add, Some(&row));
        flow.agy_billing = 1;
        flow.agy_project = "different-project".into();
        let intent = flow
            .selected_login_intent(Submit::Terminal)
            .unwrap()
            .unwrap();
        let expected = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Gcp {
                project_id: "fixture-project".into(),
                location: Some("eu".into()),
            },
            expected_identity: Some(identity.into()),
        };
        assert_eq!(intent, expected);
        assert!(flow.selected_login_intent(Submit::Browser).is_err());
        let check = |candidate: AccountEntry| {
            recheck_rows(
                node,
                (AccountProvider::Agy, None),
                &row.alias,
                Some(&row),
                Some(identity),
                Some(&intent),
                &[candidate],
            )
        };
        assert_eq!(check(row.clone()), RecheckState::Found);
        let mut wrong = row.clone();
        wrong.project_id = Some("other-project".into());
        assert_eq!(check(wrong), RecheckState::BillingRouteChanged);
        let mut wrong = row.clone();
        wrong.auth_method = None;
        assert_eq!(check(wrong), RecheckState::BillingRouteChanged);
        let mut wrong = row.clone();
        wrong.reauth_identity = Some("11111111-1234-4567-890a-abcdef012345".into());
        assert_eq!(check(wrong), RecheckState::IdentityChanged);
        let mut unknown = row.clone();
        unknown.auth_method = None;
        assert!(Flow::new(node, Kind::Add, Some(&unknown))
            .selected_login_intent(Submit::Terminal)
            .is_err());
    }

    #[test]
    fn login_roster_recheck_distinguishes_wrong_scope_missing_identity_and_stale_receipt() {
        let model = Model::new(true);
        let node = &model.nodes[0];
        let scope = Some(AccountScope::Desktop);
        let saved = accounts(model.snapshot(&node.id).unwrap())
            .iter()
            .find(|r| r.scope == scope)
            .unwrap()
            .clone();
        let provider = AccountProvider::Codex;
        let alias = saved.alias.as_str();
        let check =
            |rows: &[AccountEntry], expected: Option<&AccountEntry>, receipt: Option<&str>| {
                recheck_rows(
                    node,
                    (provider, scope),
                    alias,
                    expected,
                    receipt,
                    None,
                    rows,
                )
            };
        assert_eq!(check(&[], None, None), RecheckState::Missing);
        assert_eq!(
            check(
                std::slice::from_ref(&saved),
                Some(&saved),
                saved.reauth_identity.as_deref()
            ),
            RecheckState::Found
        );
        assert_eq!(
            check(&[saved.clone(), saved.clone()], None, None),
            RecheckState::Ambiguous
        );
        assert_eq!(
            check(std::slice::from_ref(&saved), None, Some("other")),
            RecheckState::IdentityChanged
        );
        let mut changed = saved.clone();
        changed.scope = Some(AccountScope::Headless);
        assert_eq!(check(&[changed], None, None), RecheckState::OtherScope);
        let mut changed = saved.clone();
        changed.reauth_identity = None;
        assert_eq!(check(&[changed], None, None), RecheckState::IdentityUnknown);
        assert!(roster_failure("command timed out after 30s").contains("超时"));
        assert!(roster_failure("AGY_CREDENTIAL_SESSION_UNAVAILABLE").contains("1312"));
        assert!(roster_failure("acct returned no JSON envelope").contains("版本"));
    }
    #[test]
    fn definite_login_failure_no_longer_offers_roster_recheck_as_a_remedy() {
        use cpui_test::{Harness, Role, Setup};
        struct Form(Flow, Model);
        impl cpui::App for Form {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                let _ = self.0.draw(ui, &self.1);
            }
        }
        let mut model = Model::new(true);
        model.demo = false;
        let node = model.nodes[0].clone();
        let mut flow = Flow::add(
            &node,
            AccountProvider::Codex,
            Some(AccountScope::Desktop),
            0,
        );
        flow.message = Some(LoginFailureCode::AccountOperationBusy.message().into());
        let mut h = Harness::with(Setup::new().size(650, 480), Form(flow, model));
        h.frame();
        assert!(h.find(Role::Button, "核对账号列表").is_none());
        h.app.0.login_unconfirmed = true;
        h.frame();
        assert!(h.find(Role::Button, "核对账号列表").is_some());
    }
    #[test]
    fn save_dialog_rechecks_existing_changed_and_rotated_login_without_running_any_commands() {
        use acct_protocol::LoginSaveState::*;
        use cpui_test::{Harness, Role, Setup};
        struct Form(Flow, Model);
        impl cpui::App for Form {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                // Render only: never dispatch the action or launch a worker.
                let _ = self.0.draw(ui, &self.1);
            }
        }
        let mut m = Model::new(true);
        m.demo = false; // interactive synthetic controls, no Model::update or Flow::launch
        let node = m.nodes[0].clone();
        let mut h = Harness::with(
            Setup::new().size(650, 480),
            Form(
                Flow::add(
                    &node,
                    AccountProvider::Codex,
                    Some(AccountScope::Desktop),
                    1,
                ),
                m,
            ),
        );
        assert!(h.get(Role::Button, "保存到列表").node.is_disabled());
        assert!(h.find(Role::Label, "当前登录已保存：primary").is_some());

        fn change(
            model: &mut Model,
            id: &str,
            state: acct_protocol::LoginSaveState,
            binding: &str,
        ) {
            let snap = model.snapshots.get_mut(id).unwrap();
            snap.status.data.as_mut().unwrap().accounts = None;
            let Some(AccountsData::List(list)) = snap.accounts.data.as_mut() else {
                panic!()
            };
            let live = list
                .accounts
                .iter_mut()
                .find(|r| r.provider == AccountProvider::Codex && r.active)
                .unwrap();
            live.login_save_state = Some(state);
            live.login_save_binding = Some(if binding == "owner-A" {
                "a".repeat(64)
            } else {
                "b".repeat(64)
            });
        }
        change(&mut h.app.1, &node.id, Unsaved, "owner-A");
        h.frame();
        assert!(!h.get(Role::Button, "保存到列表").node.is_disabled());
        h.app.0.alias = "draft-name".into();
        change(&mut h.app.1, &node.id, Unsaved, "owner-B");
        h.frame();
        assert!(h.get(Role::Button, "保存到列表").node.is_disabled());
        h.click(Role::Button, "重新选择当前登录");
        h.frame();
        assert!(h.app.0.alias.is_empty());
        assert!(!h.get(Role::Button, "保存到列表").node.is_disabled());
        change(&mut h.app.1, &node.id, Changed, "owner-B");
        h.frame();
        h.click(Role::Button, "重新选择当前登录");
        h.frame();
        assert_eq!(h.app.0.alias, "primary");
        assert!(!h.get(Role::Button, "更新原账号登录").node.is_disabled());
        change(&mut h.app.1, &node.id, Saved, "owner-B");
        h.frame();
        assert!(h.get(Role::Button, "保存到列表").node.is_disabled());
    }

    #[test]
    fn import_and_save_do_not_inherit_headless_login_tab() {
        let node = ManagedNode::new("test", "fixture", NodeTarget::Local);
        let mut f = Flow::add(
            &node,
            AccountProvider::Codex,
            Some(AccountScope::Headless),
            0,
        );
        assert_eq!(f.scope(), Some(AccountScope::Headless));
        f.mode = 2;
        assert_eq!(f.scope(), Some(AccountScope::Desktop));
        f.mode = 1;
        assert_eq!(f.scope(), Some(AccountScope::Desktop));
        f.mode = 0;
        assert_eq!(f.scope(), Some(AccountScope::Headless));
        f.provider = 1;
        for mode in 0..=2 {
            f.mode = mode;
            assert_eq!(f.scope(), None);
        }

        let row: AccountEntry = serde_json::from_value(serde_json::json!({
            "provider": "codex", "alias": "work", "scope": "desktop",
            "codex_home": null, "email": null, "active": false
        }))
        .unwrap();
        assert!(reject_alias(
            &node,
            &[row],
            AccountProvider::Codex,
            Some(AccountScope::Headless),
            "work",
            true
        )
        .is_err());
    }
    #[test]
    fn import_requires_confirmed_actual_scope() {
        for (provider, scope, expected_scope, accepted) in [
            (
                AccountProvider::Codex,
                Some(AccountScope::Desktop),
                Some(AccountScope::Desktop),
                true,
            ),
            (
                AccountProvider::Codex,
                Some(AccountScope::Headless),
                Some(AccountScope::Desktop),
                true,
            ),
            (
                AccountProvider::Codex,
                None,
                Some(AccountScope::Desktop),
                false,
            ),
            (AccountProvider::Agy, None, None, true),
            (
                AccountProvider::Agy,
                Some(AccountScope::Desktop),
                None,
                false,
            ),
        ] {
            let data: AccountActionData = serde_json::from_value(serde_json::json!({
                "action": "import", "provider": provider, "alias": "work",
                "scope": scope, "previous_alias": null, "verified": null,
            }))
            .unwrap();
            assert_eq!(
                validate_action(
                    NodeCallOutcome {
                        evidence: Vec::new(),
                        ok: true,
                        data: Some(AccountsData::Action(data)),
                        error: None,
                        exit_code: Some(0),
                    },
                    AccountAction::Import,
                    provider,
                    Some("work"),
                    expected_scope,
                    None
                )
                .is_ok(),
                accepted
            );
        }
    }
    #[test]
    fn command_alias_preserves_exact_existing_alias_and_omits_opaque_agy_import_alias() {
        let node = ManagedNode::new("test", "fixture", NodeTarget::Local);
        let account: AccountEntry = serde_json::from_value(serde_json::json!({
            "provider":"codex","alias":"first+tag-with-long-address@example.test (2)",
            "scope":"desktop","active":false,"reauth_identity":"owner"
        }))
        .unwrap();
        let mut flow = Flow::new(&node, Kind::Add, Some(&account));
        let alias = flow.command_alias(Submit::Browser);
        assert_eq!(alias, account.alias);
        assert!(reauth_alias_valid(&alias, &account).is_ok());
        assert!(alias_valid(&alias, flow.scope(), &node).is_err());
        flow.alias = "other".into();
        assert!(reauth_alias_valid(&flow.command_alias(Submit::Terminal), &account).is_err());

        let mut import = Flow::add(&node, AccountProvider::Agy, None, 2);
        import.alias = "leftover-from-login".into();
        assert!(import.command_alias(Submit::Import).is_empty());
        import.provider = 0;
        assert_eq!(import.command_alias(Submit::Import), "leftover-from-login");
    }

    #[test]
    fn failed_account_operation_reports_real_classification_before_receipt_validation() {
        for (reason, expected) in [
            (
                "IO_ERROR: private text",
                "设备读写失败，请检查目录权限与连接",
            ),
            (
                "AGY_CREDENTIAL_SESSION_UNAVAILABLE: private text",
                "此 Windows 登录会话无法访问 AGY 凭据管理器（1312）。请使用交互式 Windows 会话，或确认已配置的纯文件模式。",
            ),
            (
                "INVALID_ARGS: A multi-account AGY import cannot have a single alias",
                "多账号导入不支持统一别名；请保留各账号名称后重新导入。",
            ),
        ] {
            let error = validate_action(
                NodeCallOutcome::<AccountsData>::failure(reason),
                AccountAction::Import,
                AccountProvider::Agy,
                None,
                None,
                None,
            )
            .unwrap_err();
            let display = action_failure_display(&error);
            assert!(display.contains(expected), "{display}");
            assert!(display.contains("可能已执行"));
            assert!(!display.contains("private text"));
            let (code, message) = reason.split_once(": ").unwrap();
            let evidence = acct_transport::fleet::CallEvidence {
                source: acct_transport::fleet::CallSource::Actual,
                certainty: acct_transport::fleet::CallCertainty::ConfirmedFailure,
                stage: acct_transport::fleet::CallStage::Response,
                command: Some("accounts".into()),
                host: None,
                generated_at: None,
                received_at: None,
                exit_code: Some(4),
                error: Some(acct_protocol::ErrorInfo { code: code.into(), message: message.into(), details: None }),
                warnings: Vec::new(),
            };
            let confirmed = validate_action(NodeCallOutcome {
                evidence: vec![evidence], ok: false, data: None, error: Some(reason.into()), exit_code: Some(4),
            }, AccountAction::Import, AccountProvider::Agy, None, None, None).unwrap_err();
            let display = action_failure_display(&confirmed);
            assert!(display.contains(expected) && display.contains("设备返回失败"));
            assert!(!display.contains("private text"));
        }
        let error = validate_action(
            NodeCallOutcome {
                evidence: Vec::new(),
                ok: true,
                data: None,
                error: None,
                exit_code: Some(0),
            },
            AccountAction::Import,
            AccountProvider::Agy,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(local_failure(&error).contains("回执"));
    }

    #[test]
    fn codex_verification_does_not_claim_online_authorization() {
        let codex = verification_success_message(AccountProvider::Codex);
        assert!(codex.contains("本地登录身份"));
        assert!(codex.contains("在线授权和客户端登录状态尚未验证"));
        assert!(!codex.contains("凭据可用"));
        assert_ne!(codex, verification_success_message(AccountProvider::Agy));
    }

    #[test]
    fn terminal_watch_stops_automatically_and_backs_off_but_allows_manual_check() {
        let now = Instant::now();
        let node = ManagedNode::new("test", "fixture", NodeTarget::Local);
        let mut watch = TerminalWatch {
            target: CheckedDevice::new(&node, &crate::store::DesktopPreferences::default()),
            node,
            provider: AccountProvider::Agy,
            scope: None,
            alias: "fixture".into(),
            existing: false,
            baseline: LoginBaseline::default(),
            intent: None,
            attempt: None,
            session: None,
            exit_state: TerminalExit::Open,
            last_check: None,
            next: now,
            deadline: now + TERMINAL_WATCH_LIMIT,
            retry_secs: 5,
            pending: None,
            checking: false,
        };
        assert!(watch.due(now));
        for expected in [10, 20, 40, 60, 60] {
            watch.after_read(now, false);
            assert_eq!(watch.next, now + Duration::from_secs(expected));
        }
        watch.after_read(now, true);
        assert_eq!(watch.retry_secs, 5);
        let before_end = watch.deadline - Duration::from_secs(1);
        watch.after_read(before_end, false);
        assert_eq!(watch.schedule_at(before_end), Some(watch.deadline));
        let expired = watch.deadline + Duration::from_secs(10);
        assert!(!watch.due(expired));
        assert!(watch.schedule_at(expired).is_none());
        watch.checking = true;
        watch.next = expired;
        assert!(watch.due(expired));
        watch.checking = false;
        watch.existing = true;
        watch.deadline = expired + Duration::from_secs(5);
        assert!(!watch.due(expired));
        assert!(watch.schedule_at(expired).is_none());
        watch.attempt = Some("00000000-1234-4567-890a-abcdef012345".into());
        watch.deadline = now + AGY_TERMINAL_WATCH_LIMIT;
        assert!(watch.automatic(now)); // AGY existing only auto with exact attempt receipt
        watch.closed(now);
        assert!(!watch.automatic(now));
        assert!(watch.is_closed());
        assert!(watch.due(now)); // final exact read even after automatic deadline
        watch.exit_state = TerminalExit::Finished;
        assert!(!watch.due(now)); // never relaunch or repeat automatically
        assert!(watch.schedule_at(now).is_none());
        watch.checking = true;
        assert!(watch.due(now)); // explicit recovery remains available
        let model = Model::new(true);
        let mut flow = Flow::add(&watch.node, AccountProvider::Agy, None, 0);
        flow.alias = watch.alias.clone();
        assert!(watch.conflicts(&flow, Submit::Browser, &model));
        assert!(watch.conflicts(&flow, Submit::Terminal, &model));
        flow.alias = "other".into();
        assert!(!watch.conflicts(&flow, Submit::Terminal, &model));
    }

    #[test]
    fn agy_browser_requires_exact_attempt_receipt_not_a_successful_action_or_roster_alone() {
        let attempt = "22222222-1234-4567-890a-abcdef012345";
        let identity = "11111111-1234-4567-890a-abcdef012345";
        let intent = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Subscription,
            expected_identity: Some(identity.into()),
        };
        for receipt in [
            RecheckState::ReceiptPending,
            RecheckState::ReceiptMismatch,
            RecheckState::Found,
        ] {
            assert_eq!(
                confirm_agy_browser(Some(attempt), Some(&intent), Some(identity), |a, i, id| {
                    assert_eq!((a, i, id), (attempt, &intent, identity));
                    receipt
                }),
                receipt
            );
        }
        assert_eq!(
            confirm_agy_browser(None, Some(&intent), Some(identity), |_, _, _| panic!(
                "missing attempt must not read roster"
            )),
            RecheckState::ReceiptMismatch
        );
    }

    #[test]
    fn old_switch_recovery_button_refuses_same_id_changed_connection_or_local_program() {
        use cpui_test::{Harness, Role, Setup};
        struct Fixture {
            actions: Actions,
            model: Model,
            queries: Queries,
        }
        impl cpui::App for Fixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.actions
                    .overlays(ui, &mut self.model, &mut self.queries);
            }
        }
        let model = Model::new(true);
        let node = model
            .nodes
            .iter()
            .find(|n| matches!(n.target, NodeTarget::Local))
            .unwrap()
            .clone();
        let row: AccountEntry = serde_json::from_value(serde_json::json!({
            "provider":"agy","alias":"fixture","active":false
        }))
        .unwrap();
        let binding = CheckedDevice::new(&node, &model.preferences);
        let flow = Flow::switch(&node, &row, false, &model);
        assert!(flow.checked_recovery_target(&model).is_some());
        let mut actions = Actions::default();
        actions.open(flow);
        let mut h = Harness::with(
            Setup::new().size(1200., 780.),
            Fixture {
                actions,
                model,
                queries: Queries::default(),
            },
        );
        assert!(!h.get(Role::Button, "打开恢复与体检").node.is_disabled());
        // Change only the local CLI preference, not the node ID.
        let prior = h.app.model.preferences.local_acct_bin.clone();
        h.app.model.preferences.local_acct_bin = Some("/synthetic/other-acct".into());
        h.frame();
        assert!(h.get(Role::Button, "打开恢复与体检").node.is_disabled());
        assert!(h.app.actions.take_repair_request().is_none());
        h.app.model.preferences.local_acct_bin = prior;
        // Rebind the same ID, then the same button remains unavailable.
        let current = h
            .app
            .model
            .nodes
            .iter_mut()
            .find(|n| n.id == node.id)
            .unwrap();
        current.target = NodeTarget::Ssh {
            host: "fixture-replacement.invalid".into(),
            user: None,
        };
        h.frame();
        assert!(h.get(Role::Button, "打开恢复与体检").node.is_disabled());
        assert!(h.app.actions.take_repair_request().is_none());
        // A current original binding is allowed even with demo/no provider roster.
        *h.app
            .model
            .nodes
            .iter_mut()
            .find(|n| n.id == node.id)
            .unwrap() = node.clone();
        h.frame();
        h.click(Role::Button, "打开恢复与体检");
        assert!(h
            .app
            .actions
            .take_repair_request()
            .is_some_and(|target| target == binding));
    }

    #[test]
    fn unique_resume_candidate_is_discovered_but_never_implicitly_selected() {
        let node = ManagedNode::new("test", "fixture", NodeTarget::Local);
        let account: AccountEntry = serde_json::from_value(serde_json::json!({
            "provider":"codex","scope":"desktop","alias":"target","active":false
        }))
        .unwrap();
        let mut flow = Flow::switch(&node, &account, false, &Model::new(true));
        assert!(flow.resume_eligible());
        let plan: DesktopResumePlan = serde_json::from_value(serde_json::json!({
            "target_alias":"target",
            "candidates":[{
                "thread_id":"01234567-89ab-cdef-abcd-1234567890ab",
                "turn_id":"fixture-turn","cwd":"fixture",
                "interrupted_at":"2026-12-27T00:00:00Z","reason":"interrupted",
                "confirmation":"fixture"
            }],
            "skipped":[]
        }))
        .unwrap();
        flow.accept_resume_plan(plan.clone());
        assert_eq!(flow.candidate, None);
        flow.candidate = Some(0);
        flow.accept_resume_plan(plan);
        assert_eq!(flow.candidate, None); // a refreshed plan needs a fresh explicit choice
        flow.invalidate_plan();
        assert!(flow.resume.is_none() && !flow.resume_lookup_requested);
        flow.apply_saved = true;
        assert!(!flow.resume_eligible());
        flow.apply_saved = false;
        flow.scope = 1;
        assert!(!flow.resume_eligible());
    }

    #[test]
    fn typed_agy_import_receipt_verifies_exact_aliases_without_splitting_comma_names() {
        let model = Model::new(true);
        let mut snapshot = model
            .snapshots
            .values()
            .find(|s| crate::quota_history::provider_ready(s, AccountProvider::Agy))
            .expect("demo roster")
            .clone();
        let row = |alias: &str| -> AccountEntry {
            serde_json::from_value(serde_json::json!({
                "provider":"agy", "scope":null, "alias":alias, "active":false,
                "email":null, "codex_home":null
            }))
            .unwrap()
        };
        let refresh = |snapshot: &mut NodeSnapshot, rows| {
            snapshot.accounts.data = Some(AccountsData::List(acct_protocol::AccountsListData {
                accounts: rows,
            }));
        };
        let mut receipt: AccountActionData = serde_json::from_value(serde_json::json!({
            "action":"import", "provider":"agy", "alias":"one, comma, second",
            "scope":null,"previous_alias":null,"verified":null,
            "imported_aliases":["one, comma", "second"]
        }))
        .unwrap();
        refresh(&mut snapshot, vec![row("one, comma"), row("second")]);
        assert!(agy_import_feedback(Some(&receipt), Some(&snapshot)).contains("2 项，已逐项核对"));

        refresh(&mut snapshot, vec![row("one, comma")]);
        let missing = agy_import_feedback(Some(&receipt), Some(&snapshot));
        assert!(missing.contains("仅确认 1 项"));
        assert!(missing.contains("不要重复导入"));
        refresh(
            &mut snapshot,
            vec![row("one, comma"), row("one, comma"), row("second")],
        );
        assert!(agy_import_feedback(Some(&receipt), Some(&snapshot)).contains("仅确认 1 项"));

        let stale = agy_import_feedback(Some(&receipt), None);
        assert!(stale.contains("未能确认最新账号列表"));
        receipt.imported_aliases = Some(vec!["second".into(), "second".into()]);
        assert!(agy_import_feedback(Some(&receipt), Some(&snapshot)).contains("回执为空或不明确"));
        receipt.imported_aliases = Some(vec![]);
        assert!(agy_import_feedback(Some(&receipt), Some(&snapshot)).contains("回执为空或不明确"));
        receipt.imported_aliases = None;
        assert!(agy_import_feedback(Some(&receipt), Some(&snapshot)).contains("未提供逐项别名"));
        assert!(agy_import_feedback(None, Some(&snapshot)).contains("未收到可核对的回执"));
    }

    #[test]
    fn no_success_from_mismatched_action() {
        let data:AccountActionData=serde_json::from_value(serde_json::json!({"action":"save","provider":"codex","alias":"other","scope":"desktop","previous_alias":null,"verified":null})).unwrap();
        assert!(validate_action(
            NodeCallOutcome {
                evidence: Vec::new(),
                ok: true,
                data: Some(AccountsData::Action(data)),
                error: None,
                exit_code: Some(0)
            },
            AccountAction::Save,
            AccountProvider::Codex,
            Some("expected"),
            Some(AccountScope::Desktop),
            None
        )
        .is_err());
    }
    #[test]
    fn remote_codex_capability_errors_are_exact_pre_launch_guidance_not_arbitrary_diagnostics() {
        use acct_transport::{redact::redact_text, TransportError};
        for (text, expected_code, next_step) in [
            ("The selected device's acct does not support native Codex device-code login. Update acct on that device, refresh its status, then try again; no login terminal was opened",
             "REMOTE_CODEX_DEVICE_AUTH_UNSUPPORTED", "设备安装 → 批量更新 acct"),
            ("Could not check the selected device's acct login capability. Check that device's connection and CLI path; no login terminal was opened",
             "REMOTE_CODEX_DEVICE_AUTH_UNCONFIRMED", "检查设备连接和 acct 路径"),
        ] {
            // Match the actual locally generated transport value, including
            // the redaction performed in commands::error_text.
            let display = redact_text(&TransportError::invalid_target(text).to_string(), &[]);
            let message = local_failure(&display);
            assert!(message.contains("未打开登录终端") && message.contains(next_step));
            assert!(message.contains("刷新设备状态后重试"));
            let safe = safe_diagnostic(&display);
            assert!(safe.contains(expected_code) && safe.contains(next_step));
            let arbitrary = format!("{display} SYNTHETIC_SECRET_CANARY https://example.test/token");
            assert!(remote_codex_capability_failure(&arbitrary).is_none());
            let diagnostic = safe_diagnostic(&arbitrary);
            assert!(!diagnostic.contains(expected_code));
            assert!(!diagnostic.contains("SYNTHETIC_SECRET_CANARY"));
            assert!(!diagnostic.contains("https://"));
        }
    }

    #[test]
    fn diagnostic_clipboard_classifies_without_upstream_secret_body() {
        let raw="PREFLIGHT_BLOCKED: The current Windows session and user AGY storage configuration do not agree or cannot be confirmed (session=credential_manager, user=enabled) SYNTHETIC_SECRET_CANARY https://example.test/token";
        let safe = safe_diagnostic(raw);
        assert!(safe.contains("PREFLIGHT_BLOCKED"));
        assert!(safe.contains("重新启动"));
        assert!(!safe.contains("SYNTHETIC_SECRET_CANARY"));
        assert!(!safe.contains("https://"));
    }
}
