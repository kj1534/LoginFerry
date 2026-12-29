//! Managed nodes, discovery, install plans and batch updates.
use super::*;
use crate::commands::{self, maintenance, UpsertNodeResult};
use acct_transport::{
    discovery::{DiscoveryCandidate, ProbeCandidateResult},
    install::InstallAcctRequest,
    NodeTarget,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, PartialEq, Eq)]
struct Editor {
    original: Option<ManagedNode>,
    id: String,
    name: String,
    kind: String,
    host: String,
    user: String,
    os: String,
    path: String,
    group: String,
    enabled: bool,
}
impl Editor {
    fn new(node: Option<ManagedNode>) -> Self {
        let mut editor = Self {
            original: node.clone(),
            id: uuid::Uuid::new_v4().to_string(),
            name: String::new(),
            kind: "ssh".into(),
            host: String::new(),
            user: String::new(),
            os: String::new(),
            path: String::new(),
            group: String::new(),
            enabled: true,
        };
        if let Some(node) = node {
            editor.id = node.id;
            editor.name = node.name;
            editor.kind = node.target.kind().into();
            match node.target {
                NodeTarget::Ssh { host, user } => {
                    editor.host = host;
                    editor.user = user.unwrap_or_default();
                }
                NodeTarget::Wsl { distribution, user } => {
                    editor.host = distribution;
                    editor.user = user.unwrap_or_default();
                }
                NodeTarget::Local => {}
            }
            editor.os = node.os_hint.unwrap_or_default();
            editor.path = node.acct_bin.unwrap_or_default();
            editor.group = node.group.unwrap_or_default();
            editor.enabled = node.enabled;
        }
        editor
    }
    fn from_discovery(candidate: &DiscoveryCandidate, windows: bool) -> Self {
        let mut editor = Self::new(Some(ManagedNode::new(
            candidate.id.clone(),
            candidate.name.clone(),
            candidate.target.clone(),
        )));
        editor.original = None;
        if windows {
            editor.id = uuid::Uuid::new_v4().to_string();
            editor.os = "wsl-windows".into();
            editor.name.push_str(" · Windows");
        }
        editor
    }
    fn draft(&self) -> Result<ManagedNode, String> {
        let target = match self.kind.as_str() {
            "local" => NodeTarget::Local,
            "ssh" => NodeTarget::Ssh {
                host: self.host.trim().into(),
                user: optional(&self.user),
            },
            "wsl" => NodeTarget::Wsl {
                distribution: self.host.trim().into(),
                user: optional(&self.user),
            },
            _ => return Err("请选择连接方式。".into()),
        };
        target
            .validate()
            .map_err(|_| "连接地址或用户名不合法。".to_owned())?;
        if self.name.trim().is_empty() {
            return Err("请输入设备名称。".into());
        }
        let mut node = ManagedNode::new(self.id.clone(), self.name.trim(), target);
        node.acct_bin = (!self.path.trim().is_empty()).then(|| self.path.clone());
        node.group = optional(&self.group);
        node.enabled = self.enabled;
        node.os_hint = match self.kind.as_str() {
            "ssh" => optional(&self.os),
            "wsl" | "local" => self
                .original
                .as_ref()
                .filter(|original| original.target == node.target)
                .and_then(|original| original.os_hint.clone())
                .or_else(|| (self.kind == "wsl").then(|| "wsl".into())),
            _ => None,
        };
        Ok(node)
    }
}

#[derive(Clone)]
struct InstallPlan {
    candidate: DiscoveryCandidate,
    managed: Option<ManagedNode>,
    draft: Option<ManagedNode>,
    draft_epoch: Option<u64>,
    invalidated: bool,
    submitted: bool,
    probe: Option<ProbeCandidateResult>,
    source: Option<String>,
    note: String,
    finished: bool,
    installed: bool,
}
impl InstallPlan {
    fn prepared(&self) -> bool {
        self.probe.is_some()
            && self.source.is_some()
            && !self.finished
            && !self.invalidated
            && !self.submitted
    }
    fn retryable(&self) -> bool {
        !self.installed && !self.invalidated && !self.submitted
    }
    fn matches_draft(&self, current: Option<&ManagedNode>, epoch: u64) -> bool {
        match (&self.draft, self.draft_epoch) {
            (None, None) => true,
            (Some(draft), Some(bound)) => current == Some(draft) && epoch == bound,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum NodesPage {
    #[default]
    Managed,
    Discovery,
    Editor,
    Install,
}

#[derive(Default)]
pub(super) struct Nodes {
    task: Task<ResultRow>,
    page: NodesPage,
    editor_return: NodesPage,
    editor_epoch: u64,
    draft_epoch: u64,
    plan_return: NodesPage,
    focused_node: Option<String>,
    editor: Option<Editor>,
    remove: Option<ManagedNode>,
    discovered: Vec<DiscoveryCandidate>,
    probes: BTreeMap<String, ProbeCandidateResult>,
    selected: BTreeSet<String>,
    batch: BTreeSet<String>,
    plans: Vec<InstallPlan>,
    // Keeps install results with their originating section.
    batch_plan: bool,
    rejected: Option<(ProbeCandidateResult, ManagedNode)>,
    scan: ProbeQueue,
}

enum ResultRow {
    Nodes(Vec<ManagedNode>),
    Saved(Box<UpsertNodeResult>, ManagedNode),
    Found(Vec<DiscoveryCandidate>),
    Probes(Vec<ProbeCandidateResult>),
    ScanBatch(Result<Vec<ProbeCandidateResult>, String>),
    Plans(Vec<InstallPlan>),
    Installed {
        plans: Vec<InstallPlan>,
        probes: Vec<ProbeCandidateResult>,
        nodes: Option<Vec<ManagedNode>>,
    },
}

const BATCH_SIZE: usize = 8;
#[derive(Default)]
struct ProbeQueue {
    pending: VecDeque<Vec<DiscoveryCandidate>>,
    failed: Vec<(Vec<DiscoveryCandidate>, String)>,
    current: Option<Vec<DiscoveryCandidate>>,
    paused: bool,
    discard_current: bool,
}
impl ProbeQueue {
    fn begin(&mut self, candidates: Vec<DiscoveryCandidate>) {
        self.pending = candidates
            .chunks(BATCH_SIZE)
            .map(|batch| batch.to_vec())
            .collect();
        self.failed.clear();
        self.paused = false;
        self.discard_current = false;
    }
    fn running(&self) -> bool {
        !self.paused && (!self.pending.is_empty() || self.current.is_some())
    }
    fn pause(&mut self) {
        self.paused = true;
        self.discard_current = self.current.is_some();
    }
    fn finish(
        &mut self,
        result: Result<Vec<ProbeCandidateResult>, String>,
    ) -> Vec<ProbeCandidateResult> {
        let Some(batch) = self.current.take() else {
            return vec![];
        };
        if self.discard_current {
            self.discard_current = false;
            self.pending.push_front(batch);
            return vec![];
        }
        match result {
            Err(error) => {
                self.failed.push((batch, error));
                vec![]
            }
            Ok(results) => {
                let valid: Vec<_> = batch
                    .iter()
                    .filter_map(|expected| {
                        let mut matches = results
                            .iter()
                            .filter(|result| result.candidate.id == expected.id);
                        let result = matches.next()?;
                        (matches.next().is_none() && same_target(expected, &result.candidate))
                            .then(|| result.clone())
                    })
                    .collect();
                if valid.len() != results.len() || valid.len() != batch.len() {
                    self.failed
                        .push((batch, "部分设备未返回匹配结果，请重试这一批。".into()));
                }
                valid
            }
        }
    }
}
fn importable(p: &ProbeCandidateResult) -> bool {
    p.ok && p.acct_available
        && p.connectivity
            .as_ref()
            .is_some_and(|c| c.state == DeviceState::Ready)
        && p.harnesses
            .iter()
            .any(|h| matches!(h.as_str(), "codex" | "agy"))
}
fn candidate(node: &ManagedNode) -> DiscoveryCandidate {
    DiscoveryCandidate {
        id: node.id.clone(),
        name: node.name.clone(),
        target: node.target.clone(),
    }
}
fn same_target(a: &DiscoveryCandidate, b: &DiscoveryCandidate) -> bool {
    a.id == b.id && a.target == b.target
}
fn same_probe(a: &ProbeCandidateResult, b: &ProbeCandidateResult) -> bool {
    same_target(&a.candidate, &b.candidate)
        && a.os == b.os
        && a.arch == b.arch
        && a.acct_available == b.acct_available
        && a.acct_bin_hint == b.acct_bin_hint
        && a.acct_version == b.acct_version
}
fn replace_nodes(model: &mut Model, nodes: Vec<ManagedNode>) {
    model
        .snapshots
        .retain(|id, snapshot| nodes.iter().any(|n| &n.id == id && *n == snapshot.node));
    if model
        .selected
        .as_ref()
        .is_some_and(|id| !nodes.iter().any(|n| &n.id == id))
    {
        model.selected = None;
    }
    model.nodes = nodes;
}
fn check_node(node: &ManagedNode) -> Result<(), String> {
    if commands::list_nodes()?.iter().any(|n| n == node) {
        Ok(())
    } else {
        Err("设备配置已变化，请刷新后重新确认。".into())
    }
}
fn inspect(
    c: &DiscoveryCandidate,
    managed: Option<&ManagedNode>,
) -> Result<ProbeCandidateResult, String> {
    let probe = if let Some(node) = managed {
        check_node(node)?;
        maintenance::probe_managed_node(node.clone())?
    } else {
        commands::probe_nodes(vec![c.clone()])?
            .into_iter()
            .next()
            .ok_or("未返回设备检查结果")?
    };
    if !same_target(c, &probe.candidate)
        || managed.is_some_and(|n| {
            n.os_hint.as_deref() == Some("wsl-windows")
                && probe.os.as_deref() != Some("wsl-windows")
        })
    {
        return Err("检查结果与确认的设备连接不符。".into());
    }
    Ok(probe)
}
fn inspect_plan(
    c: &DiscoveryCandidate,
    managed: Option<&ManagedNode>,
    draft: Option<&ManagedNode>,
) -> Result<ProbeCandidateResult, String> {
    if let Some(node) = draft {
        // A rejected form is not yet in the roster. Recheck its exact target and OS/path hints using the
        // read-only probe, not a write to temporarily create the node.
        if !same_target(c, &candidate(node)) {
            return Err("设备草稿与确认的目标不符。".into());
        }
        let prefs = commands::get_preferences()?;
        let local = prefs.local_acct_bin_path();
        let transport = acct_transport::MultiTransport::new(
            acct_transport::LocalTransport::new(local.clone()),
            acct_transport::WslTransport::new(),
            acct_transport::SshTransport::new(),
        );
        let result = acct_transport::discovery::probe_node(&transport, node, local.as_deref());
        if !same_target(c, &result.candidate)
            || (node.os_hint.as_deref() == Some("wsl-windows")
                && result.os.as_deref() != Some("wsl-windows"))
        {
            return Err("无法复核草稿的系统和连接路径。".into());
        }
        return Ok(result);
    }
    inspect(c, managed)
}
fn describe_probe(p: &ProbeCandidateResult) -> String {
    let state = match p.connectivity.as_ref().map(|c| c.state) {
        Some(DeviceState::Ready) if importable(p) => "可管理",
        Some(DeviceState::Ready) => "未找到支持的 Harness",
        Some(DeviceState::MissingAcct) => "缺少 acct",
        Some(DeviceState::Unreachable) => "连接失败",
        Some(DeviceState::AcctError) => "acct 异常",
        None if p.ok => "检查不完整",
        None => "检查失败",
    };
    format!(
        "{state} · {} / {} · {} · {}",
        p.os.as_deref().unwrap_or("系统未知"),
        p.arch.as_deref().unwrap_or("架构未知"),
        p.acct_version.as_deref().unwrap_or(if p.acct_available {
            "版本未读取"
        } else {
            "未找到 acct"
        }),
        p.harnesses.join(", ")
    )
}

// Probe diagnostics are already redacted by transport. Classify familiar
// OpenSSH errors without printing a raw SSH transcript or arbitrary stdout.
fn probe_diagnostic(p: &ProbeCandidateResult) -> Option<String> {
    let state = p.connectivity.as_ref().map(|c| c.state);
    if importable(p) && p.error.is_none() {
        return None;
    }
    let details = p
        .connectivity
        .as_ref()
        .and_then(|c| c.technical_details.as_ref());
    let summary = p
        .connectivity
        .as_ref()
        .and_then(|c| c.summary.as_deref())
        .or(p.error.as_deref());
    let diagnostic = details
        .and_then(|d| d.stderr.as_deref())
        .or(summary)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let advice = if diagnostic.contains("host key verification failed")
        || diagnostic.contains("remote host identification has changed")
        || diagnostic.contains("host key is known")
    {
        "SSH 主机密钥未通过验证。请在可信终端核对目标主机与公钥指纹，修正已知主机记录后重新检查；不要跳过验证。"
    } else if diagnostic.contains("permission denied")
        || diagnostic.contains("authentication failed")
    {
        "SSH 认证失败。请检查用户名与已配置密钥是否可非交互登录，再重新检查。"
    } else if diagnostic.contains("could not resolve")
        || diagnostic.contains("name or service not known")
        || diagnostic.contains("no such host")
    {
        "主机名无法解析。请检查 SSH 别名、地址与网络解析。"
    } else if diagnostic.contains("connection refused") {
        "SSH 连接被拒绝。请检查目标 SSH 服务和端口是否正确。"
    } else if diagnostic.contains("timed out")
        || diagnostic.contains("timeout")
        || diagnostic.contains("no route to host")
        || diagnostic.contains("network is unreachable")
    {
        "连接超时或网络不可达。请核对设备在线、地址、端口与网络，再重新检查。"
    } else {
        match state {
            Some(DeviceState::MissingAcct) => {
                "未找到可执行的 acct。若设备系统与架构已确认，可检查配套安装包，或者填写正确的 acct 路径。"
            }
            Some(DeviceState::AcctError) => {
                "acct 未通过协议或版本检查。请核对程序路径、执行权限与兼容版本，再检查设备。"
            }
            Some(DeviceState::Ready) => {
                "未发现受支持的 Harness。请在指定用户环境安装或确认 Codex / AGY 后重新检查。"
            }
            _ => "连接状态尚未确认。请核对目标地址、用户名、SSH 已知主机与程序路径，再重新检查。",
        }
    };
    let detail = details
        .map(|d| d.message.as_str())
        .or(summary)
        .map(safe_diagnostic);
    let exit = details
        .and_then(|d| d.exit_code)
        .map(|code| format!("（退出码 {code}）"))
        .unwrap_or_default();
    Some(match detail.filter(|d| !d.is_empty()) {
        Some(detail) => format!("{advice}\n{detail}{exit}"),
        None => advice.into(),
    })
}
fn describe_probe_details(ui: &mut Ui<'_>, p: &ProbeCandidateResult) {
    if let Some(diagnostic) = probe_diagnostic(p) {
        show_diagnostic(ui, &diagnostic);
    }
}

fn prepare(
    c: DiscoveryCandidate,
    managed: Option<ManagedNode>,
    draft: Option<ManagedNode>,
    draft_epoch: Option<u64>,
    explicit: Option<ProbeCandidateResult>,
) -> InstallPlan {
    let mut item = InstallPlan {
        candidate: c,
        managed,
        draft,
        draft_epoch,
        invalidated: false,
        submitted: false,
        probe: None,
        source: None,
        note: String::new(),
        finished: false,
        installed: false,
    };
    let result = (|| {
        let probe = match explicit {
            Some(p) if same_target(&p.candidate, &item.candidate) => p,
            _ => inspect_plan(&item.candidate, item.managed.as_ref(), item.draft.as_ref())?,
        };
        if !probe.ok {
            return Err(probe_diagnostic(&probe)
                .unwrap_or_else(|| "设备未通过连接检查；请重新检查连接。".into()));
        }
        let os = probe.os.clone().ok_or("无法确认目标系统")?;
        let arch = probe.arch.clone().ok_or("无法确认目标架构")?;
        let source =
            commands::install_source(os, arch)?.ok_or("没有匹配的安装包，请检查发布仓库")?;
        item.note = format!(
            "{} · {source} · {}",
            describe_probe(&probe),
            probe.acct_bin_hint.as_deref().unwrap_or("默认安装路径")
        );
        item.probe = Some(probe);
        item.source = Some(source);
        Ok::<(), String>(())
    })();
    if let Err(error) = result {
        item.note = error;
    }
    item
}

fn install(mut plan: InstallPlan) -> (InstallPlan, Option<ProbeCandidateResult>) {
    let result = (|| {
        let expected = plan.probe.as_ref().ok_or("请先检查目标")?;
        let latest = inspect_plan(&plan.candidate, plan.managed.as_ref(), plan.draft.as_ref())?;
        if !latest.ok {
            return Err(
                probe_diagnostic(&latest).unwrap_or_else(|| "设备复查失败，请重新检查。".into())
            );
        }
        let source = commands::install_source(
            latest.os.clone().ok_or("无法确认系统")?,
            latest.arch.clone().ok_or("无法确认架构")?,
        )?;
        if !same_probe(expected, &latest) || source != plan.source {
            return Err("设备、程序路径或安装来源变化，请重新检查。".into());
        }
        if let Some(node) = &plan.managed {
            check_node(node)?;
        }
        let installed = commands::install_remote_acct(InstallAcctRequest {
            candidate: plan.candidate.clone(),
            os: latest.os,
            arch: latest.arch,
            repo: None,
            tag: None,
        })
        .map_err(|e| format!("{}（{}）", e.message, e.code))?;
        let probe = installed.probe;
        if !same_target(&plan.candidate, &probe.candidate)
            || !probe.ok
            || !probe.acct_available
            || !probe
                .connectivity
                .as_ref()
                .is_some_and(|c| c.state == DeviceState::Ready)
            || (expected.os.as_deref() == Some("wsl-windows"))
                != (probe.os.as_deref() == Some("wsl-windows"))
        {
            let diagnostic =
                probe_diagnostic(&probe).unwrap_or_else(|| "目标或程序路径与原检查不一致。".into());
            return Err(format!(
                "安装程序已返回，但未确认目标；请重新检查。\n{diagnostic}"
            ));
        }
        if let Some(node) = &plan.managed {
            let mut next = node.clone();
            next.acct_bin = Some(installed.installed_path.clone());
            let saved = check_node(node).and_then(|_| commands::upsert_node(next));
            if !saved.is_ok_and(|v| {
                v.rejected_probe.is_none()
                    && v.nodes.iter().any(|n| {
                        n.id == node.id && n.acct_bin.as_deref() == Some(&installed.installed_path)
                    })
            }) {
                return Err("acct 已部署，但未确认设备切换到新路径，请核对设备配置。".into());
            }
        }
        plan.note = format!(
            "已安装并复查：{} · {}",
            installed.version.as_deref().unwrap_or("版本未读取"),
            installed.installed_path
        );
        Ok::<_, String>(probe)
    })();
    plan.finished = true;
    match result {
        Ok(p) => {
            plan.installed = true;
            (plan, Some(p))
        }
        Err(e) => {
            plan.note = e;
            (plan, None)
        }
    }
}
fn node_state(model: &Model, node: &ManagedNode) -> &'static str {
    if !node.enabled {
        return "已停用";
    }
    match model
        .snapshot(&node.id)
        .filter(|s| s.node == *node)
        .map(|s| s.connectivity.state)
    {
        Some(DeviceState::Ready) => "已连接",
        Some(DeviceState::MissingAcct) => "缺少 acct",
        Some(DeviceState::AcctError) => "acct 异常",
        Some(DeviceState::Unreachable) => "无法连接",
        None => "状态未知",
    }
}
impl Nodes {
    pub(super) fn update(&mut self, model: &mut Model) {
        let result = self.task.poll(model);
        let result = if self.scan.current.is_some() && !self.task.active() {
            let received = match result {
                Some(ResultRow::ScanBatch(response)) => response,
                _ => Err(self
                    .task
                    .message
                    .clone()
                    .unwrap_or_else(|| "这一批未返回结果。".into())),
            };
            for probe in self.scan.finish(received) {
                self.probes.insert(probe.candidate.id.clone(), probe);
            }
            None
        } else {
            result
        };
        if let Some(result) = result {
            match result {
                ResultRow::Nodes(nodes) => {
                    replace_nodes(model, nodes);
                    self.retire_editor();
                    self.remove = None;
                    self.page = NodesPage::Managed;
                    model.refresh();
                    self.task.message = Some("设备列表已更新。".into());
                    model.report("设备列表已更新。");
                }
                ResultRow::Saved(saved, draft) => {
                    let saved = *saved;
                    if let Some(probe) = saved.rejected_probe {
                        self.task.message =
                            Some(format!("设备尚未保存：{}", describe_probe(&probe)));
                        self.rejected = Some((probe, draft));
                    } else {
                        replace_nodes(model, saved.nodes);
                        self.focused_node = Some(draft.id);
                        self.retire_editor();
                        self.page = NodesPage::Managed;
                        model.refresh();
                        self.task.message = Some("设备设置已保存。".into());
                        model.report("设备设置已保存。");
                    }
                }
                ResultRow::Found(found) => {
                    if found.iter().map(|c| &c.id).collect::<BTreeSet<_>>().len() != found.len() {
                        self.task.message = Some("候选设备标识重复，请检查连接配置。".into());
                    } else {
                        self.discovered = found;
                        self.probes.clear();
                        self.selected.clear();
                        self.scan.begin(self.discovered.clone());
                        self.task.message = Some(format!(
                            "发现 {} 个候选，分批检查连接。",
                            self.discovered.len()
                        ));
                    }
                }
                ResultRow::ScanBatch(_) => {} // Scan replies must be tied to the current batch.
                ResultRow::Probes(probes) => {
                    for p in probes {
                        self.probes.insert(p.candidate.id.clone(), p);
                    }
                    self.task.message = Some("连接检查已返回。".into());
                }
                ResultRow::Plans(plans) => {
                    self.plans = plans;
                    self.reconcile_draft_plans();
                }
                ResultRow::Installed {
                    plans,
                    probes,
                    nodes,
                } => {
                    let confirmed = plans.iter().filter(|p| p.installed).count();
                    let total = plans.len();
                    model.report(format!(
                        "acct 安装：确认完成 {confirmed}/{total} 台；其余请查看逐项结果。"
                    ));
                    self.plans = plans;
                    self.reconcile_draft_plans();
                    for p in probes {
                        // A returned installation path is attached only to the exact confirmed draft.
                        let matches_draft = self
                            .editor
                            .as_ref()
                            .and_then(|editor| editor.draft().ok())
                            .is_some_and(|draft| {
                                self.plans.iter().any(|plan| {
                                    plan.installed
                                        && !plan.invalidated
                                        && plan.draft_epoch == Some(self.draft_epoch)
                                        && same_target(&plan.candidate, &p.candidate)
                                        && plan.draft.as_ref() == Some(&draft)
                                })
                            });
                        if matches_draft {
                            if let (Some(editor), Some(path)) = (&mut self.editor, &p.acct_bin_hint)
                            {
                                editor.path = path.clone();
                                let fresh = editor.draft().ok();
                                self.advance_draft_epoch();
                                self.rejected = fresh.map(|draft| (p.clone(), draft));
                            }
                        }
                        self.probes.insert(p.candidate.id.clone(), p);
                    }
                    if let Some(nodes) = nodes {
                        replace_nodes(model, nodes);
                    } else {
                        self.task.message =
                            Some("安装结果已返回，但设备列表刷新失败；请刷新后核对配置。".into());
                    }
                    model.refresh();
                }
            }
        }
        if !self.task.active() && !self.scan.paused && !blocked(model, None) {
            if let Some(batch) = self.scan.pending.front().cloned() {
                let work = batch.clone();
                self.task.start(model, None, "检查一批候选设备", move || {
                    Ok(ResultRow::ScanBatch(commands::probe_nodes(work)))
                });
                if self.task.active() {
                    self.scan.pending.pop_front();
                    self.scan.current = Some(batch);
                }
            }
        }
    }

    fn current_draft(&self) -> Option<ManagedNode> {
        self.editor.as_ref().and_then(|editor| editor.draft().ok())
    }

    fn reconcile_draft_plans(&mut self) {
        let current = self.current_draft();
        for plan in &mut self.plans {
            if !plan.matches_draft(current.as_ref(), self.draft_epoch) {
                plan.invalidated = true;
            }
        }
    }

    fn advance_draft_epoch(&mut self) {
        self.draft_epoch = self.draft_epoch.wrapping_add(1);
        self.rejected = None;
        self.reconcile_draft_plans();
    }

    fn retire_editor(&mut self) {
        self.editor = None;
        // A new editor (including one with identical values) cannot revive
        // a prior plan that belonged to the retired confirmation.
        self.advance_draft_epoch();
    }

    fn open_editor(&mut self, editor: Editor) {
        if self.page != NodesPage::Editor {
            self.editor_return = self.page;
        }
        self.editor = Some(editor);
        self.editor_epoch = self.editor_epoch.wrapping_add(1);
        self.advance_draft_epoch();
        self.remove = None;
        self.page = NodesPage::Editor;
    }

    fn close_editor(&mut self) {
        self.retire_editor();
        self.page = self.editor_return;
    }

    fn select_page(&mut self, page: NodesPage) {
        self.remove = None;
        self.page = page;
    }

    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        self.reconcile_draft_plans();
        // Only this bounded page scrolls its panes. Editing and discovery are
        // not appended after every managed node's details.
        if !model
            .nodes
            .iter()
            .any(|n| self.focused_node.as_ref() == Some(&n.id))
        {
            self.focused_node = model.nodes.first().map(|n| n.id.clone());
        }
        if self.page == NodesPage::Editor && self.editor.is_none() {
            self.page = NodesPage::Managed;
        }
        if self.page == NodesPage::Install
            && (self.batch_plan || (self.plans.is_empty() && !self.task.active()))
        {
            self.page = self.plan_return;
        }
        let busy = self.task.active() || self.scan.running() || blocked(model, None);
        let editing = self.editor.is_some();
        ui.column().fill().gap(10).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.heading("纳管设备");
                ui.spacer();
                if self.page == NodesPage::Editor {
                    let adding = self.editor.as_ref().is_some_and(|e| e.original.is_none());
                    if button(
                        ui,
                        if adding {
                            "取消添加设备"
                        } else {
                            "取消编辑"
                        },
                        self.task.active(),
                    ) {
                        self.close_editor();
                    }
                } else if self.page == NodesPage::Install && editing {
                    if button(ui, "返回编辑", self.task.active()) {
                        self.page = NodesPage::Editor;
                    }
                } else if ui
                    .button("添加设备")
                    .small()
                    .primary()
                    .disabled(busy || editing)
                    .clicked()
                {
                    self.open_editor(Editor::new(None));
                }
            });
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                let editing = self.editor.is_some();
                for (page, label) in [
                    (NodesPage::Managed, "设备列表"),
                    (NodesPage::Discovery, "发现设备"),
                ] {
                    let mut control = ui.button(label).small().disabled(editing);
                    control = if self.page == page {
                        control.primary()
                    } else {
                        control.ghost()
                    };
                    if control.clicked() {
                        self.select_page(page);
                    }
                }
                if !self.batch_plan && (self.page == NodesPage::Install || !self.plans.is_empty()) {
                    let mut control = ui.button("安装确认与结果").small();
                    control = if self.page == NodesPage::Install {
                        control.primary()
                    } else {
                        control.ghost()
                    };
                    if control.clicked() && !self.plans.is_empty() {
                        self.page = NodesPage::Install;
                    }
                }
                if self.scan.running() {
                    ui.text("正在检查候选…").muted().text_sm();
                } else if self.scan.paused && !self.scan.pending.is_empty() {
                    ui.text("扫描已暂停").muted().text_sm();
                } else if self.task.active() {
                    ui.text(&self.task.description).muted().text_sm().truncate();
                }
            });
            ui.separator();
            match self.page {
                NodesPage::Managed => ui.key("managed-devices-pane", |ui| {
                    self.render_managed(ui, model, busy)
                }),
                NodesPage::Discovery => ui.key("discovery-pane", |ui| {
                    ui.column().fill().gap(9).children(|ui| {
                        self.render_discovery(ui, model, busy);
                    });
                }),
                NodesPage::Editor => ui.key(("device-editor-pane", self.editor_epoch), |ui| {
                    self.render_editor(ui, model);
                }),
                NodesPage::Install => ui.key("device-install-pane", |ui| {
                    ui.column().fill().gap(8).children(|ui| {
                        self.render_plans(ui, model);
                    });
                }),
            }
        });
    }

    fn render_managed(&mut self, ui: &mut Ui<'_>, model: &mut Model, busy: bool) {
        if model.nodes.is_empty() {
            ui.text("还没有纳管设备。").font_medium();
            ui.text("添加本机或 SSH / WSL 设备，也可以从“发现设备”扫描候选。")
                .muted()
                .w_fill();
            self.task.status(ui);
            return;
        }
        // A compact viewport stacks the two panes without putting the detail
        // below the entire device list.
        if ui.available_width() >= 620. {
            ui.row().fill().gap(14).children(|ui| {
                ui.column().w(208).h_fill().gap(4).children(|ui| {
                    self.render_roster(ui, model, busy, true);
                });
                ui.column().fill().gap(4).children(|ui| {
                    self.render_selected(ui, model, busy);
                });
            });
        } else {
            ui.column().fill().gap(8).children(|ui| {
                self.render_roster(ui, model, busy, false);
                ui.separator();
                self.render_selected(ui, model, busy);
            });
        }
    }

    fn render_roster(&mut self, ui: &mut Ui<'_>, model: &Model, busy: bool, wide: bool) {
        ui.text(format!("{} 台设备", model.nodes.len()))
            .font_medium();
        let grouped = model.nodes.iter().fold(
            BTreeMap::<&str, Vec<&ManagedNode>>::new(),
            |mut groups, node| {
                groups
                    .entry(
                        node.group
                            .as_deref()
                            .filter(|g| !g.is_empty())
                            .unwrap_or("未分组"),
                    )
                    .or_default()
                    .push(node);
                groups
            },
        );
        let list = ui.scroll().w_fill().gap(4).pr(5);
        let list = if wide { list.h_fill() } else { list.h(124) };
        list.children(|ui| {
            for (group, nodes) in grouped {
                ui.sidebar_label(group);
                for node in nodes {
                    ui.key(("managed-roster", &node.id), |ui| {
                        let state = node_state(model, node);
                        if ui
                            .sidebar_item(&mut self.focused_node, Some(node.id.clone()), &node.name)
                            .icon(match &node.target {
                                NodeTarget::Local => cpui::IconName::Monitor,
                                NodeTarget::Ssh { .. } => cpui::IconName::Server,
                                NodeTarget::Wsl { .. } => cpui::IconName::Terminal,
                            })
                            .badge(state)
                            .tooltip(format!(
                                "{} · {} · {state}",
                                node.name,
                                node.target.endpoint()
                            ))
                            .disabled(busy && self.remove.is_some())
                            .changed()
                        {
                            self.remove = None;
                        }
                    });
                }
            }
        });
    }

    fn render_selected(&mut self, ui: &mut Ui<'_>, model: &mut Model, busy: bool) {
        let Some(node) = model
            .nodes
            .iter()
            .find(|n| self.focused_node.as_ref() == Some(&n.id))
            .cloned()
        else {
            return;
        };
        // The selected device, its actions and the current state stay above
        // the independent details pane. No action is placed behind unrelated nodes.
        ui.row().w_fill().items_center().gap(7).children(|ui| {
            ui.heading(&node.name).truncate().tooltip(&node.name);
            if node_state(model, &node) == "已连接" {
                ui.badge("已连接").success();
            } else {
                ui.badge(node_state(model, &node));
            }
        });
        ui.text(node.target.endpoint())
            .muted()
            .w_fill()
            .selectable();
        ui.row().w_fill().items_center().gap(6).children(|ui| {
            if button(
                ui,
                "检查",
                self.task.active()
                    || blocked(model, Some(&node.id))
                    || !node.enabled
                    || self.scan.running(),
            ) {
                let n = node.clone();
                self.task.start(model, Some(&node.id), "检查连接", move || {
                    Ok(ResultRow::Probes(vec![inspect(&candidate(&n), Some(&n))?]))
                });
            }
            if button(ui, "编辑", busy) {
                self.open_editor(Editor::new(Some(node.clone())));
            }
            if button(ui, "移除", busy) {
                self.remove = Some(node.clone());
            }
        });
        ui.scroll().fill().gap(8).children(|ui| {
            if let Some(node) = self.remove.clone() {
                ui.text(format!(
                    "确认从纳管列表移除 {}（{}）？不会删除设备上的账号或文件。",
                    node.name,
                    node.target.endpoint()
                ))
                .w_fill();
                if ui.button("确认移除").danger().disabled(busy).clicked() {
                    self.task.start(model, None, "移除设备", move || {
                        check_node(&node)?;
                        Ok(ResultRow::Nodes(commands::delete_node(node.id)?))
                    });
                }
                if button(ui, "取消移除", self.task.active()) {
                    self.remove = None;
                }
                ui.separator();
            }
            ui.text(format!(
                "连接方式：{}",
                match node.target {
                    NodeTarget::Local => "本机",
                    NodeTarget::Ssh { .. } => "SSH",
                    NodeTarget::Wsl { .. } => "WSL",
                }
            ))
            .text_sm()
            .muted()
            .w_fill();
            ui.text(format!(
                "分组：{}",
                node.group.as_deref().unwrap_or("未分组")
            ))
            .text_sm()
            .muted()
            .w_fill();
            ui.text(format!(
                "acct 路径：{}",
                node.acct_bin.as_deref().unwrap_or("自动查找")
            ))
            .text_sm()
            .muted()
            .w_fill()
            .selectable();
            if let Some(probe) = self
                .probes
                .get(&node.id)
                .filter(|p| p.candidate.target == node.target)
                .cloned()
            {
                ui.separator();
                ui.text(describe_probe(&probe)).font_medium().w_fill();
                describe_probe_details(ui, &probe);
                if probe.ok && button(ui, "检查安装或更新包", busy) {
                    self.make_plan(model, probe, Some(node.clone()), None);
                }
            } else {
                ui.text("尚无本次连接检查结果。点击“检查”核对连接、系统及 acct 安装状态。")
                    .muted()
                    .w_fill();
            }
            self.task.status(ui);
        });
    }

    fn render_discovery(&mut self, ui: &mut Ui<'_>, model: &mut Model, busy: bool) {
        ui.text("从本机、SSH 配置或 WSL 查找设备；连接检查通过且发现 Codex 或 AGY 后才可纳管。")
            .muted()
            .w_fill();
        if button(ui, "扫描候选设备", busy) {
            self.task.start(model, None, "扫描设备", || {
                Ok(ResultRow::Found(commands::discover_nodes()?))
            });
        }
        if self.scan.running() || self.scan.paused && !self.scan.pending.is_empty() {
            ui.text(format!(
                "检查结果 {}/{} · 待检查 {} 批",
                self.discovered
                    .iter()
                    .filter(|c| self.probes.contains_key(&c.id))
                    .count(),
                self.discovered.len(),
                self.scan.pending.len()
            ))
            .muted();
            if self.scan.running() && button(ui, "停止扫描（正在检查的批次不采用）", false)
            {
                self.scan.pause();
            }
            if self.scan.paused
                && button(ui, "继续扫描", self.task.active() || blocked(model, None))
            {
                self.scan.paused = false;
            }
        }
        if !self.discovered.is_empty() {
            let choices: Vec<_> = self
                .discovered
                .iter()
                .filter(|c| self.selected.contains(&c.id))
                .cloned()
                .collect();
            ui.row().gap(6).children(|ui| {
                if button(
                    ui,
                    format!("检查已选 {} 台", choices.len()).as_str(),
                    busy || choices.is_empty(),
                ) {
                    self.scan.begin(choices);
                }
                if button(ui, "检查全部候选", busy) {
                    self.scan.begin(self.discovered.clone());
                }
            });
        }
        let mut to_import = Vec::new();
        ui.scroll().fill().gap(9).children(|ui| {
            for (index, (batch, error)) in self.scan.failed.clone().into_iter().enumerate() {
                ui.key(("failed-batch", index), |ui| {
                    ui.text(format!("{} 台设备检查不完整：{error}", batch.len()))
                        .muted()
                        .w_fill();
                    if button(ui, "重试这一批", busy) {
                        // Keep the other failed batches; retry only the named one.
                        self.scan
                            .failed
                            .retain(|(candidates, _)| candidates != &batch);
                        self.scan.pending.push_back(batch);
                        self.scan.paused = false;
                    }
                });
            }
            for c in self.discovered.clone() {
                let p = self
                    .probes
                    .get(&c.id)
                    .filter(|p| same_target(&c, &p.candidate))
                    .cloned();
                let managed = model
                    .nodes
                    .iter()
                    .find(|n| n.target == c.target && n.os_hint.as_deref() != Some("wsl-windows"))
                    .cloned();
                let mut chosen = self.selected.contains(&c.id);
                ui.key(("discover", &c.id), |ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        if ui.checkbox(&mut chosen, &c.name).disabled(busy).changed() {
                            if chosen {
                                self.selected.insert(c.id.clone());
                            } else {
                                self.selected.remove(&c.id);
                            }
                        }
                        ui.text(c.target.endpoint()).text_sm().muted().w_fill();
                        ui.row().w_fill().gap(6).children(|ui| {
                            if button(ui, "编辑候选", busy) {
                                self.open_editor(
                                    managed
                                        .clone()
                                        .map(|n| Editor::new(Some(n)))
                                        .unwrap_or_else(|| Editor::from_discovery(&c, false)),
                                );
                            }
                            if matches!(c.target, NodeTarget::Ssh { .. })
                                && p.as_ref()
                                    .and_then(|p| p.os.as_deref())
                                    .is_none_or(|os| os == "wsl")
                                && button(ui, "经 WSL 连接同机 Windows", busy)
                            {
                                self.open_editor(Editor::from_discovery(&c, true));
                            }
                        });
                    });
                    if let Some(p) = &p {
                        ui.text(format!(
                            "{}{}",
                            if managed.is_some() {
                                "已纳管 · "
                            } else {
                                ""
                            },
                            describe_probe(p)
                        ))
                        .muted()
                        .w_fill();
                        describe_probe_details(ui, p);
                        if p.ok
                            && p.os.is_some()
                            && p.arch.is_some()
                            && button(ui, "检查安装包", busy)
                        {
                            self.make_plan(model, p.clone(), managed.clone(), None);
                        }
                        if !importable(p) && button(ui, "重新检查此设备", busy) {
                            self.scan.pending.push_back(vec![c.clone()]);
                            self.scan.paused = false;
                        }
                        if chosen && managed.is_none() && importable(p) {
                            to_import.push(p.clone());
                        }
                    } else {
                        ui.text("尚未检查").muted();
                    }
                    ui.separator();
                });
            }
            if self.discovered.is_empty() {
                ui.text("尚无候选设备。点击扫描读取本机、SSH 配置与 WSL。")
                    .muted()
                    .w_fill();
            }
            self.task.status(ui);
        });
        if button(
            ui,
            &format!("添加已确认的 {} 台", to_import.len()),
            busy || to_import.is_empty(),
        ) {
            self.task.start(model, None, "复核并添加设备", move || {
                Ok(ResultRow::Nodes(commands::import_discovered_nodes(
                    to_import,
                )?))
            });
        }
    }

    fn render_editor(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        let busy = self.task.active() || blocked(model, None);
        if self.editor.is_none() {
            return;
        }
        let mut install_request = None;
        ui.column().fill().gap(8).children(|ui| {
            ui.scroll().fill().gap(8).pr(5).children(|ui| {
                let prior_editor = self.editor.clone();
                if let Some(editor) = self.editor.as_mut() {
                    ui.column()
                        .w_fill()
                        .gap(6)
                        .p(10)
                        .bg_surface()
                        .children(|ui| {
                            ui.heading(if editor.original.is_some() {
                                "编辑设备"
                            } else {
                                "新增设备"
                            });
                            let wide = ui.available_width() >= 580.;
                            let kinds = [
                                ("local".to_owned(), "本机"),
                                ("ssh".into(), "SSH"),
                                ("wsl".into(), "WSL"),
                            ];
                            let connection = |ui: &mut Ui<'_>, editor: &mut Editor| {
                                ui.text("连接方式").muted();
                                ui.select(&mut editor.kind, &kinds)
                                    .aria_label("连接方式")
                                    .disabled(busy);
                            };
                            if wide {
                                ui.row().w_fill().items_start().gap(12).children(|ui| {
                                    ui.column().w_fill().gap(4).children(|ui| {
                                        field(ui, "设备名称", &mut editor.name, busy)
                                    });
                                    ui.column()
                                        .w(150)
                                        .gap(4)
                                        .children(|ui| connection(ui, editor));
                                });
                            } else {
                                field(ui, "设备名称", &mut editor.name, busy);
                                connection(ui, editor);
                            }
                            if editor.kind != "local" {
                                let endpoint_label = if editor.kind == "wsl" {
                                    "WSL 发行版"
                                } else {
                                    "SSH 主机"
                                };
                                if wide {
                                    ui.row().w_fill().items_start().gap(12).children(|ui| {
                                        ui.column().w_fill().gap(4).children(|ui| {
                                            field(ui, endpoint_label, &mut editor.host, busy)
                                        });
                                        ui.column().w(200).gap(4).children(|ui| {
                                            field(ui, "用户名（可选）", &mut editor.user, busy)
                                        });
                                    });
                                } else {
                                    field(ui, endpoint_label, &mut editor.host, busy);
                                    field(ui, "用户名（可选）", &mut editor.user, busy);
                                }
                            }
                            if editor.kind == "ssh" {
                                let os = [
                                    (String::new(), "自动检查"),
                                    ("linux".into(), "Linux"),
                                    ("windows".into(), "Windows（直接 SSH）"),
                                    ("wsl-windows".into(), "经 WSL 管理 Windows"),
                                ];
                                ui.text("目标系统").muted();
                                ui.select(&mut editor.os, &os)
                                    .aria_label("目标系统")
                                    .disabled(busy);
                            }
                            field(ui, "acct 路径（留空自动查找）", &mut editor.path, busy);
                            field(ui, "分组（可选）", &mut editor.group, busy);
                            ui.checkbox(&mut editor.enabled, "启用设备").disabled(busy);

                            ui.text("使用目标系统用户已有的登录环境；这里只保存设备连接配置。")
                                .text_sm()
                                .muted()
                                .w_fill();
                        });
                    if let Err(error) = editor.draft() {
                        if editor.name.trim().is_empty()
                            || (editor.kind != "local" && editor.host.trim().is_empty())
                        {
                            ui.text("填写设备名称和所选连接方式所需的地址后，才能检查并保存。")
                                .muted()
                                .w_fill();
                        } else {
                            ui.text(error).muted().w_fill();
                        }
                    }
                }
                if self.editor != prior_editor {
                    // Even changing a field back later requires fresh review.
                    // The separate render key (editor_epoch) keeps scroll stable.
                    self.advance_draft_epoch();
                }
                if let Some((p, draft)) = self.rejected.clone().filter(|(_, draft)| {
                    self.editor.as_ref().and_then(|e| e.draft().ok()).as_ref() == Some(draft)
                }) {
                    ui.text(describe_probe(&p)).muted();
                    describe_probe_details(ui, &p);
                    if p.ok
                        && p.os.is_some()
                        && p.arch.is_some()
                        && button(ui, "检查此设备安装包", busy)
                    {
                        install_request = Some((p, draft));
                    }
                }

                self.task.status(ui);
            });
            let Some(editor) = self.editor.as_ref() else {
                return;
            };
            let draft = editor.draft();
            let original = editor.original.clone();
            ui.separator();
            ui.row()
                .w_fill()
                .gap(8)
                .items_center()
                .justify_end()
                .children(|ui| {
                    if ui
                        .button("检查并保存")
                        .primary()
                        .disabled(busy || draft.is_err())
                        .clicked()
                    {
                        if let Ok(node) = draft {
                            self.task.start(model, None, "检查并保存设备", move || {
                                if let Some(old) = original {
                                    check_node(&old)?;
                                } else if commands::list_nodes()?
                                    .iter()
                                    .any(|existing| existing.id == node.id)
                                {
                                    return Err("设备标识已经被纳管，请编辑现有设备。".into());
                                }
                                Ok(ResultRow::Saved(
                                    Box::new(commands::upsert_node(node.clone())?),
                                    node,
                                ))
                            });
                        }
                    }
                    if button(ui, "取消", self.task.active()) {
                        self.close_editor();
                    }
                });
        });
        if let Some((probe, draft)) = install_request {
            self.make_plan(model, probe, None, Some(draft));
        }
    }
    fn make_plan(
        &mut self,
        model: &Model,
        probe: ProbeCandidateResult,
        managed: Option<ManagedNode>,
        draft: Option<ManagedNode>,
    ) {
        let draft_epoch = if let Some(draft) = &draft {
            if self.current_draft().as_ref() != Some(draft) {
                self.task.message =
                    Some("设备草稿已变化，未开始检查安装包。请重新核对当前草稿。".into());
                return;
            }
            Some(self.draft_epoch)
        } else {
            None
        };
        let mut history = if self.batch_plan {
            vec![]
        } else {
            self.plans
                .iter()
                .filter(|p| p.finished || p.invalidated || p.submitted)
                .cloned()
                .collect::<Vec<_>>()
        };
        for plan in &mut history {
            plan.invalidated = true;
        }
        self.batch_plan = false;
        self.plans = history.clone();
        self.plan_return = self.page;
        self.page = NodesPage::Install;
        self.task.start(model, None, "核对安装来源", move || {
            let target = managed
                .as_ref()
                .or(draft.as_ref())
                .map(candidate)
                .unwrap_or_else(|| probe.candidate.clone());
            let explicit = same_target(&target, &probe.candidate).then_some(probe);
            history.push(prepare(target, managed, draft, draft_epoch, explicit));
            Ok(ResultRow::Plans(history))
        });
    }
    pub(super) fn render_batch(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.heading("批量更新 acct");
        ui.text("先核对连接、系统、架构及安装来源，确认后逐台更新。请先结束设备上的任务。")
            .muted()
            .w_fill();
        let busy = self.task.active() || blocked(model, None);
        ui.scroll().w_fill().h(160).gap(4).children(|ui| {
            for node in model.nodes.iter().filter(|n| n.enabled) {
                let mut chosen = self.batch.contains(&node.id);
                ui.key(("batch", &node.id), |ui| {
                    if ui
                        .checkbox(
                            &mut chosen,
                            format!("{} · {}", node.name, node.target.endpoint()),
                        )
                        .disabled(busy)
                        .changed()
                    {
                        if chosen {
                            self.batch.insert(node.id.clone());
                        } else {
                            self.batch.remove(&node.id);
                        }
                    }
                });
            }
        });
        let targets: Vec<_> = model
            .nodes
            .iter()
            .filter(|n| n.enabled && self.batch.contains(&n.id))
            .cloned()
            .collect();
        if button(
            ui,
            &format!("检查所选 {} 台", targets.len()),
            busy || targets.is_empty(),
        ) {
            self.batch_plan = true;
            self.plans.clear();
            self.task.start(model, None, "逐台检查", move || {
                Ok(ResultRow::Plans(
                    targets
                        .into_iter()
                        .map(|node| prepare(candidate(&node), Some(node), None, None, None))
                        .collect(),
                ))
            });
        }
        if self.batch_plan {
            self.render_plans(ui, model);
        } else {
            self.task.status(ui);
        }
    }
    fn render_plans(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        self.reconcile_draft_plans();
        if self.plans.is_empty() {
            self.task.status(ui);
            return;
        }
        let busy = self.task.active() || blocked(model, None);
        let count = self.plans.iter().filter(|p| p.prepared()).count();
        let retry_count = self.plans.iter().filter(|p| p.retryable()).count();
        let body = if self.batch_plan {
            ui.column().w_fill().gap(8)
        } else {
            ui.column().fill().gap(8)
        };
        body.children(|ui| {
            ui.separator();
            ui.heading("安装确认与结果");
            ui.text("只处理通过检查的设备，替换用户目录中的 acct；纳管设备将改用已复查的新路径。").muted().w_fill();
            let batch_height = (ui.window_size().1 - 180.).clamp(130.,260.);
            let results = ui.scroll().w_fill().gap(8).pr(5);
            let results = if self.batch_plan { results.h(batch_height) } else { results.h_fill() };
            results.children(|ui| {
                for item in &self.plans {
                    ui.text(format!("{} · {}",item.candidate.name,item.candidate.target.endpoint())).w_fill();
                    if item.installed || (!item.finished && item.probe.is_some() && item.source.is_some()) {
                        ui.text(&item.note).muted().w_fill();
                    } else {
                        show_diagnostic(ui, &item.note);
                    }
                    if item.submitted && !item.finished {
                        ui.text(if self.task.active() {
                            "已提交安装，正在等待结果。离开此页不会取消已提交的操作。"
                        } else {
                            "原安装结果未确认。请先检查设备状态，再重新选择并检查当前设备；不会重复提交原操作。"
                        }).muted().w_fill();
                    } else if item.invalidated && !item.installed {
                        ui.text("旧检查已失效，仅供回看。请重新核对当前设备并检查安装包，不能确认或重试旧计划。").muted().w_fill();
                    }
                    ui.separator();
                }
                self.task.status(ui);
            });
            ui.separator();
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                if ui.button(format!("确认安装或更新 {count} 台")).primary()
                    .disabled(busy || count == 0).clicked() {
                    // Check again at the dispatch boundary. The worker owns
                    // its captured plans; UI changes never redirect that work.
                    self.reconcile_draft_plans();
                    if self.plans.iter().any(InstallPlan::prepared) {
                        let mut plans = self.plans.clone();
                        self.task.start(model, None, "逐台安装并复查", move || {
                            let mut probes = Vec::new();
                            for plan in &mut plans {
                                if plan.prepared() {
                                    let (result, probe) = install(plan.clone());
                                    *plan = result;
                                    if let Some(p) = probe { probes.push(p); }
                                }
                            }
                            Ok(ResultRow::Installed { plans, probes, nodes: commands::list_nodes().ok() })
                        });
                        if self.task.active() {
                            for plan in &mut self.plans {
                                if plan.prepared() { plan.submitted = true; }
                            }
                        }
                    }
                }
                if button(ui, "重新检查未确认项", busy || count != 0 || retry_count == 0) {
                    self.reconcile_draft_plans();
                    let current = self.current_draft();
                    let epoch = self.draft_epoch;
                    let mut retained = Vec::new();
                    let mut entries = Vec::new();
                    for p in &self.plans {
                        if p.retryable() && p.matches_draft(current.as_ref(), epoch) {
                            // For draft plans, read the current exact draft
                            // instead of resurrecting the retained old target.
                            let draft = p.draft.as_ref().and(current.clone());
                            let candidate = draft.as_ref().map(candidate).unwrap_or_else(|| p.candidate.clone());
                            entries.push((candidate,p.managed.clone(),draft,p.draft_epoch));
                        } else {
                            retained.push(p.clone());
                        }
                    }
                    if !entries.is_empty() {
                        self.task.start(model, None, "重新检查", move || {
                            retained.extend(entries.into_iter().map(|(c,n,draft,epoch)| prepare(c,n,draft,epoch,None)));
                            Ok(ResultRow::Plans(retained))
                        });
                    }
                }
                ui.spacer();
                if button(ui, "关闭安装面板", self.task.active()) {
                    self.plans.clear();
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_list_and_editor_are_separate_bounded_and_cancellable() {
        use cpui_test::{Harness, Role, Setup};
        struct Fixture {
            view: Nodes,
            model: Model,
        }
        impl cpui::App for Fixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.view.render(ui, &mut self.model);
            }
        }
        fn capture(h: &Harness<Fixture>, label: &str) {
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir).join(format!("{label}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
        }
        for (width, height) in [(650., 450.), (950., 630.), (530., 390.)] {
            let mut model = Model::new(true);
            // The fixture exercises *only* local navigation. No update loop or
            // task-start button is invoked; synthetic endpoints are never used.
            model.demo = false;
            model.nodes.clear();
            model.snapshots.clear();
            for i in 0..18 {
                let mut node = ManagedNode::new(
                    format!("fixture-{i}"),
                    format!("合成设备 {i:02}"),
                    NodeTarget::Ssh {
                        host: format!("fixture-{i}.invalid"),
                        user: None,
                    },
                );
                node.group = Some(if i < 9 { "Group A" } else { "Group B" }.into());
                node.enabled = i != 17;
                model.nodes.push(node);
            }
            let mut h = Harness::with(
                Setup::new().size(width, height),
                Fixture {
                    view: Nodes::default(),
                    model,
                },
            );
            let visible = |r: cpui::Rect| {
                r.x >= -1.
                    && r.y >= -1.
                    && r.x + r.w <= width + 1.
                    && r.y + r.h <= height + 1.
                    && r.w > 0.
                    && r.h > 0.
            };
            assert!(h.find(Role::Button, "检查并保存").is_none());
            assert!(visible(h.get(Role::Button, "添加设备").rect()));
            assert!(visible(h.get(Role::Button, "编辑").rect()));
            let first = h.get(Role::Link, "合成设备 00").rect();
            assert!(visible(first), "first device: {first:?}");
            // Only the roster is moved, while the selected device's edit
            // controls and page toolbar remain fixed.
            let edit_y = h.get(Role::Button, "编辑").rect().y;
            h.scroll_at((first.x + 10., first.y + 10.), 0., 10_000.);
            h.frame();
            let last = h.get(Role::Link, "合成设备 17").rect();
            assert!(visible(last), "last device: {last:?} at {width}x{height}");
            assert_eq!(h.get(Role::Button, "编辑").rect().y, edit_y);
            h.click(Role::Link, "合成设备 17");
            assert_eq!(h.app.view.focused_node.as_deref(), Some("fixture-17"));
            assert!(h.get(Role::Button, "检查").node.is_disabled());
            capture(&h, &format!("nodes-scroll-last-{width}x{height}"));
            h.click(Role::Button, "添加设备");
            assert!(h.app.view.editor.is_some());
            assert!(visible(h.get(Role::Button, "取消添加设备").rect()));
            assert!(
                visible(h.get(Role::TextInput, "设备名称").rect()),
                "new form opened at an old list scroll offset"
            );
            assert!(visible(h.get(Role::Button, "检查并保存").rect()));
            assert!(visible(h.get(Role::Button, "取消").rect()));
            capture(&h, &format!("nodes-add-{width}x{height}"));
            h.click(Role::Button, "取消添加设备");
            assert!(h.app.view.editor.is_none());
            assert!(h.find(Role::Button, "检查并保存").is_none());
            h.click(Role::Button, "编辑");
            assert_eq!(h.app.view.editor.as_ref().unwrap().id, "fixture-17");
            assert!(h.app.view.editor.as_ref().unwrap().original.is_some());
            h.click(Role::Button, "取消编辑");
            assert!(h.app.view.editor.is_none());
            h.click(Role::Button, "发现设备");
            assert_eq!(h.app.view.page, NodesPage::Discovery);
            assert!(visible(h.get(Role::Button, "扫描候选设备").rect()));
            assert!(h.find(Role::Link, "合成设备 00").is_none());
            h.app.view.discovered = (0..18)
                .map(|i| DiscoveryCandidate {
                    id: format!("candidate-{i}"),
                    name: format!("候选 {i:02}"),
                    target: NodeTarget::Ssh {
                        host: format!("candidate-{i}.invalid"),
                        user: None,
                    },
                })
                .collect();
            h.frame();
            assert!(visible(h.get(Role::Button, "检查全部候选").rect()));
            assert!(visible(h.get(Role::Button, "添加已确认的 0 台").rect()));
            capture(&h, &format!("nodes-discovery-{width}x{height}"));
            h.click(Role::Button, "设备列表");
            assert_eq!(h.app.view.focused_node.as_deref(), Some("fixture-17"));
        }
    }

    fn synthetic_plan(node: ManagedNode, draft_epoch: Option<u64>) -> InstallPlan {
        let candidate = candidate(&node);
        InstallPlan {
            candidate: candidate.clone(),
            managed: draft_epoch.is_none().then_some(node.clone()),
            draft: draft_epoch.is_some().then_some(node),
            draft_epoch,
            invalidated: false,
            submitted: false,
            probe: Some(ProbeCandidateResult {
                candidate,
                ok: true,
                os: Some("linux".into()),
                arch: Some("x86_64".into()),
                acct_available: false,
                acct_version: None,
                acct_bin_hint: Some("/synthetic/acct".into()),
                harnesses: vec!["codex".into()],
                error: None,
                connectivity: None,
            }),
            source: Some("synthetic unsigned install source".into()),
            note: "合成检查回执".into(),
            finished: false,
            installed: false,
        }
    }

    #[test]
    fn editing_or_retiring_a_draft_cannot_confirm_or_retry_its_old_install_plan() {
        use cpui_test::{Harness, Role, Setup};
        struct Fixture {
            view: Nodes,
            model: Model,
        }
        impl cpui::App for Fixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.view.render(ui, &mut self.model);
            }
        }
        let mut model = Model::new(true);
        model.demo = false;
        let mut view = Nodes::default();
        let mut editor = Editor::new(None);
        editor.name = "合成草稿".into();
        editor.host = "fixture.invalid".into();
        editor.path = "/synthetic/acct".into();
        view.open_editor(editor);
        let draft = view.current_draft().unwrap();
        let epoch = view.draft_epoch;
        let plan = synthetic_plan(draft.clone(), Some(epoch));
        view.rejected = Some((plan.probe.clone().unwrap(), draft.clone()));
        view.plans.push(plan.clone());
        view.plan_return = NodesPage::Editor;
        view.page = NodesPage::Install;
        let mut h = Harness::with(Setup::new().size(700, 500), Fixture { view, model });
        assert!(!h
            .get(Role::Button, "确认安装或更新 1 台")
            .node
            .is_disabled());
        h.click(Role::Button, "返回编辑");
        // Exercise actual UI typing, not an installation, connection or save.
        h.click(Role::TextInput, "SSH 主机");
        h.type_text("x");
        assert_ne!(h.app.view.draft_epoch, epoch);
        assert!(h.app.view.rejected.is_none());
        assert!(h.app.view.plans[0].invalidated);
        assert!(!h.app.view.plans[0].prepared());
        assert!(!h.app.view.plans[0].retryable());
        // Even restoring the former value cannot revive the retired epoch.
        h.app.view.editor.as_mut().unwrap().host = "fixture.invalid".into();
        h.frame();
        assert_eq!(h.app.view.current_draft().as_ref(), Some(&draft));
        h.click(Role::Button, "安装确认与结果");
        assert!(h
            .get(Role::Button, "确认安装或更新 0 台")
            .node
            .is_disabled());
        assert!(h.get(Role::Button, "重新检查未确认项").node.is_disabled());
        assert!(!h.app.view.task.active());

        // A path change also fences old plan, even for a late read-only reply
        // constructed before the form changed.
        let mut fresh = synthetic_plan(draft.clone(), Some(h.app.view.draft_epoch));
        fresh.finished = true; // failed submitted result, previously retryable
        h.app.view.plans = vec![fresh.clone()];
        h.frame();
        assert!(!h.get(Role::Button, "重新检查未确认项").node.is_disabled());
        h.click(Role::Button, "返回编辑");
        h.app.view.editor.as_mut().unwrap().path = "/synthetic/new-acct".into();
        h.frame();
        assert!(h.app.view.plans[0].invalidated);
        h.click(Role::Button, "安装确认与结果");
        assert!(h.get(Role::Button, "重新检查未确认项").node.is_disabled());

        // Closing the editor retires even a previously successful read-only
        // plan result without deleting it or reviving its old failed sibling.
        h.click(Role::Button, "返回编辑");
        let exact = h.app.view.current_draft().unwrap();
        let epoch = h.app.view.draft_epoch;
        let mut completed = synthetic_plan(exact.clone(), Some(epoch));
        completed.finished = true;
        completed.installed = true;
        let mut submitted = synthetic_plan(exact.clone(), Some(epoch));
        let worker_owned = submitted.clone();
        submitted.submitted = true;
        h.app.view.plans = vec![completed, submitted];
        h.click(Role::Button, "取消添加设备");
        assert!(h.app.view.editor.is_none());
        assert_eq!(h.app.view.plans.len(), 2);
        assert!(h.app.view.plans[0].installed);
        assert!(h.app.view.plans[1].submitted);
        assert!(h
            .app
            .view
            .plans
            .iter()
            .all(|p| p.invalidated && !p.prepared() && !p.retryable()));
        assert!(worker_owned.prepared()); // already captured worker is independent

        // Successful save uses retire_editor too; reopening identical raw
        // fields gets a new epoch, and a late plan reply stays read-only.
        let mut editor = Editor::new(Some(exact.clone()));
        editor.original = None;
        h.app.view.open_editor(editor.clone());
        let old_epoch = h.app.view.draft_epoch;
        let late = synthetic_plan(h.app.view.current_draft().unwrap(), Some(old_epoch));
        h.app.view.retire_editor();
        h.app.view.open_editor(editor);
        h.app.view.plans = vec![late];
        h.app.view.reconcile_draft_plans();
        assert!(h.app.view.plans[0].invalidated && !h.app.view.plans[0].retryable());
        assert!(!h.app.view.task.active());
    }

    #[test]
    fn installation_result_footer_stays_visible_with_many_rows() {
        use cpui_test::{Harness, Role, Setup};
        struct Fixture {
            view: Nodes,
            model: Model,
        }
        impl cpui::App for Fixture {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.view.render_plans(ui, &mut self.model);
            }
        }
        for (width, height, batch_plan) in
            [(530., 390., false), (650., 450., true), (950., 630., true)]
        {
            let model = Model::new(true);
            let plans = (0..18)
                .map(|i| {
                    synthetic_plan(
                        ManagedNode::new(
                            format!("node-{i}"),
                            format!("合成安装项 {i}"),
                            NodeTarget::Ssh {
                                host: format!("fixture-{i}.invalid"),
                                user: None,
                            },
                        ),
                        None,
                    )
                })
                .collect();
            let view = Nodes {
                plans,
                batch_plan,
                ..Nodes::default()
            };
            let mut h = Harness::with(Setup::new().size(width, height), Fixture { view, model });
            let r = h.get(Role::Button, "确认安装或更新 18 台").rect();
            let c = h.get(Role::Button, "关闭安装面板").rect();
            assert!(r.y >= 0. && r.y + r.h <= height + 1. && c.y >= 0. && c.y + c.h <= height + 1.);
            assert!(h
                .get(Role::Button, "确认安装或更新 18 台")
                .node
                .is_disabled());
            let first = h
                .get(Role::Label, "合成安装项 0 · fixture-0.invalid")
                .rect();
            h.scroll_at((first.x + 10., first.y + 10.), 0., 10_000.);
            h.frame();
            assert_eq!(h.get(Role::Button, "确认安装或更新 18 台").rect().y, r.y);
            assert_eq!(h.get(Role::Button, "关闭安装面板").rect().y, c.y);
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir)
                        .join(format!("nodes-install-footer-{width}x{height}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn probe_error_reports_actionable_ssh_cause_without_raw_transcript() {
        let mut probe = ProbeCandidateResult {
            candidate: DiscoveryCandidate {
                id: "fixture".into(),
                name: "fixture".into(),
                target: NodeTarget::Ssh {
                    host: "fixture.invalid".into(),
                    user: None,
                },
            },
            ok: false,
            os: None,
            arch: None,
            acct_available: false,
            acct_version: None,
            acct_bin_hint: None,
            harnesses: vec![],
            error: None,
            connectivity: Some(acct_transport::discovery::DeviceConnectivity {
                state: DeviceState::Unreachable,
                summary: None,
                technical_details: Some(acct_transport::TechnicalDetails {
                    message: "ssh process failed".into(),
                    exit_code: Some(255),
                    http_status: None,
                    stderr: Some(
                        "Host key verification failed.\nsynthetic-private-transcript".into(),
                    ),
                    stdout: Some("synthetic-private-stdout".into()),
                }),
            }),
        };
        let detail = probe_diagnostic(&probe).unwrap();
        assert!(
            detail.contains("主机密钥")
                && detail.contains("不要跳过验证")
                && detail.contains("255")
        );
        assert!(!detail.contains("synthetic-private"));
        let details = probe
            .connectivity
            .as_mut()
            .unwrap()
            .technical_details
            .as_mut()
            .unwrap();
        details.stderr = Some("Permission denied (publickey)".into());
        assert!(probe_diagnostic(&probe).unwrap().contains("SSH 认证失败"));
        probe
            .connectivity
            .as_mut()
            .unwrap()
            .technical_details
            .as_mut()
            .unwrap()
            .stderr = Some("Connection refused".into());
        assert!(probe_diagnostic(&probe).unwrap().contains("SSH 连接被拒绝"));
    }

    #[test]
    fn stopped_probe_batch_discards_late_replies_and_resumes_pending() {
        let c = DiscoveryCandidate {
            id: "fixture".into(),
            name: "fixture".into(),
            target: NodeTarget::Local,
        };
        let valid = ProbeCandidateResult {
            candidate: c.clone(),
            ok: true,
            os: Some("windows".into()),
            arch: Some("x86_64".into()),
            acct_available: false,
            acct_version: None,
            acct_bin_hint: None,
            harnesses: vec![],
            error: None,
            connectivity: None,
        };
        let mut queue = ProbeQueue::default();
        queue.begin(vec![c.clone()]);
        queue.current = queue.pending.pop_front();
        queue.pause();
        assert!(queue.finish(Ok(vec![valid.clone()])).is_empty());
        assert_eq!(queue.pending.len(), 1);
        queue.paused = false;
        queue.current = queue.pending.pop_front();
        let mut other = valid.clone();
        other.candidate.target = NodeTarget::Ssh {
            host: "fixture.invalid".into(),
            user: None,
        };
        assert!(queue.finish(Ok(vec![other])).is_empty());
        assert_eq!(queue.failed.len(), 1);
        queue.current = Some(vec![c]);
        assert!(queue.finish(Ok(vec![valid.clone(), valid])).is_empty());
    }
    #[test]
    fn editor_preserves_target_id_and_validates_connection() {
        let old = ManagedNode::new(
            "x",
            "box",
            NodeTarget::Ssh {
                host: "fixture".into(),
                user: Some("tester".into()),
            },
        );
        let mut editor = Editor::new(Some(old.clone()));
        assert_eq!(editor.draft().unwrap(), old);
        editor.host = "-bad".into();
        assert!(editor.draft().is_err());
    }
    #[test]
    fn changed_install_platform_or_path_is_not_the_same_confirmation() {
        let mut probe = ProbeCandidateResult {
            candidate: DiscoveryCandidate {
                id: "x".into(),
                name: "fixture".into(),
                target: NodeTarget::Local,
            },
            ok: true,
            os: Some("windows".into()),
            arch: Some("x86_64".into()),
            acct_available: true,
            acct_version: None,
            acct_bin_hint: Some("fixture".into()),
            harnesses: vec!["agy".into()],
            error: None,
            connectivity: None,
        };
        let old = probe.clone();
        probe.acct_bin_hint = Some("different".into());
        assert!(!same_probe(&old, &probe));
        probe = old.clone();
        probe.arch = Some("aarch64".into());
        assert!(!same_probe(&old, &probe));
    }
}
