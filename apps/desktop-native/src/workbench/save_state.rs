//! The shared login is not necessarily a saved account. Only the device can classify its grant.
use super::guards::{accounts, alias_matches, current_alias, provider_reason};
use crate::model::Model;
use acct_protocol::{AccountEntry, AccountProvider, AccountScope, LoginSaveState};
use acct_transport::ManagedNode;

#[derive(Clone, Copy)]
pub(super) enum SaveView<'a> {
    Checking,
    Unknown,
    LoggedOut,
    Login(&'a AccountEntry, LoginSaveState),
}

pub(super) fn shared_active(
    rows: &[AccountEntry],
    provider: AccountProvider,
) -> Option<&AccountEntry> {
    let scope = (provider == AccountProvider::Codex).then_some(AccountScope::Desktop);
    let mut live = rows
        .iter()
        .filter(|r| r.provider == provider && r.scope == scope && r.active);
    let row = live.next()?;
    live.next().is_none().then_some(row)
}

/// A non-active row can be a stored account without being the current login.
/// Its reauthorization identity proves the record, not live credential health.
pub(super) fn stored_account_hint(
    model: &Model,
    snapshot: &acct_transport::fleet::NodeSnapshot,
    row: &AccountEntry,
) -> Option<&'static str> {
    let node = &snapshot.node;
    if row.active
        || row.login_save_state.is_some()
        || row.login_save_binding.is_some()
        || model.login_check_pending(&node.id, row.provider)
        || model.busy(Some(&node.id))
        || !model.node_matches(node)
        || !crate::quota_history::provider_ready(snapshot, row.provider)
    {
        return None;
    }
    let identity = row
        .reauth_identity
        .as_deref()
        .filter(|id| !id.trim().is_empty())?;
    if row
        .quota_identity
        .as_deref()
        .is_some_and(|id| id != identity)
    {
        return None;
    }
    let in_scope =
        |other: &AccountEntry| other.provider == row.provider && other.scope == row.scope;
    let unique = |rows: &[AccountEntry]| {
        let mut alias_rows = rows
            .iter()
            .filter(|r| in_scope(r) && alias_matches(node, &r.alias, &row.alias));
        alias_rows.next() == Some(row)
            && alias_rows.next().is_none()
            && rows
                .iter()
                .filter(|r| in_scope(r) && r.reauth_identity.as_deref() == Some(identity))
                .count()
                == 1
    };
    let rows = accounts(snapshot);
    if !unique(rows)
        || snapshot
            .status
            .data
            .as_ref()
            .and_then(|s| s.accounts.as_deref())
            .is_some_and(|overview| !unique(overview))
    {
        return None;
    }
    let mut active = rows.iter().filter(|r| in_scope(r) && r.active);
    let active_row = active.next();
    let current = current_alias(snapshot, row.provider, row.scope);
    if active.next().is_some()
        || current != active_row.map(|r| r.alias.as_str())
        || current.is_some_and(|alias| alias_matches(node, alias, &row.alias))
    {
        return None;
    }
    if row.scope == Some(AccountScope::Headless) {
        row.codex_home.as_deref().filter(|p| !p.trim().is_empty())?;
        Some("此设备已收录该独立 CLI 账号；不是默认账号，不代表授权仍可用。")
    } else {
        Some("此设备已收录该账号；不是当前登录，不代表授权仍可用。")
    }
}

fn has_write_binding(row: &AccountEntry) -> bool {
    row.login_save_binding
        .as_deref()
        .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl<'a> SaveView<'a> {
    pub(super) fn for_node(
        model: &'a Model,
        node: &ManagedNode,
        provider: AccountProvider,
    ) -> Self {
        Self::for_snapshot(model, node, provider, model.snapshot(&node.id))
    }
    pub(super) fn for_snapshot(
        model: &Model,
        node: &ManagedNode,
        provider: AccountProvider,
        snapshot: Option<&'a acct_transport::fleet::NodeSnapshot>,
    ) -> Self {
        if model.login_check_pending(&node.id, provider) {
            return Self::Checking;
        }
        let Some(snapshot) = snapshot else {
            return Self::Unknown;
        };
        if !model.node_matches(node)
            || &snapshot.node != node
            || provider_reason(Some(snapshot), Some(provider)).is_some()
        {
            return Self::Unknown;
        }
        let scope = (provider == AccountProvider::Codex).then_some(AccountScope::Desktop);
        let rows = accounts(snapshot);
        let current = current_alias(snapshot, provider, scope);
        let active = shared_active(rows, provider);
        if snapshot
            .status
            .data
            .as_ref()
            .and_then(|s| s.accounts.as_deref())
            .is_some_and(|overview| shared_active(overview, provider) != active)
        {
            return Self::Unknown;
        }
        match (current, active) {
            (None, None)
                if !rows
                    .iter()
                    .any(|r| r.provider == provider && r.scope == scope && r.active) =>
            {
                Self::LoggedOut
            }
            (Some(alias), Some(row)) if row.alias == alias => row
                .login_save_state
                .filter(|state| {
                    !matches!(state, LoginSaveState::Unsaved | LoginSaveState::Changed)
                        || has_write_binding(row)
                })
                .map_or(Self::Unknown, |s| Self::Login(row, s)),
            _ => Self::Unknown,
        }
    }
    pub(super) fn row(self) -> Option<&'a AccountEntry> {
        if let Self::Login(row, _) = self {
            Some(row)
        } else {
            None
        }
    }
    pub(super) fn allowed(self) -> bool {
        matches!(
            self,
            Self::Login(_, LoginSaveState::Unsaved | LoginSaveState::Changed)
        )
    }
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Checking => "正在核对",
            Self::Unknown => "保存状态未确认",
            Self::LoggedOut => "没有当前登录",
            Self::Login(_, LoginSaveState::Unsaved) => "保存当前登录",
            Self::Login(_, LoginSaveState::Saved) => "当前登录已保存",
            Self::Login(_, LoginSaveState::Changed) => "更新已保存登录",
            Self::Login(_, LoginSaveState::AccountOnly) => "账号已收录",
            Self::Login(_, LoginSaveState::PendingReauth) => "新授权待应用",
        }
    }
    pub(super) fn hint(self) -> &'static str {
        match self {
            Self::Checking => "正在核对当前登录与设备上的账号名单。",
            Self::Unknown => "请刷新设备状态；若仍不能确认，请核对该设备的 acct 版本与登录状态。",
            Self::LoggedOut => "先在设备上登录，再保存到账号列表。",
            Self::Login(_, LoginSaveState::Saved) => "此设备已保存当前登录，无需重复保存。",
            Self::Login(_, LoginSaveState::Unsaved) => "为当前登录设置别名，并保存到此设备的账号列表。",
            Self::Login(_, LoginSaveState::Changed) => "将当前登录更新到原账号，不会新增或更改别名。",
            Self::Login(_, LoginSaveState::AccountOnly) => "此账号已收录，但当前登录与已保存的授权不同。为避免覆盖，请通过原账号的重新授权入口更新。",
            Self::Login(_, LoginSaveState::PendingReauth) => "此账号已有新授权。需要启用时，请使用账号行的“应用新授权”。",
        }
    }
    pub(super) fn show_alias(self, ui: &mut cpui::Ui<'_>) {
        if let Self::Login(row, state) = self {
            let label = match state {
                LoginSaveState::Saved => "已保存为",
                LoginSaveState::AccountOnly
                | LoginSaveState::Changed
                | LoginSaveState::PendingReauth => "已收录账号",
                LoginSaveState::Unsaved => return,
            };
            let description = format!("{label}：{}", row.alias);
            ui.text(&description)
                .text_sm()
                .muted()
                .w_fill()
                .truncate()
                .tooltip(&description);
        }
    }
    pub(super) fn badge(self) -> &'static str {
        match self {
            Self::Login(_, LoginSaveState::Unsaved) => "使用中 · 未保存",
            Self::Login(_, LoginSaveState::Saved) => "使用中 · 已保存",
            Self::Login(_, LoginSaveState::Changed) => "使用中 · 待更新",
            Self::Login(_, LoginSaveState::AccountOnly) => "使用中 · 登录不同",
            Self::Login(_, LoginSaveState::PendingReauth) => "使用中 · 待应用",
            _ => "使用中",
        }
    }
}

/// Check the actual roster again before dispatch; skip only the active row being captured,
/// not another account that happens to have the same alias.
pub(super) fn validate_save(
    node: &ManagedNode,
    rows: &[AccountEntry],
    original: &AccountEntry,
    alias: &str,
) -> Result<(), String> {
    let row = shared_active(rows, original.provider)
        .filter(|r| *r == original)
        .ok_or("当前登录已变化，请刷新设备状态并重新选择。")?;
    if !has_write_binding(row) {
        return Err("无法核对当前登录身份，请刷新设备状态。".into());
    }
    match row.login_save_state {
        Some(LoginSaveState::Unsaved) => {}
        Some(LoginSaveState::Changed) if alias == row.alias => {}
        _ => return Err("此登录不需要保存，或原账号别名已变化。请刷新状态。".into()),
    }
    if rows.iter().any(|other| {
        !std::ptr::eq(row, other)
            && other.provider == row.provider
            && other.scope == row.scope
            && alias_matches(node, &other.alias, alias)
    }) {
        return Err("该别名已由其他账号使用，请换一个别名。".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_protocol::AccountsData;
    use LoginSaveState::*;

    fn live_rows<'a>(model: &'a mut Model, id: &str) -> &'a mut Vec<AccountEntry> {
        let snapshot = model.snapshots.get_mut(id).unwrap();
        // A non-combined status still has to agree with the roster about the active alias.
        snapshot.status.data.as_mut().unwrap().accounts = None;
        let Some(AccountsData::List(list)) = snapshot.accounts.data.as_mut() else {
            panic!()
        };
        &mut list.accounts
    }

    #[test]
    fn inactive_saved_marker_needs_fresh_unique_identity_and_never_labels_current_login() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        for alias in ["backup", "research", "remote"] {
            let snap = m.snapshot(&node.id).unwrap();
            let row = accounts(snap).iter().find(|r| r.alias == alias).unwrap();
            assert!(stored_account_hint(&m, snap, row).is_some(), "{alias}");
        }
        for alias in ["primary", "gemini"] {
            let snap = m.snapshot(&node.id).unwrap();
            let row = accounts(snap).iter().find(|r| r.alias == alias).unwrap();
            assert!(stored_account_hint(&m, snap, row).is_none());
        }

        fn check(m: &Model, id: &str) -> bool {
            let snap = m.snapshot(id).unwrap();
            let row = accounts(snap).iter().find(|r| r.alias == "backup").unwrap();
            stored_account_hint(m, snap, row).is_some()
        }
        let rows = live_rows(&mut m, &node.id);
        let index = rows.iter().position(|r| r.alias == "backup").unwrap();
        let original = rows[index].clone();
        rows[index].reauth_identity = None;
        assert!(!check(&m, &node.id));
        let rows = live_rows(&mut m, &node.id);
        rows[index] = original.clone();
        rows[index].quota_identity = None; // still a stored record, not verified usable
        assert!(check(&m, &node.id));
        let rows = live_rows(&mut m, &node.id);
        rows[index].quota_identity = Some("mismatched".into());
        assert!(!check(&m, &node.id));
        let rows = live_rows(&mut m, &node.id);
        rows[index] = original.clone();
        rows.push(original.clone());
        assert!(!check(&m, &node.id));
        live_rows(&mut m, &node.id).pop();
        assert!(check(&m, &node.id));
        let snap = m.snapshots.get_mut(&node.id).unwrap();
        snap.status.ok = false;
        assert!(!check(&m, &node.id));
    }

    #[test]
    fn read_only_save_states_do_not_require_a_write_binding() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            for state in [Saved, AccountOnly, PendingReauth, Unsaved, Changed] {
                for binding in [None, Some("broken".into())] {
                    let row = live_rows(&mut m, &node.id)
                        .iter_mut()
                        .find(|r| r.provider == provider && r.active)
                        .unwrap();
                    row.login_save_state = Some(state);
                    row.login_save_binding = binding;
                    let view = SaveView::for_node(&m, &node, provider);
                    assert!(!view.allowed());
                    if matches!(state, Unsaved | Changed) {
                        assert!(matches!(view, SaveView::Unknown));
                    } else {
                        assert!(matches!(view, SaveView::Login(_, observed) if observed == state));
                    }
                }
            }
        }
    }

    #[test]
    fn header_and_save_dialog_use_the_device_state_not_active_email_or_alias() {
        let mut m = Model::new(true);
        let local = m.nodes[0].clone();
        let remote = m.nodes[1].clone();
        for provider in [AccountProvider::Agy, AccountProvider::Codex] {
            for (state, enabled, label) in [
                (Saved, false, "当前登录已保存"),
                (Unsaved, true, "保存当前登录"),
                (AccountOnly, false, "账号已收录"),
                (Changed, true, "更新已保存登录"),
                (PendingReauth, false, "新授权待应用"),
            ] {
                let row = live_rows(&mut m, &remote.id)
                    .iter_mut()
                    .find(|r| r.provider == provider && r.active)
                    .unwrap();
                row.login_save_state = Some(state);
                let view = SaveView::for_node(&m, &remote, provider);
                assert_eq!(view.label(), label);
                assert_eq!(view.allowed(), enabled);
                assert_eq!(
                    SaveView::for_node(&m, &local, provider).label(),
                    "当前登录已保存"
                );
            }
            let row = live_rows(&mut m, &remote.id)
                .iter_mut()
                .find(|r| r.provider == provider && r.active)
                .unwrap();
            row.login_save_state = None;
            assert_eq!(
                SaveView::for_node(&m, &remote, provider).label(),
                "保存状态未确认"
            );
        }
    }

    #[test]
    fn failed_refresh_duplicate_active_changed_endpoint_and_pending_reads_are_not_proof() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        let p = AccountProvider::Codex;
        let mut other = node.clone();
        other.acct_bin = Some("other-acct".into());
        assert!(matches!(
            SaveView::for_node(&m, &other, p),
            SaveView::Unknown
        ));
        let rows = live_rows(&mut m, &node.id);
        let live = shared_active(rows, p).unwrap().clone();
        rows.push(live);
        assert!(matches!(
            SaveView::for_node(&m, &node, p),
            SaveView::Unknown
        ));
        live_rows(&mut m, &node.id).pop();
        m.snapshots.get_mut(&node.id).unwrap().accounts.ok = false;
        assert!(matches!(
            SaveView::for_node(&m, &node, p),
            SaveView::Unknown
        ));
        m.snapshots.get_mut(&node.id).unwrap().accounts.ok = true;
        m.demo = false;
        m.refresh_node(&node.id); // queue only, no real worker
        assert!(matches!(
            SaveView::for_node(&m, &node, p),
            SaveView::Checking
        ));
    }

    #[test]
    fn prewrite_uses_stable_owner_and_state_and_only_skips_the_live_row_for_alias_collisions() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        for provider in [AccountProvider::Agy, AccountProvider::Codex] {
            let source = shared_active(live_rows(&mut m, &node.id), provider).unwrap();
            let mut source = source.clone();
            source.login_save_state = Some(Unsaved);
            let mut rows = vec![source.clone()];
            assert!(validate_save(&node, &rows, &source, &source.alias).is_ok());
            let mut other = source.clone();
            other.active = false;
            rows.push(other);
            assert!(validate_save(&node, &rows, &source, &source.alias).is_err());
            rows.pop();
            rows[0].login_save_binding = Some("different owner, same email".into());
            assert!(validate_save(&node, &rows, &source, &source.alias).is_err());
            for state in [Saved, AccountOnly, PendingReauth] {
                source.login_save_state = Some(state);
                assert!(validate_save(&node, &[source.clone()], &source, &source.alias).is_err());
            }
            source.login_save_state = Some(Changed);
            assert!(validate_save(&node, &[source.clone()], &source, &source.alias).is_ok());
            assert!(validate_save(&node, &[source.clone()], &source, "new-alias").is_err());
            source.login_save_binding = None;
            assert!(validate_save(&node, &[source.clone()], &source, &source.alias).is_err());
        }
    }
}
