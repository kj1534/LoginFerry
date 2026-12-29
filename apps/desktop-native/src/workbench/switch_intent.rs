use super::guards::*;
use crate::commands::switch_intent::{confirmed_evidence, confirmed_response};
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsData, HostInfo, HostRelation,
    LoginSaveState, SwitchIntentAccount, SwitchIntentBinding, SwitchIntentReceipt, SwitchScope,
};
use acct_transport::fleet::{CallCertainty, CallSource, CallStage, NodeCallOutcome, NodeSnapshot};

const ROSTER_COMMANDS: &[&str] = &["accounts list codex disk-only"];

pub(super) fn strong_snapshot(snapshot: &NodeSnapshot) -> Option<&HostInfo> {
    strong_provider_snapshot(snapshot, AccountProvider::Codex)
}
pub(super) fn strong_provider_snapshot(
    snapshot: &NodeSnapshot,
    provider: AccountProvider,
) -> Option<&HostInfo> {
    if provider_reason(Some(snapshot), Some(provider)).is_some() {
        return None;
    }
    let host = snapshot.host.as_ref()?;
    if host.relation(host) != HostRelation::Confirmed {
        return None;
    }
    // A rejected device boundary invalidates every provider. An explicitly
    // other-provider-only unsuccessful roster projection cannot by itself
    // invalidate an independently confirmed selected-provider roster.
    let (other, own_label, other_label) = match provider {
        AccountProvider::Codex => (
            AccountProvider::Agy,
            "accounts list codex disk-only",
            "accounts list agy disk-only",
        ),
        AccountProvider::Agy => (
            AccountProvider::Codex,
            "accounts list agy disk-only",
            "accounts list codex disk-only",
        ),
    };
    let other_unknown = snapshot.provider_error(other).is_some();
    if snapshot
        .status
        .evidence
        .iter()
        .chain(&snapshot.accounts.evidence)
        .chain(&snapshot.codex_read.evidence)
        .chain(&snapshot.agy_read.evidence)
        .any(|e| {
            let scoped_other_unknown = other_unknown
                && e.source == CallSource::Derived
                && e.command.as_deref() == Some(other_label)
                && matches!(e.stage, CallStage::Decode | CallStage::Aggregate);
            e.stage == CallStage::Boundary
                || (e.certainty == CallCertainty::Uncertain && !scoped_other_unknown)
                || (e.source == CallSource::Actual
                    && !e
                        .host
                        .as_ref()
                        .is_some_and(|h| host.relation(h) == HostRelation::Confirmed))
        })
    {
        return None;
    }
    // Original actual independent overview remains the evidence for the
    // provider's process/recovery markers. Combined evidence may also carry
    // later scoped receipts; select the actual status receipt by exact label.
    let status_proof = snapshot
        .status
        .evidence
        .iter()
        .filter(|e| {
            e.source == CallSource::Actual
                && e.command.as_deref() == Some("status independent overview")
        })
        .cloned()
        .collect::<Vec<_>>();
    if !confirmed_evidence(&status_proof, host, &["status independent overview"]) {
        return None;
    }
    let inline = snapshot.status.data.as_ref()?.accounts.as_deref()?;
    let selected = |row: &&AccountEntry| row.provider == provider;
    if !inline
        .iter()
        .filter(selected)
        .eq(accounts(snapshot).iter().filter(selected))
    {
        return None;
    }
    let projected = &snapshot.accounts.evidence;
    let proof = &snapshot.provider_read(provider).evidence;
    let roster = proof
        .iter()
        .filter(|e| e.source == CallSource::Actual && e.command.as_deref() == Some(own_label))
        .cloned()
        .collect::<Vec<_>>();
    if !roster.is_empty() {
        return (confirmed_evidence(&roster, host, &[own_label])
            && roster.iter().all(|e| projected.contains(e)))
        .then_some(host);
    }
    // Inline roster is a projection of the original status response, never
    // a newly invented accounts receipt. Partial aggregate is legitimate when
    // the other provider is unknown. Fresh disk-only read remains mandatory.
    (status_proof
        .iter()
        .all(|e| proof.contains(e) && projected.contains(e))
        && projected.iter().any(|e| {
            e.source == CallSource::Derived
                && e.stage == CallStage::Aggregate
                && matches!(
                    e.certainty,
                    CallCertainty::ConfirmedSuccess | CallCertainty::Partial
                )
        }))
    .then_some(host)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Selection {
    pub current: Option<SwitchIntentAccount>,
    pub target: SwitchIntentAccount,
}
impl Selection {
    pub(super) fn from_snapshot(snapshot: &NodeSnapshot, target: &AccountEntry) -> Option<Self> {
        strong_snapshot(snapshot)?;
        let selected = Self::from_rows(accounts(snapshot), target)?;
        if target.scope == Some(AccountScope::Desktop)
            && current_alias(snapshot, AccountProvider::Codex, target.scope)
                != selected.current.as_ref().map(|row| row.alias.as_str())
        {
            return None;
        }
        Some(selected)
    }

    pub(super) fn from_rows(rows: &[AccountEntry], selected: &AccountEntry) -> Option<Self> {
        let target = unique_row(rows, selected)?;
        if target.provider != AccountProvider::Codex
            || target.active != selected.active
            || !same_account(&account(selected, true)?, &account(target, true)?)
        {
            return None;
        }
        let mut active = rows.iter().filter(|r| {
            r.provider == AccountProvider::Codex && r.scope == target.scope && r.active
        });
        let current = active.next();
        if active.next().is_some() {
            return None;
        }
        let current = match current {
            Some(row) if unique_row(rows, row).is_some() => Some(account(row, false)?),
            Some(_) => return None,
            None if target.scope == Some(AccountScope::Headless) => None,
            None => return None,
        };
        Some(Self {
            current,
            target: account(target, true)?,
        })
    }

    pub(super) fn matches(&self, binding: &SwitchIntentBinding) -> bool {
        same_optional_account(self.current.as_ref(), binding.current.as_ref())
            && same_account(&self.target, &binding.target)
    }

    fn same_selection(&self, other: &Self) -> bool {
        same_optional_account(self.current.as_ref(), other.current.as_ref())
            && same_account(&self.target, &other.target)
    }
}
fn same_optional_account(a: Option<&SwitchIntentAccount>, b: Option<&SwitchIntentAccount>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => same_account(a, b),
        (None, None) => true,
        _ => false,
    }
}
fn same_account(a: &SwitchIntentAccount, b: &SwitchIntentAccount) -> bool {
    // Saved roster email is a presentation label; the receipt has live email.
    a.alias == b.alias
        && a.owner == b.owner
        && a.home == b.home
        && a.saved == b.saved
        && a.reauth_pending == b.reauth_pending
}
fn account(row: &AccountEntry, must_saved: bool) -> Option<SwitchIntentAccount> {
    let owner = row.quota_identity.clone().filter(|id| {
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })?;
    let saved = row.reauth_identity.as_ref() == Some(&owner);
    if !saved
        && (must_saved
            || row.scope != Some(AccountScope::Desktop)
            || row.reauth_identity.is_some()
            || row.login_save_state != Some(LoginSaveState::Unsaved))
    {
        return None;
    }
    Some(SwitchIntentAccount {
        alias: row.alias.clone(),
        owner,
        home: row.codex_home.clone()?,
        saved,
        reauth_pending: row.reauth_pending == Some(true),
        email: row.email.clone(),
    })
}

pub(super) fn check_roster(
    result: &NodeCallOutcome<AccountsData>,
    host: &HostInfo,
    target: &AccountEntry,
    selected: &Selection,
) -> bool {
    confirmed_response(result, host, ROSTER_COMMANDS)
        && matches!(result.data.as_ref(), Some(AccountsData::List(list))
            if Selection::from_rows(&list.accounts, target).is_some_and(|rows| selected.same_selection(&rows)))
}

pub(super) fn current_plan(
    receipt: &SwitchIntentReceipt,
    host: &HostInfo,
    snapshot: &NodeSnapshot,
    target: &AccountEntry,
) -> bool {
    !receipt.committed
        && strong_snapshot(snapshot).is_some_and(|h| host.relation(h) == HostRelation::Confirmed)
        && Selection::from_snapshot(snapshot, target).is_some_and(|s| s.matches(&receipt.binding))
}

pub(super) fn valid_prepare(receipt: &SwitchIntentReceipt, selected: &Selection) -> bool {
    !receipt.committed
        && selected.matches(&receipt.binding)
        && (receipt.binding.request.scope != SwitchScope::Desktop
            || receipt.binding.current.is_some())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(alias: &str, owner: char, saved: bool, active: bool, desktop: bool) -> AccountEntry {
        let id = owner.to_string().repeat(64);
        serde_json::from_value(json!({
            "provider":"codex","alias":alias,"quota_identity":id,
            "scope":if desktop {"desktop"} else {"headless"},
            "codex_home":if desktop {"/fixture/shared".into()} else {format!("/fixture/{alias}")},
            "reauth_identity":saved.then_some(id),
            "login_save_state":(!saved).then_some("unsaved"),
            "active":active,"email":format!("{alias}@example.test")
        }))
        .unwrap()
    }

    #[test]
    fn actual_inline_overview_requires_fresh_scoped_roster_before_dispatch() {
        use crate::test_support::MockTransport;
        use acct_protocol::{Envelope, HostEvidence};
        use acct_transport::{fleet::FleetService, ManagedNode, NodeTarget};
        let host = HostInfo {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            evidence: Some(HostEvidence {
                acct_version: "0.4.0".into(),
                instance_context: Some("a".repeat(64)),
                principal_context: Some("b".repeat(64)),
            }),
        };
        let source = row("current", '1', false, true, true);
        let target = row("spare", '2', true, false, true);
        let status = json!({
            "accounts":[source.clone(),target.clone()], "cli_version":"0.4.0",
            "independent_providers": crate::model::synthetic_independent_evidence(),
            "providers":{"codex":{"active":"current","headless_slots":[]},
            "agy":{"active":null},"magpie":{"configured":false,"gateway":null,"error":null}},
            "recovery_required":false,"pending_transactions":[],"services":[],
            "processes":[{"name":"codex","running":false,"pids":[]},
              {"name":"agy","running":false,"pids":[]},{"name":"antigravity-cli-daemon.service","running":false,"pids":[]}]
        });
        let wire = serde_json::to_string(&Envelope::success(
            "status",
            host.clone(),
            "2026-12-28T06:00:00Z",
            status.clone(),
        ))
        .unwrap();
        let transport = MockTransport::static_output(0, &wire, "");
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        let mut snapshot = FleetService::new(&transport).query_node_state(&node);
        assert_eq!(transport.calls().len(), 1);
        assert_eq!(strong_snapshot(&snapshot), Some(&host));
        assert!(Selection::from_snapshot(&snapshot, &target).is_some());
        let selected = Selection::from_snapshot(&snapshot, &target).unwrap();
        let roster_wire = serde_json::to_string(&Envelope::success(
            "accounts",
            host.clone(),
            "2026-12-28T06:00:00Z",
            json!({"accounts":[source.clone(),target.clone()]}),
        ))
        .unwrap();
        let scoped = MockTransport::static_output(0, &roster_wire, "");
        let fresh = NodeCallOutcome::from_response(
            acct_transport::client::AcctClient::for_node(&scoped, &node)
                .accounts_list_disk(AccountProvider::Codex)
                .unwrap(),
        );
        assert!(check_roster(&fresh, &host, &target, &selected));

        // Real Fleet partial overview: AGY is unknown but Codex retains its
        // own known roster, process and recovery evidence.
        let mut partial = status;
        partial["independent_providers"]["agy"]["roster"] = json!("unknown");
        partial["independent_providers"]["agy"]["roster_problem"] = json!("read_unavailable");
        partial["providers"]["agy"]["error"] = json!(acct_protocol::provider_read_problem_error(
            AccountProvider::Agy,
            acct_protocol::ProviderReadProblem::ReadUnavailable
        ));
        let wire = serde_json::to_string(&Envelope::success(
            "status",
            host.clone(),
            "2026-12-28T06:00:00Z",
            partial.clone(),
        ))
        .unwrap();
        let partial_transport = MockTransport::static_output(0, &wire, "");
        let mut partial_snapshot = FleetService::new(&partial_transport).query_node_state(&node);
        assert!(partial_snapshot
            .provider_error(AccountProvider::Agy)
            .is_some());
        assert!(partial_snapshot
            .accounts
            .evidence
            .iter()
            .any(|e| e.certainty == CallCertainty::Partial));
        let candidate = Selection::from_snapshot(&partial_snapshot, &target).unwrap();
        assert!(check_roster(&fresh, &host, &target, &candidate));

        // Scope-only AGY refresh succeeds, then fails with a confirmed same-host
        // error. Neither should discard the accepted Codex candidate.
        let agy_wire = serde_json::to_string(&Envelope::success(
            "accounts",
            host.clone(),
            "2026-12-28T06:00:01Z",
            json!({"accounts":[]}),
        ))
        .unwrap();
        let agy = MockTransport::static_output(0, &agy_wire, "");
        let observation =
            FleetService::new(&agy).query_provider_roster(&node, AccountProvider::Agy);
        partial_snapshot.merge_provider_roster(observation).unwrap();
        assert!(Selection::from_snapshot(&partial_snapshot, &target).is_some());
        let failed_wire = serde_json::to_string(&Envelope::<AccountsData>::failure(
            "accounts",
            host.clone(),
            "2026-12-28T06:00:02Z",
            acct_protocol::provider_read_problem_error(
                AccountProvider::Agy,
                acct_protocol::ProviderReadProblem::ReadUnavailable,
            ),
            None,
        ))
        .unwrap();
        let agy_failed = MockTransport::static_output(1, &failed_wire, "");
        let observation =
            FleetService::new(&agy_failed).query_provider_roster(&node, AccountProvider::Agy);
        partial_snapshot.merge_provider_roster(observation).unwrap();
        assert!(Selection::from_snapshot(&partial_snapshot, &target).is_some());
        assert!(check_roster(
            &fresh,
            &host,
            &target,
            &Selection::from_snapshot(&partial_snapshot, &target).unwrap()
        ));
        // A real scoped Codex receipt also survives the other provider's failed status.
        let observed =
            FleetService::new(&scoped).query_provider_roster(&node, AccountProvider::Codex);
        partial_snapshot.merge_provider_roster(observed).unwrap();
        assert!(Selection::from_snapshot(&partial_snapshot, &target).is_some());

        let mut rejected = partial_snapshot.clone();
        rejected
            .agy_read
            .evidence
            .push(acct_transport::fleet::CallEvidence::derived(
                CallCertainty::Uncertain,
                CallStage::Boundary,
                Some("accounts list agy disk-only"),
                None,
            ));
        assert!(strong_snapshot(&rejected).is_none());

        // Inverse partial, unknown Codex must never produce a switch candidate.
        partial["independent_providers"]["agy"]["roster"] = json!("known");
        partial["independent_providers"]["agy"]["roster_problem"] = serde_json::Value::Null;
        partial["providers"]["agy"]["error"] = serde_json::Value::Null;
        partial["independent_providers"]["codex"]["roster"] = json!("unknown");
        partial["independent_providers"]["codex"]["roster_problem"] = json!("read_unavailable");
        partial["providers"]["codex"]["active"] = serde_json::Value::Null;
        partial["accounts"] = json!([]);
        let inverse = serde_json::to_string(&Envelope::success(
            "status",
            host.clone(),
            "2026-12-28T06:00:03Z",
            partial,
        ))
        .unwrap();
        let inverse = MockTransport::static_output(0, &inverse, "");
        let inverse_snapshot = FleetService::new(&inverse).query_node_state(&node);
        assert!(crate::quota_history::provider_ready(
            &inverse_snapshot,
            AccountProvider::Agy
        ));
        assert!(Selection::from_snapshot(&inverse_snapshot, &target).is_none());

        // Unchanged status provenance does not authorize a modified projected row:
        // the actual scoped read rejects it before the first prepare.
        if let Some(AccountsData::List(rows)) = snapshot.accounts.data.as_mut() {
            rows.accounts[0].quota_identity = Some("8".repeat(64));
        }
        assert!(Selection::from_snapshot(&snapshot, &target).is_none());
    }

    #[test]
    fn live_email_drift_is_not_identity_drift() {
        let source = row("current", '1', true, true, true);
        let target = row("spare", '2', true, false, true);
        let selected = Selection::from_rows(&[source, target.clone()], &target).unwrap();
        let mut actual = selected.clone();
        actual.current.as_mut().unwrap().email = Some("updated@example.test".into());
        assert!(selected.same_selection(&actual));
        actual.current.as_mut().unwrap().owner = "3".repeat(64);
        assert!(!selected.same_selection(&actual));
    }

    #[test]
    fn source_and_target_need_exact_identity_home_and_saved_semantics() {
        let source = row("current", '1', false, true, true);
        let target = row("spare", '2', true, false, true);
        let selected = Selection::from_rows(&[source.clone(), target.clone()], &target).unwrap();
        assert!(!selected.current.as_ref().unwrap().saved);
        assert!(selected.target.saved);
        for change in [
            row("current", '3', false, true, true),
            row("current", '1', true, true, true),
        ] {
            assert_ne!(
                Selection::from_rows(&[change, target.clone()], &target),
                Some(selected.clone())
            );
        }
        let mut moved = target.clone();
        moved.codex_home = Some("/fixture/other".into());
        assert!(Selection::from_rows(&[source.clone(), moved], &target).is_none());
        assert!(
            Selection::from_rows(&[source.clone(), source.clone(), target.clone()], &target)
                .is_none()
        );
        assert!(Selection::from_rows(std::slice::from_ref(&target), &target).is_none());

        let mut pending = row("same", '4', true, true, true);
        pending.reauth_pending = Some(true);
        let selected = Selection::from_rows(std::slice::from_ref(&pending), &pending).unwrap();
        assert!(
            selected.target.reauth_pending && selected.current == Some(selected.target.clone())
        );

        let isolated = row("isolated", '5', true, false, false);
        let selected = Selection::from_rows(std::slice::from_ref(&isolated), &isolated).unwrap();
        assert!(selected.current.is_none()); // backend must separately prove pointer absence
    }
}
