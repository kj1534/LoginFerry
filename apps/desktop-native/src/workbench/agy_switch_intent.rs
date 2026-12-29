use super::{guards::*, switch_intent::strong_provider_snapshot};
use crate::commands::switch_intent::confirmed_response;
use acct_protocol::{
    AccountEntry, AccountProvider, AccountsData, AgyIntentAuthMethod, AgyIntentLayout,
    AgyIntentLicense, AgyIntentRoute, AgySwitchIntentAccount, AgySwitchIntentBinding,
    AgySwitchIntentReceipt, HostInfo, HostRelation,
};
use acct_transport::fleet::{NodeCallOutcome, NodeSnapshot};
const ROSTER: &[&str] = &["accounts list agy disk-only"];
pub(super) fn strong_snapshot(s: &NodeSnapshot) -> Option<&HostInfo> {
    strong_provider_snapshot(s, AccountProvider::Agy)
}
#[derive(Clone, Debug)]
pub(super) struct Selection {
    current: Option<AccountEntry>,
    target: AccountEntry,
}
fn valid_saved(row: &AccountEntry) -> bool {
    row.provider == AccountProvider::Agy
        && row.scope.is_none()
        && row
            .reauth_identity
            .as_deref()
            .is_some_and(acct_protocol::valid_agy_credential_identity)
}
fn valid_current(row: &AccountEntry) -> bool {
    valid_saved(row)
        || (row.alias == "active"
            && row.reauth_identity.is_none()
            && row
                .login_save_binding
                .as_deref()
                .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            && row.login_save_state.is_some())
}
fn same_region(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => ["global", "us", "eu"]
            .iter()
            .any(|v| a.eq_ignore_ascii_case(v) && b.eq_ignore_ascii_case(v)),
        _ => false,
    }
}
fn same_row(a: &AccountEntry, b: &AccountEntry) -> bool {
    same_slot(a, b)
        && a.active == b.active
        && a.reauth_identity == b.reauth_identity
        && a.reauth_pending == b.reauth_pending
        && a.auth_method == b.auth_method
        && a.project_id == b.project_id
        && same_region(a.location.as_deref(), b.location.as_deref())
        && (a.reauth_identity.is_some()
            || (a.email == b.email
                && a.login_save_state == b.login_save_state
                && a.login_save_binding == b.login_save_binding))
}
fn same_optional_row(a: Option<&AccountEntry>, b: Option<&AccountEntry>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => same_row(a, b),
        (None, None) => true,
        _ => false,
    }
}
fn method(row: &AccountEntry) -> AgyIntentAuthMethod {
    match row.auth_method.as_deref() {
        Some("consumer") => AgyIntentAuthMethod::Consumer,
        Some("gcp") if row.project_id.is_some() => AgyIntentAuthMethod::Gcp,
        Some("business") if row.project_id.is_some() => AgyIntentAuthMethod::Business,
        _ => AgyIntentAuthMethod::Unknown,
    }
}
fn route_matches(row: &AccountEntry, route: &AgyIntentRoute) -> bool {
    method(row) == route.method
        && row.project_id == route.project_id
        && same_region(row.location.as_deref(), route.location.as_deref())
}
fn account_matches(row: &AccountEntry, receipt: &AgySwitchIntentAccount) -> bool {
    row.alias == receipt.alias
        && row.reauth_identity == receipt.credential_id
        && row.reauth_identity.is_some() == receipt.saved
        && (row.reauth_pending == Some(true)) == receipt.reauth_pending
        && route_matches(row, &receipt.route)
        && (row.reauth_identity.is_some() || row.email == receipt.email)
}
impl Selection {
    pub(super) fn from_rows(rows: &[AccountEntry], selected: &AccountEntry) -> Option<Self> {
        let target = unique_row(rows, selected)?;
        if !valid_saved(target)
            || !same_row(selected, target)
            || method(target) == AgyIntentAuthMethod::Unknown
        {
            return None;
        }
        if rows
            .iter()
            .filter(|r| {
                r.provider == AccountProvider::Agy && r.reauth_identity == target.reauth_identity
            })
            .count()
            != 1
        {
            return None;
        }
        let mut active = rows
            .iter()
            .filter(|r| r.provider == AccountProvider::Agy && r.scope.is_none() && r.active);
        let current = active.next();
        if active.next().is_some()
            || current.is_some_and(|r| !valid_current(r) || unique_row(rows, r).is_none())
        {
            return None;
        }
        Some(Self {
            current: current.cloned(),
            target: target.clone(),
        })
    }
    pub(super) fn from_snapshot(s: &NodeSnapshot, target: &AccountEntry) -> Option<Self> {
        strong_snapshot(s)?;
        let selected = Self::from_rows(accounts(s), target)?;
        if current_alias(s, AccountProvider::Agy, None)
            != selected.current.as_ref().map(|r| r.alias.as_str())
        {
            return None;
        }
        Some(selected)
    }
    fn same_selection(&self, other: &Self) -> bool {
        same_row(&self.target, &other.target)
            && same_optional_row(self.current.as_ref(), other.current.as_ref())
    }
    pub(super) fn matches(&self, binding: &AgySwitchIntentBinding) -> bool {
        account_matches(&self.target, &binding.target)
            && match (self.current.as_ref(), binding.current.as_ref()) {
                (Some(a), Some(b)) => account_matches(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}
pub(super) fn check_roster(
    result: &NodeCallOutcome<AccountsData>,
    host: &HostInfo,
    target: &AccountEntry,
    selected: &Selection,
) -> bool {
    confirmed_response(result, host, ROSTER)
        && matches!(result.data.as_ref(),Some(AccountsData::List(list))
        if Selection::from_rows(&list.accounts,target).is_some_and(|s|selected.same_selection(&s)))
}
pub(super) fn valid_prepare(receipt: &AgySwitchIntentReceipt, selected: &Selection) -> bool {
    !receipt.committed
        && selected.matches(&receipt.binding)
        && (receipt.binding.layout != AgyIntentLayout::WindowsFileOnly
            || (!receipt.binding.request.force_stop_external
                && !receipt.binding.request.reload_desktop_servers))
}
pub(super) fn current_plan(
    receipt: &AgySwitchIntentReceipt,
    host: &HostInfo,
    s: &NodeSnapshot,
    target: &AccountEntry,
) -> bool {
    !receipt.committed
        && strong_snapshot(s).is_some_and(|h| host.relation(h) == HostRelation::Confirmed)
        && Selection::from_snapshot(s, target)
            .is_some_and(|selection| valid_prepare(receipt, &selection))
}
pub(super) fn source_label(source: acct_protocol::AgyCredentialSource) -> &'static str {
    use acct_protocol::AgyCredentialSource::*;
    match source {
        CredentialManager => "Windows 凭据管理器",
        UnifiedCli => "统一 CLI",
        UnifiedDesktop => "统一 Desktop",
        LegacyCli => "旧 CLI",
        LegacyDesktop => "旧 Desktop",
        NativeSource => "原厂来源",
    }
}
// Match native reviewed selection order, never infer a source from presence
// alone without the explicit prepared layout.
pub(super) fn selected_source(
    layout: AgyIntentLayout,
    sources: &[acct_protocol::AgyIntentSourcePresence],
) -> Option<acct_protocol::AgyCredentialSource> {
    use acct_protocol::AgyCredentialSource::*;
    let priority: &[acct_protocol::AgyCredentialSource] = match layout {
        AgyIntentLayout::WindowsKeyring => &[CredentialManager, UnifiedCli, UnifiedDesktop],
        AgyIntentLayout::WindowsFileOnly => &[UnifiedCli, UnifiedDesktop],
        AgyIntentLayout::LinuxLegacy => &[LegacyCli],
        AgyIntentLayout::LinuxUnified => &[UnifiedCli],
    };
    priority
        .iter()
        .copied()
        .find(|source| sources.iter().any(|s| s.source == *source && s.present))
}
pub(super) fn route_text(route: &AgyIntentRoute) -> String {
    let method = match route.method {
        AgyIntentAuthMethod::Consumer => "Consumer 个人订阅",
        AgyIntentAuthMethod::Gcp => "GCP",
        AgyIntentAuthMethod::Business => "Business",
        AgyIntentAuthMethod::Unknown => "计费方式未知",
    };
    let license = match route.license {
        AgyIntentLicense::Payg => "Pay As You Go",
        AgyIntentLicense::Enterprise => "Enterprise",
        AgyIntentLicense::Unknown => "子类型未确认",
    };
    if route.method == AgyIntentAuthMethod::Consumer {
        return method.into();
    }
    format!(
        "{method} · {license} · 项目 {} · 地区 {}",
        route.project_id.as_deref().unwrap_or("未确认"),
        route.location.as_deref().unwrap_or("未确认")
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn row(alias: &str, id: &str, project: &str, active: bool) -> AccountEntry {
        serde_json::from_value(
            json!({"provider":"agy","alias":alias,"scope":null,"codex_home":null,
            "reauth_identity":id,"quota_identity":id,"email":"one@example.test","active":active,
            "auth_method":"gcp","project_id":project,"location":"us"}),
        )
        .unwrap()
    }
    #[test]
    fn regions_compare_supported_case_only_without_conflating_missing() {
        assert!(same_region(Some("EU"), Some("eu")));
        assert!(same_region(None, None));
        assert!(!same_region(Some("unsupported"), None));
        assert!(!same_region(Some("unsupported"), Some("unsupported")));
        assert!(!same_region(Some("EU"), Some("us")));
    }
    #[test]
    fn actual_source_priority_distinguishes_file_only_residual_keyring() {
        use acct_protocol::{AgyCredentialSource::*, AgyIntentSourcePresence};
        let sources = vec![
            AgyIntentSourcePresence {
                source: CredentialManager,
                present: true,
            },
            AgyIntentSourcePresence {
                source: UnifiedCli,
                present: true,
            },
            AgyIntentSourcePresence {
                source: UnifiedDesktop,
                present: true,
            },
        ];
        assert_eq!(
            selected_source(AgyIntentLayout::WindowsKeyring, &sources),
            Some(CredentialManager)
        );
        assert_eq!(
            selected_source(AgyIntentLayout::WindowsFileOnly, &sources),
            Some(UnifiedCli)
        );
        let mut residual_only = sources;
        residual_only[1].present = false;
        residual_only[2].present = false;
        assert_eq!(
            selected_source(AgyIntentLayout::WindowsFileOnly, &residual_only),
            None
        );
    }
    #[test]
    fn same_email_different_slot_and_route_do_not_match() {
        let source = row(
            "first",
            "11111111-1111-1111-1111-111111111111",
            "demo-one",
            true,
        );
        let target = row(
            "second",
            "22222222-2222-2222-2222-222222222222",
            "demo-two",
            false,
        );
        let selection = Selection::from_rows(&[source.clone(), target.clone()], &target).unwrap();
        assert!(!selection.same_selection(
            &Selection::from_rows(
                &[
                    row(
                        "first",
                        "33333333-3333-3333-3333-333333333333",
                        "demo-one",
                        true
                    ),
                    target.clone()
                ],
                &target
            )
            .unwrap()
        ));
        let mut changed = target.clone();
        changed.location = Some("eu".into());
        assert!(Selection::from_rows(&[source.clone(), changed], &target).is_none());
        let mut duplicate = source.clone();
        duplicate.reauth_identity = target.reauth_identity.clone();
        assert!(Selection::from_rows(&[duplicate, target.clone()], &target).is_none());
        let mut receipt = AgySwitchIntentAccount {
            alias: target.alias.clone(),
            credential_id: target.reauth_identity.clone(),
            owner: "a".repeat(64),
            email: target.email.clone(),
            saved: true,
            reauth_pending: false,
            route: AgyIntentRoute {
                method: AgyIntentAuthMethod::Gcp,
                project_id: target.project_id.clone(),
                location: target.location.clone(),
                license: AgyIntentLicense::Unknown,
            },
        };
        assert!(account_matches(&target, &receipt));
        assert!(route_text(&receipt.route).contains("子类型未确认"));
        receipt.route.license = AgyIntentLicense::Enterprise;
        assert!(account_matches(&target, &receipt)); // roster has no license field; actual receipt is authoritative
        assert!(route_text(&receipt.route).contains("Enterprise"));
        receipt.credential_id = source.reauth_identity;
        assert!(!account_matches(&target, &receipt));
    }
    #[test]
    fn unsaved_source_requires_verified_capture_not_only_email() {
        let mut source = row(
            "active",
            "11111111-1111-1111-1111-111111111111",
            "demo-one",
            true,
        );
        source.reauth_identity = None;
        source.quota_identity = None;
        let target = row(
            "spare",
            "22222222-2222-2222-2222-222222222222",
            "demo-two",
            false,
        );
        assert!(Selection::from_rows(&[source.clone(), target.clone()], &target).is_none());
        source.login_save_state = Some(acct_protocol::LoginSaveState::Unsaved);
        source.login_save_binding = Some("a".repeat(64));
        assert!(Selection::from_rows(&[source, target.clone()], &target).is_some());
        let mut pending = target;
        pending.active = true;
        pending.reauth_pending = Some(true);
        assert!(Selection::from_rows(std::slice::from_ref(&pending), &pending).is_some());
    }
}
