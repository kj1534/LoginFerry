//! Read-only resume lease inspection and one reviewed home release receipt.
//! Never includes the original turn text, private grant digest or native path.
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopResumeLeasePhase {
    Prepared,
    DispatchPending,
    Armed,
    AbortedBeforeNative,
    LaunchPending,
    Running,
    Ended,
    Released,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopResumeLeaseState {
    NoRecord,
    Active,
    BusyOrUnknown,
    PendingReview,
    PreviousBootReview,
    Unknown,
    Clear,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopResumeLeaseFailure {
    SupervisorStartFailed,
    SupervisorIdentityUnconfirmed,
    SelectionChanged,
    ProgramUnavailableOrChanged,
    GrantUnavailable,
    ReceiptOrNativeVersionChanged,
    ProcessBoundaryUnavailable,
    GrantFenceUnavailable,
    NativeSpawnUncertain,
    NativeProcessObservationUnknown,
    NativeExitNonzero,
    NativeReadbackUnknown,
}
/// Historical original location only; recorded PIDs can be reused and
/// must not be treated as authorization to stop a process by number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopResumeLeaseTarget {
    pub thread_id: String,
    pub turn_id: String,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_turn_id: Option<String>,
    /// Positive native completion only; independent of tree end or manual release.
    #[serde(default)]
    pub native_succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_release_eligible: Option<bool>,
    #[serde(default)]
    pub tree_ended: bool,
    /// Only present after the grant operation positively reported its disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_grant_released: Option<bool>,
    pub recorded_supervisor_pid: Option<u32>,
    pub recorded_child_pid: Option<u32>,
}
fn safe_identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
impl DesktopResumeLeaseTarget {
    pub fn valid(&self) -> bool {
        self.thread_id.len() == 36
            && safe_identifier(&self.thread_id, 36)
            && safe_identifier(&self.turn_id, 128)
            && self.created_at_unix > 0
            && self
                .observed_turn_id
                .as_ref()
                .is_none_or(|id| id != &self.turn_id && safe_identifier(id, 128))
            && (!self.native_succeeded
                || (self.grant_release_eligible != Some(false)
                    && self.tree_ended
                    && self.observed_turn_id.is_some()))
            && self.recorded_supervisor_pid.is_none_or(|pid| pid > 1)
            && self.recorded_child_pid.is_none_or(|pid| pid > 1)
    }
}

/// Evidence of dispatch, not a task completion or permission to repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopResumeDispatchState {
    NotStarted,
    SupervisorDispatched,
    NativeStarted,
    FollowUpObserved,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopResumeLeaseInspection {
    pub phase: Option<DesktopResumeLeasePhase>,
    #[serde(default)]
    pub failure: Option<DesktopResumeLeaseFailure>,
    #[serde(default)]
    pub target: Option<DesktopResumeLeaseTarget>,
    /// Some(true) confirms the reviewed new turn was observed; it does not
    /// establish that the follow-up completed successfully.
    #[serde(default)]
    pub follow_up_confirmed: Option<bool>,
    pub state: DesktopResumeLeaseState,
    pub review_binding: Option<String>,
    pub can_release: bool,
    pub requires_confirmed_stopped: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopResumeLeaseReleaseReceipt {
    pub review_binding: String,
    pub released: bool,
}
pub fn valid_desktop_resume_lease_binding(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn valid_desktop_resume_lease_inspection(value: &DesktopResumeLeaseInspection) -> bool {
    use DesktopResumeLeasePhase as P;
    use DesktopResumeLeaseState as S;
    let has_review = value
        .review_binding
        .as_deref()
        .is_some_and(valid_desktop_resume_lease_binding);
    if value.target.as_ref().is_some_and(|target| !target.valid())
        || (value.phase.is_none()
            && (value.target.is_some() || value.follow_up_confirmed.is_some()))
        || value.target.as_ref().is_some_and(|t| {
            (t.observed_turn_id.is_some() && value.follow_up_confirmed != Some(true))
                || (t.native_succeeded && !matches!(value.phase, Some(P::Ended | P::Released)))
        })
        || (value.phase == Some(P::AbortedBeforeNative) && value.follow_up_confirmed == Some(true))
    {
        return false;
    }
    if value.review_binding.is_some() != has_review || has_review != value.can_release {
        return false;
    }
    let terminal = matches!(
        value.phase,
        Some(P::Ended | P::Released | P::AbortedBeforeNative)
    );
    match value.state {
        S::NoRecord => {
            value.phase.is_none()
                && value.failure.is_none()
                && !has_review
                && !value.requires_confirmed_stopped
        }
        S::Clear => terminal && !has_review && !value.requires_confirmed_stopped,
        S::PendingReview => {
            value.phase.is_some()
                && has_review
                && value.requires_confirmed_stopped
                    == matches!(value.phase, Some(P::LaunchPending | P::Running))
        }
        S::PreviousBootReview => {
            value.phase.is_some() && has_review && !value.requires_confirmed_stopped
        }
        S::Active => value.phase.is_some() && !has_review,
        S::BusyOrUnknown | S::Unknown => {
            !has_review
                && (value.phase.is_some()
                    || (value.failure.is_none() && !value.requires_confirmed_stopped))
        }
    }
}
pub fn valid_desktop_resume_lease_release_receipt(
    value: &DesktopResumeLeaseReleaseReceipt,
) -> bool {
    value.released && valid_desktop_resume_lease_binding(&value.review_binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_review_can_authorize_release() {
        let mut value = DesktopResumeLeaseInspection {
            phase: Some(DesktopResumeLeasePhase::Running),
            failure: None,
            target: None,
            follow_up_confirmed: Some(false),
            state: DesktopResumeLeaseState::PendingReview,
            review_binding: Some("a".repeat(64)),
            can_release: true,
            requires_confirmed_stopped: true,
        };
        assert!(valid_desktop_resume_lease_inspection(&value));
        value.requires_confirmed_stopped = false;
        assert!(!valid_desktop_resume_lease_inspection(&value));
        value.state = DesktopResumeLeaseState::PreviousBootReview;
        assert!(valid_desktop_resume_lease_inspection(&value));
        value.state = DesktopResumeLeaseState::Active;
        assert!(!valid_desktop_resume_lease_inspection(&value));
        value.can_release = false;
        value.review_binding = None;
        assert!(valid_desktop_resume_lease_inspection(&value));
        value.state = DesktopResumeLeaseState::Clear;
        assert!(!valid_desktop_resume_lease_inspection(&value));
        value.phase = Some(DesktopResumeLeasePhase::AbortedBeforeNative);
        value.failure = Some(DesktopResumeLeaseFailure::ProgramUnavailableOrChanged);
        assert!(valid_desktop_resume_lease_inspection(&value));
    }
    #[test]
    fn release_receipt_is_not_arbitrary_or_a_task_completion() {
        let mut value = DesktopResumeLeaseReleaseReceipt {
            review_binding: "b".repeat(64),
            released: true,
        };
        assert!(valid_desktop_resume_lease_release_receipt(&value));
        value.released = false;
        assert!(!valid_desktop_resume_lease_release_receipt(&value));
        value.released = true;
        value.review_binding = "not-a-review".into();
        assert!(!valid_desktop_resume_lease_release_receipt(&value));
    }
}
