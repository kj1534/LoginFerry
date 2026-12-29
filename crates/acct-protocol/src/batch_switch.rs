//! Explicit two-phase switch on a single authenticated target.
use super::{AccountEntry, StateBackend};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundSwitch {
    pub from: AccountEntry,
    pub to: AccountEntry,
    pub state_backend: Option<StateBackend>,
}

/// The identifier conveys no OS or provider privilege. It can only select the
/// latest short-lived preparation belonging to the same target user.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSwitchReceipt {
    pub confirmation: String,
    pub binding: BoundSwitch,
    pub committed: bool,
}
pub fn valid_batch_confirmation(value: &str) -> bool {
    value.len() == 48
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
