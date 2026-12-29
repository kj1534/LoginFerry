//! Non-secret, structured AGY credential source disagreement evidence.
//! Never includes account identifiers, raw credential bytes or their hashes.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyCredentialSource {
    CredentialManager,
    UnifiedCli,
    UnifiedDesktop,
    LegacyCli,
    LegacyDesktop,
    NativeSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyConflictReason {
    InternalRegionConflict,
    RefreshGrantMismatch,
    SubjectMismatch,
    EmailMismatch,
    BillingRouteMismatch,
    ProjectMismatch,
    RegionMismatch,
    LicenseTypeMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyCredentialConflict {
    pub left: AgyCredentialSource,
    /// Absent when the conflict is internal to one source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<AgyCredentialSource>,
    pub reasons: Vec<AgyConflictReason>,
}

/// Keep existing canonical status error messages while allowing only the
/// bounded, enum-only source conflict details. Older callers receive the same
/// safe error classification. Other provider details are intentionally dropped.
pub fn agy_status_error_with_details(
    code: &str,
    details: Option<&serde_json::Value>,
) -> Option<crate::ErrorInfo> {
    let mut error = crate::agy_status_error(code)?;
    if code != crate::error_codes::PREFLIGHT_BLOCKED {
        return Some(error);
    }
    if let Some(raw) = details.and_then(|v| v.get("agy_conflicts")).filter(|v| {
        v.as_array().is_some_and(|rows| {
            !rows.is_empty()
                && rows.len() <= 8
                && rows.iter().all(|row| {
                    row.get("reasons")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|reasons| !reasons.is_empty() && reasons.len() <= 8)
                })
        })
    }) {
        if let Ok(conflicts) = serde_json::from_value::<Vec<AgyCredentialConflict>>(raw.clone()) {
            let valid = !conflicts.is_empty()
                && conflicts.len() <= 8
                && conflicts.iter().enumerate().all(|(i, c)| {
                    !c.reasons.is_empty()
                        && c.reasons.len() <= 8
                        && c.reasons
                            .iter()
                            .enumerate()
                            .all(|(i, r)| !c.reasons[..i].contains(r))
                        && match c.right {
                            None => c.reasons == [AgyConflictReason::InternalRegionConflict],
                            Some(right) => {
                                right != c.left
                                    && !c
                                        .reasons
                                        .contains(&AgyConflictReason::InternalRegionConflict)
                            }
                        }
                        && !conflicts[..i].iter().any(|prior| {
                            (prior.left == c.left && prior.right == c.right)
                                || (prior.right == Some(c.left) && c.right == Some(prior.left))
                        })
                });
            if valid {
                error.details = Some(serde_json::json!({"agy_conflicts":conflicts}));
            }
        }
    }
    Some(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_only_distinct_typed_source_evidence() {
        let internal = json!({"left":"unified_cli","reasons":["internal_region_conflict"]});
        let pair =
            json!({"left":"unified_cli","right":"unified_desktop","reasons":["subject_mismatch"]});
        let check = |rows| {
            agy_status_error_with_details(
                crate::error_codes::PREFLIGHT_BLOCKED,
                Some(&json!({"agy_conflicts":rows,"ignored":"synthetic-secret"})),
            )
            .unwrap()
        };
        let valid = check(vec![internal.clone(), pair.clone()]);
        assert!(valid.details.is_some());
        assert!(!serde_json::to_string(&valid)
            .unwrap()
            .contains("synthetic-secret"));
        for rows in [
            vec![internal.clone(), internal],
            vec![
                pair.clone(),
                json!({"left":"unified_desktop","right":"unified_cli","reasons":["email_mismatch"]}),
            ],
            vec![
                json!({"left":"unified_cli","right":"unified_cli","reasons":["subject_mismatch"]}),
            ],
            vec![
                json!({"left":"unified_cli","right":"unified_desktop","reasons":["internal_region_conflict"]}),
            ],
            vec![
                json!({"left":"unified_cli","right":"unified_desktop","reasons":["subject_mismatch"],"value":"synthetic-secret"}),
            ],
        ] {
            assert!(check(rows).details.is_none());
        }
    }
}
