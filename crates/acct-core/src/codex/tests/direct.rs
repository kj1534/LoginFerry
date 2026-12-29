use super::*;
use crate::codex::{headless::Headless, quota::direct::query_with};
use acct_protocol::{error_codes as codes, CodexQuotaSource};

#[test]
fn malformed_usage_is_never_promoted_to_a_full_reset_window() {
    let f = Fixture::new(StateBackend::Json);
    for percent in [json!(-1), json!(101), json!(0), json!(100)] {
        let rows = query_with(Some(&f.service), None, &["Beta".into()], Duration::from_secs(5),
            |_, _, _, _| Ok(json!({
                "rate_limit": {"allowed":true,
                    "primary_window":{"used_percent":percent,"limit_window_seconds":18000,"reset_after_seconds":18000},
                    "secondary_window":{"used_percent":10,"limit_window_seconds":604800,"reset_after_seconds":10000}}
            }))).unwrap();
        let actual = rows[0].windows.five_hour.as_ref().map(|w| w.remaining_pct);
        match percent.as_i64().unwrap() {
            0 => assert_eq!(actual, Some(100.0)),
            100 => assert_eq!(actual, Some(0.0)),
            _ => assert_eq!(actual, None),
        }
        assert_eq!(
            rows[0].windows.seven_day.as_ref().unwrap().remaining_pct,
            90.0
        );
    }
}

#[test]
fn invalid_reset_at_and_contradictory_limits_cannot_certify_a_reset() {
    let f = Fixture::new(StateBackend::Json);
    for invalid in [
        json!({"reset_at":"invalid"}),
        json!({"reset_at":i64::MAX}),
        json!({"reset_after_seconds":-1}),
        json!({"reset_after_seconds":"1"}),
    ] {
        let mut primary = json!({"used_percent":0,"limit_window_seconds":18000});
        primary
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        let rows = query_with(
            Some(&f.service),
            None,
            &["Beta".into()],
            Duration::from_secs(5),
            |_, _, _, _| {
                Ok(json!({
                    "rate_limit":{"allowed":true,"primary_window":primary,
                        "secondary_window":{"used_percent":10,"limit_window_seconds":604800}}
                }))
            },
        )
        .unwrap();
        assert!(rows[0].windows.five_hour.is_none());
    }
    let rows = query_with(
        Some(&f.service),
        None,
        &["Beta".into()],
        Duration::from_secs(5),
        |_, _, _, _| {
            Ok(json!({
                "rate_limit":{"allowed":true,"limit_reached":true,
                    "primary_window":{"used_percent":0,"limit_window_seconds":18000},
                    "secondary_window":{"used_percent":10,"limit_window_seconds":604800}}
            }))
        },
    )
    .unwrap();
    assert_eq!(rows[0].ordinary_usage_allowed, Some(false));
}

#[test]
fn direct_saved_account_uses_only_its_snapshot_and_never_installs_a_login() {
    let f = Fixture::new(StateBackend::Json);
    let before = f.targets();
    let rows = query_with(Some(&f.service), None, &["Beta".into()], Duration::from_secs(5),
        |url, id, token, _| {
            assert_eq!(id.account_id, "beta");
            assert_eq!(token, "synthetic-access-1");
            Ok(match url {
                "https://chatgpt.com/backend-api/wham/usage" => json!({
                    "account_id":"beta", "user_id":"user-beta","plan_type":"pro",
                    "rate_limit":{"allowed":false,
                        "primary_window":{"used_percent":95, "limit_window_seconds":604800,"reset_at":4102444800_i64},
                        "secondary_window":{"used_percent":23, "limit_window_seconds":18000,"reset_after_seconds":90}},
                    "rate_limit_reset_credits":{"available_count":1}
                }),
                "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits" => json!({
                    "available_count":1, "credits":[{"id":"omit-this-id","status":"available","title":"Reset","expires_at":"2026-12-25T00:00:00Z"}]
                }),
                _ => panic!("unexpected request"),
            })
        }).unwrap();
    assert!(before == f.targets());
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.alias, "Beta");
    assert_eq!(row.quota_identity.as_deref(), Some(f.b.as_str()));
    assert_eq!(row.source, CodexQuotaSource::LiveHttp);
    assert_eq!(row.ordinary_usage_allowed, Some(false));
    assert_eq!(row.plan.as_deref(), Some("pro"));
    assert_eq!(row.windows.seven_day.as_ref().unwrap().remaining_pct, 5.0);
    let five_hour = row.windows.five_hour.as_ref().unwrap();
    assert_eq!(five_hour.remaining_pct, 77.0);
    assert_eq!(five_hour.reset_in_secs, Some(90));
    let credits = row.rate_limit_reset_credits.as_ref().unwrap();
    assert_eq!(credits.available_count, 1);
    assert_eq!(
        credits.credits.as_ref().unwrap()[0].expires_at.as_deref(),
        Some("2026-12-25T00:00:00Z")
    );
    let output = serde_json::to_string(row).unwrap();
    assert!(!output.contains("omit-this-id") && !output.contains("synthetic-"));
}

#[test]
fn direct_unknown_or_mismatched_accounts_never_return_another_accounts_quota() {
    let f = Fixture::new(StateBackend::Json);
    let budget = Duration::from_secs(1);
    let unknown = query_with(
        Some(&f.service),
        None,
        &["Beta".into(), "unknown".into()],
        budget,
        |_, _, _, _| panic!("validate all selectors before reading quota"),
    );
    assert!(matches!(unknown, Err(CoreError::InvalidArgs(_))));
    for payload in [
        json!({"account_id":"alpha"}),
        json!({"user_id":"user-alpha"}),
    ] {
        let rows = query_with(
            Some(&f.service),
            None,
            &["Beta".into()],
            budget,
            |_, _, _, _| Ok(payload.clone()),
        )
        .unwrap();
        assert_eq!(
            rows[0].error.as_ref().unwrap().code,
            codes::CREDENTIAL_INVALID
        );
        assert!(rows[0].snapshot_at.is_none());
    }
    let mut vault = f.service.store().load().unwrap();
    let wrong = vault.accounts[&f.a].auth.clone();
    vault.accounts.get_mut(&f.b).unwrap().auth = wrong;
    f.service.store().save(&vault).unwrap();
    let rows = query_with(
        Some(&f.service),
        None,
        &["Beta".into()],
        budget,
        |_, _, _, _| panic!("wrong vault owner"),
    )
    .unwrap();
    assert_eq!(
        rows[0].error.as_ref().unwrap().code,
        codes::CREDENTIAL_INVALID
    );
}

#[test]
fn direct_unrelated_broken_login_does_not_block_a_saved_account() {
    let f = Fixture::new(StateBackend::Json);
    fs::write(f.service.home.join("auth.json"), b"bad ambient login").unwrap();
    let before = f.targets();
    let rows = query_with(
        Some(&f.service),
        None,
        &["Beta".into()],
        Duration::from_secs(1),
        |_, id, _, _| {
            assert_eq!(id.account_id, "beta");
            Ok(json!({"rate_limit":{"allowed":false}}))
        },
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].error.is_none() && rows[0].ordinary_usage_allowed == Some(false));
    assert!(before == f.targets());
}

#[test]
fn direct_headless_missing_login_is_a_row_error() {
    let f = Fixture::new(StateBackend::Json);
    let headless = Headless::new(
        &f.tmp.path().join("slots"),
        &f.service.data,
        &f.service.home,
    )
    .unwrap();
    headless.init_headless_dir("isolated").unwrap();
    let rows = query_with(
        None,
        Some(&headless),
        &["isolated".into()],
        Duration::from_secs(1),
        |_, _, _, _| panic!("there is no token"),
    )
    .unwrap();
    assert_eq!(
        rows[0].error.as_ref().unwrap().code,
        codes::CREDENTIAL_INVALID
    );
}
