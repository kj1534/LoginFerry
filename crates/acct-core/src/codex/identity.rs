use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::CoreError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub user_id: String,
    pub account_id: String,
    pub email: String,
    pub plan: String,
}

impl Identity {
    pub fn owner(&self) -> String {
        owner_sha256(&self.user_id, &self.account_id)
    }
}

pub fn owner_sha256(user_id: &str, account_id: &str) -> String {
    let compact = serde_json::to_vec(&[user_id, account_id]).expect("strings serialize");
    format!("{:x}", Sha256::digest(compact))
}

fn nonempty(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn claim(value: &Value, default: &str) -> String {
    if truthy(value) {
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    } else {
        default.into()
    }
}

pub fn parse_auth(raw: &[u8]) -> Result<Identity, CoreError> {
    fn parse(raw: &[u8]) -> Option<Identity> {
        let obj: Value = crate::vault::decode_json(raw, "authentication").ok()?;
        let tokens = &obj["tokens"];
        if obj
            .get("auth_mode")
            .is_some_and(|mode| mode != "chatgpt" && mode != "chatgptAuthTokens")
        {
            return None;
        }
        nonempty(&tokens["access_token"])?;
        nonempty(&tokens["refresh_token"])?;
        let payload = nonempty(&tokens["id_token"])?.split('.').nth(1)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .or_else(|_| URL_SAFE.decode(payload))
            .ok()?;
        let claims: Value = serde_json::from_slice(&bytes).ok()?;
        let auth = &claims["https://api.openai.com/auth"];
        let account = if truthy(&tokens["account_id"]) {
            &tokens["account_id"]
        } else {
            &auth["chatgpt_account_id"]
        };
        Some(Identity {
            user_id: nonempty(&auth["chatgpt_user_id"])?.into(),
            account_id: nonempty(account)?.into(),
            email: claim(&claims["email"], "未命名账号"),
            plan: claim(&auth["chatgpt_plan_type"], ""),
        })
    }
    parse(raw).ok_or_else(|| {
        CoreError::CredentialInvalid(
            "Unsupported authentication file. Use a complete auth.json from a ChatGPT login."
                .into(),
        )
    })
}

/// Compare grants only inside the local account manager. Never expose a
/// refresh token or its digest as a selectable or cacheable identity.
pub(crate) fn same_refresh_grant(left: &[u8], right: &[u8]) -> Result<bool, CoreError> {
    // The refresh grant, not the mutable account/workspace metadata, determines
    // whether these profiles compete for the same provider authorization.
    let left: Value = crate::vault::decode_json(left, "authentication")?;
    let right: Value = crate::vault::decode_json(right, "authentication")?;
    Ok(nonempty(&left["tokens"]["refresh_token"])
        .zip(nonempty(&right["tokens"]["refresh_token"]))
        .is_some_and(|(left, right)| left == right))
}

pub fn refreshed_at(raw: &[u8]) -> DateTime<Utc> {
    known_refreshed_at(raw).unwrap_or(DateTime::UNIX_EPOCH)
}

pub(crate) fn known_refreshed_at(raw: &[u8]) -> Option<DateTime<Utc>> {
    crate::vault::decode_json::<Value>(raw, "authentication")
        .ok()
        .and_then(|obj| DateTime::parse_from_rfc3339(obj["last_refresh"].as_str()?).ok())
        .map(|time| time.to_utc())
}
