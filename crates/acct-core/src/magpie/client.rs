use std::{
    collections::{hash_map::Entry, HashMap},
    path::Path,
    sync::Arc,
    time::Duration,
};

use chrono::DateTime;
use serde::Deserialize;
use serde_json::{Number, Value};
use url::{Host, Url};

use acct_protocol::{MagpieAnnotation, MagpieProviderQuota, MagpieWindow};

use crate::{paths::Paths, redact::redact_text, vault::read_bytes, CoreError};

pub struct Config {
    base: Url,
    name: Option<String>,
    key: Option<String>,
    secrets: Arc<[String]>,
}

#[derive(Deserialize)]
struct GatewayFile {
    gateways: Vec<GatewayEntry>,
}

#[derive(Deserialize)]
struct GatewayEntry {
    url: String,
    name: Option<String>,
    api_key: Option<String>,
}

impl Config {
    pub fn load(dir: &Path) -> Result<Self, CoreError> {
        let models = config_json(dir, "models.json")?
            .ok_or_else(|| invalid("Pi models.json is missing or invalid"))?;
        let auth = config_json(dir, "auth.json")?
            .ok_or_else(|| invalid("Pi auth.json is missing or invalid"))?;
        let mut config = Self::from_pi(models.pointer("/providers/magpie"), auth.get("magpie"))?;
        config.secrets = config.key.iter().cloned().collect();
        Ok(config)
    }

    pub fn load_all(paths: &Paths) -> Result<Vec<Self>, CoreError> {
        let mut configs = Vec::new();
        if let Some(bytes) = read_bytes(&paths.data_dir.join("magpie-gateways.toml"), true)? {
            let invalid_file = || invalid("Invalid magpie-gateways.toml");
            let file: GatewayFile =
                toml::from_str(std::str::from_utf8(&bytes).map_err(|_| invalid_file())?)
                    .map_err(|_| invalid_file())?;
            for entry in file.gateways {
                let key = entry.api_key.filter(|key| !key.is_empty());
                if key.as_ref().is_some_and(|key| {
                    !key.bytes()
                        .all(|byte| byte == b' ' || byte.is_ascii_graphic())
                }) {
                    return Err(invalid("Magpie api_key must contain only printable ASCII"));
                }
                configs.push(Self {
                    base: validate_base(&entry.url)?,
                    name: entry.name,
                    key,
                    secrets: Arc::default(),
                });
            }
        }

        let models = config_json(&paths.pi_agent_dir, "models.json")?;
        let auth = config_json(&paths.pi_agent_dir, "auth.json")?;
        let provider = models
            .as_ref()
            .and_then(|value| value.pointer("/providers/magpie"));
        let credentials = auth.as_ref().and_then(|value| value.get("magpie"));
        if provider.is_some() || credentials.is_some() {
            configs.push(Self::from_pi(provider, credentials)?);
        }

        // Keep TOML order and let later duplicate entries fill missing metadata.
        let secrets: Arc<[String]> = configs
            .iter()
            .filter_map(|config| config.key.clone())
            .collect();
        let mut indices: HashMap<Url, usize> = HashMap::new();
        let mut unique: Vec<Self> = Vec::new();
        for mut config in configs {
            match indices.entry(config.public_url()) {
                Entry::Occupied(entry) => {
                    let existing = &mut unique[*entry.get()];
                    existing.name = existing.name.take().or(config.name);
                    existing.key = existing.key.take().or(config.key);
                }
                Entry::Vacant(entry) => {
                    entry.insert(unique.len());
                    config.secrets = Arc::clone(&secrets);
                    unique.push(config);
                }
            }
        }
        Ok(unique)
    }

    fn from_pi(provider: Option<&Value>, credentials: Option<&Value>) -> Result<Self, CoreError> {
        let base = provider
            .and_then(|value| value.get("baseUrl"))
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Pi models.json is missing providers.magpie.baseUrl"))?;
        let key = credentials
            .and_then(|value| value.get("key"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|key| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic()))
            .ok_or_else(|| invalid("Pi auth.json is missing a usable magpie.key"))?;
        Ok(Self {
            base: validate_base(base)?,
            name: None,
            key: Some(key.into()),
            secrets: Arc::default(),
        })
    }

    fn public_url(&self) -> Url {
        public_url(self.base.clone())
    }

    pub fn gateway(&self) -> String {
        match self.key.as_deref() {
            Some(key) => redact_text(self.public_url().as_str(), &[key]),
            None => self.public_url().into(),
        }
    }

    pub(crate) fn matches_gateway(&self, gateways: &[Url]) -> bool {
        gateways.contains(&self.public_url())
    }

    pub fn gateway_name(&self) -> Option<String> {
        self.name.as_deref().map(|name| self.redact(name))
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        let secrets: Vec<_> = self.secrets.iter().map(String::as_str).collect();
        redact_text(text, &secrets)
    }

    pub fn client(&self, timeout_secs: u64) -> Client<'_> {
        self.client_with_timeout(Duration::from_secs(timeout_secs))
    }

    pub(crate) fn client_with_timeout(&self, timeout: Duration) -> Client<'_> {
        Client {
            config: self,
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(timeout))
                .max_redirects(0)
                .proxy(None)
                .build()
                .into(),
        }
    }

    pub(crate) fn redact_annotations(&self, annotations: &mut [MagpieAnnotation]) {
        for annotation in annotations {
            let redact = |text: &mut String| *text = self.redact(text);
            redact(&mut annotation.model);
            redact(&mut annotation.multiplier);
            annotation.promo_until.iter_mut().for_each(redact);
            annotation.note.iter_mut().for_each(redact);
        }
    }
}

fn public_url(mut gateway: Url) -> Url {
    gateway.set_query(None);
    gateway
}

pub(crate) fn parse_gateway_filter(raw: &str) -> Result<Url, CoreError> {
    validate_base(raw).map(public_url)
}

fn invalid(message: &str) -> CoreError {
    CoreError::InvalidConfig(message.into())
}

fn config_json(dir: &Path, name: &str) -> Result<Option<Value>, CoreError> {
    read_bytes(&dir.join(name), true)?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|_| invalid(&format!("Pi {name} is missing or invalid")))
        })
        .transpose()
}

fn validate_base(raw: &str) -> Result<Url, CoreError> {
    let raw = raw.trim();
    let mut url = Url::parse(raw).map_err(|_| invalid("Invalid Magpie gateway URL"))?;
    let authority = raw
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '\\', '?', '#']).next());
    if !url.username().is_empty()
        || url.password().is_some()
        || authority.is_some_and(|value| value.contains('@'))
    {
        return Err(invalid("Magpie gateway URL must not contain credentials"));
    }
    let local = match url.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Ipv4(ip)) => {
            let [a, b, ..] = ip.octets();
            ip.is_loopback() || ip.is_private() || a == 100 && (64..=127).contains(&b)
        }
        _ => false,
    };
    if url.host().is_none() || !(url.scheme() == "https" || url.scheme() == "http" && local) {
        return Err(invalid(
            "Magpie gateway must use HTTPS or a private or loopback HTTP address",
        ));
    }
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    url.set_fragment(None);
    Ok(url)
}

pub struct Client<'a> {
    config: &'a Config,
    agent: ureq::Agent,
}

impl Client<'_> {
    pub fn quotas(&self) -> Result<Vec<MagpieProviderQuota>, CoreError> {
        self.data("/magpie/quotas").map(|data| {
            data.iter()
                .map(|row| {
                    let text = |field| self.text(&row[field]);
                    let fallback =
                        |field, default: &str| text(field).unwrap_or_else(|| default.into());
                    let windows = row["windows"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|window| self.window(window))
                        .collect();
                    let error =
                        (!matches!(&row["error"], Value::Null | Value::Bool(false))).then(|| {
                            CoreError::CommandFailed("Magpie upstream quota unavailable".into())
                                .error_info()
                        });
                    MagpieProviderQuota {
                        provider: fallback("provider", "unknown"),
                        name: fallback("name", "unknown"),
                        kind: fallback("kind", "unknown"),
                        plan: text("plan"),
                        read_at: self.timestamp(&row["readAt"], &row["read_at"]),
                        windows,
                        error,
                    }
                })
                .collect()
        })
    }

    pub fn models(&self) -> Result<Vec<String>, CoreError> {
        self.data("/models").map(|data| {
            data.iter()
                .filter_map(|row| self.text(&row["id"]))
                .collect()
        })
    }

    fn data(&self, path: &str) -> Result<Vec<Value>, CoreError> {
        let mut endpoint = self.config.base.clone();
        endpoint.set_path(&format!("{}{path}", endpoint.path().trim_end_matches('/')));
        let mut request = self
            .agent
            .get(endpoint.as_str())
            .header("Accept", "application/json");
        if let Some(key) = &self.config.key {
            request = request.header("Authorization", format!("Bearer {key}"));
        }
        let mut response = request.call().map_err(|error| match error {
            ureq::Error::StatusCode(401 | 403) => {
                CoreError::CredentialInvalid("Magpie gateway rejected the credentials".into())
            }
            ureq::Error::StatusCode(status) => {
                self.failed(&format!("Magpie {path} request failed (HTTP {status})"))
            }
            ureq::Error::Timeout(_) => self.failed(&format!("Magpie {path} request timed out")),
            _ => self.failed(&format!("Magpie {path} request failed")),
        })?;
        // ureq returns redirects as responses when max_redirects is zero.
        if !response.status().is_success() {
            return Err(self.failed(&format!(
                "Magpie {path} request failed (HTTP {})",
                response.status().as_u16()
            )));
        }
        let body: Value = response
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_json()
            .map_err(|error| match error {
                ureq::Error::Timeout(_) => self.failed(&format!("Magpie {path} request timed out")),
                _ => self.failed(&format!(
                    "Magpie {path} response is unreadable or invalid JSON"
                )),
            })?;
        match body {
            Value::Object(mut object) => match object.remove("data") {
                Some(Value::Array(data)) if data.iter().all(Value::is_object) => Ok(data),
                _ => Err(self.failed(&format!("Invalid Magpie {path} data"))),
            },
            _ => Err(self.failed(&format!("Invalid Magpie {path} data"))),
        }
    }

    fn failed(&self, message: &str) -> CoreError {
        CoreError::CommandFailed(self.config.redact(message))
    }

    fn text(&self, value: &Value) -> Option<String> {
        let text = value.as_str()?.trim();
        if text.is_empty() {
            return None;
        }
        let text = self.config.redact(text);
        let clean: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        Some(clean)
    }

    fn timestamp(&self, camel: &Value, snake: &Value) -> Option<String> {
        [camel, snake]
            .into_iter()
            .filter_map(|value| self.text(value))
            .find(|text| DateTime::parse_from_rfc3339(text).is_ok())
    }

    fn window(&self, raw: &Value) -> Option<MagpieWindow> {
        let number = |field| {
            let value: &Value = &raw[field];
            let number = value
                .as_number()
                .cloned()
                .or_else(|| value.as_str()?.trim().parse::<Number>().ok())?;
            let display = number.to_string();
            (!self.config.secrets.iter().any(|key| display.contains(key))).then_some(number)
        };
        let used = number("used").or_else(|| number("amount"));
        let remaining = number("remaining");
        let limit = number("limit");
        if used.is_none() && remaining.is_none() && limit.is_none() {
            return None;
        }
        let display =
            self.text(&raw["display"])
                .unwrap_or_else(|| match (&remaining, &used, &limit) {
                    (Some(value), _, Some(limit)) | (None, Some(value), Some(limit)) => {
                        format!("{value} / {limit}")
                    }
                    (Some(value), _, _) | (_, Some(value), _) | (_, _, Some(value)) => {
                        value.to_string()
                    }
                    _ => String::new(),
                });
        Some(MagpieWindow {
            name: self.text(&raw["name"]).unwrap_or_else(|| "quota".into()),
            used,
            remaining,
            limit,
            unit: self.text(&raw["unit"]).unwrap_or_default(),
            display,
            resets_at: self.timestamp(&raw["resetsAt"], &raw["resets_at"]),
            aside: raw["aside"] == true,
        })
    }
}

#[cfg(test)]
mod tests;
