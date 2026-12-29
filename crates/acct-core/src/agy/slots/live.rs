//! Native login status is display evidence only. It may disprove a stale route
//! but it can never select, replace, verify or persist a saved credential.
use super::{parse_cli_token, AgyAccount, AgyOAuthTokenFile, AgyVault};
#[cfg(unix)]
use super::{AgyStore, AuthMethod, Path};
#[cfg(unix)]
use crate::process;

pub(crate) struct Live {
    pub(crate) account: Option<AgyAccount>,
    pub(crate) token: Option<AgyOAuthTokenFile>,
    pub(crate) slot: Option<String>,
    #[cfg(unix)]
    pub(crate) conflict: bool,
}

#[cfg(any(unix, test))]
#[derive(Debug, PartialEq, Eq)]
enum Channel {
    Consumer,
    Project(String, Option<String>),
    Conflict,
}

#[cfg(any(unix, test))]
fn identifier(value: &str) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':')))
    .then(|| value.to_owned())
}

#[cfg(any(unix, test))]
fn route(value: &str) -> Option<Channel> {
    let value = value.trim_end_matches('.');
    if value == "Google OAuth" {
        return Some(Channel::Consumer);
    }
    let data = value
        .strip_prefix("Project: ")
        .or_else(|| value.strip_prefix("project: "))
        .or_else(|| value.strip_prefix("GCP Project: "))
        .or_else(|| value.strip_prefix("Configured Google Cloud Project: "))?;
    let (id, location) = if let Some((id, location)) = data.split_once(", Location: ") {
        (id, Some(identifier(location)?))
    } else if let Some((id, location)) = data.split_once(" (location: ") {
        (id, Some(identifier(location.strip_suffix(')')?)?))
    } else {
        (data, None)
    };
    Some(Channel::Project(identifier(id)?, location))
}

#[cfg(any(unix, test))]
fn channel(text: &str, expected_email: &str) -> Option<Channel> {
    // Only accept a complete positive login line. Never infer a channel from
    // generic hints, cached project lists, quoted errors or stray log lines.
    let mut clean = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.next() == Some('[') {
            for code in chars.by_ref() {
                if ('@'..='~').contains(&code) {
                    break;
                }
            }
        } else {
            clean.push(ch);
        }
    }
    let mut lines = clean.lines().map(str::trim).filter(|s| !s.is_empty());
    let first = lines
        .next()?
        .strip_prefix("Logged in as ")?
        .trim_end_matches('.');
    let (who, label) = if let Some((who, label)) = first.split_once(" (") {
        (who, Some(label.strip_suffix(')')?))
    } else if let Some(channel) = route(first) {
        return Some(if lines.next().is_some() {
            Channel::Conflict
        } else {
            channel
        });
    } else {
        (first, None)
    };
    if who.contains('@') && !who.eq_ignore_ascii_case(expected_email) {
        return Some(Channel::Conflict);
    }
    let value = label.or_else(|| lines.next())?;
    if lines.next().is_some() {
        return Some(Channel::Conflict);
    }
    route(value)
}

#[cfg(unix)]
fn probe(
    binary: &Path,
    seconds: u64,
    store: &AgyStore<'_>,
    expected_email: &str,
) -> Option<Channel> {
    let mut command = process::command_for(binary.as_os_str());
    command
        .arg(super::gemini_flag(&store.paths.gemini_dir()))
        .args(["login", "--status"]);
    let (ok, stdout, stderr) =
        process::output_with_stderr(&mut command, "AGY login status", seconds.clamp(1, 3)).ok()?;
    if !ok {
        return None;
    }
    let parse = |raw: &[u8]| channel(std::str::from_utf8(raw).ok()?, expected_email);
    match (parse(&stdout), parse(&stderr)) {
        (Some(left), Some(right)) if left != right => Some(Channel::Conflict),
        (left, right) => left.or(right),
    }
}

impl Live {
    pub(crate) fn from_file(vault: &AgyVault, raw: Option<&[u8]>) -> Self {
        let token = raw.and_then(|bytes| parse_cli_token(bytes).ok());
        let slot = raw
            .zip(token.as_ref())
            .and_then(|(raw, token)| vault.active_slot(raw, token));
        Self {
            account: slot.and_then(|s| vault.select_account(&s.credential_id).ok()),
            token,
            slot: slot.map(|s| s.credential_id.clone()),
            #[cfg(unix)]
            conflict: false,
        }
    }

    #[cfg(unix)]
    pub(crate) fn observe(
        &mut self,
        store: &AgyStore<'_>,
        vault: &AgyVault,
        binary: &Path,
        seconds: u64,
    ) {
        let Some(token) = self.token.as_mut() else {
            return;
        };
        if !token.region_is_consistent() {
            self.conflict = true;
            self.account = None;
            self.slot = None;
            return;
        }
        // Consumer-only installations need no extra process. Probe mixed
        // identities and project credentials, where stale active labels matter.
        let mixed = self.account.as_ref().is_some_and(|account| {
            vault
                .credentials
                .iter()
                .any(|s| s.account_sub == account.sub && s.token_payload.is_business())
        });
        if !mixed && !token.is_business() && token.project_id.is_none() {
            return;
        }
        let Ok(_idle) = self
            .slot
            .as_deref()
            .map(|id| store.check_slot_idle(id))
            .transpose()
        else {
            return;
        };
        let Some(channel) = probe(binary, seconds, store, &token.id_token_email) else {
            return;
        };
        let saved = self
            .slot
            .as_deref()
            .and_then(|id| vault.slot(id))
            .map(|s| &s.token_payload);
        match channel {
            Channel::Conflict => {
                self.conflict = true;
                token.auth_method = None;
                token.project_id = None;
                token.location = None;
                token.extra.remove("region");
            }
            Channel::Consumer => {
                self.conflict =
                    token.is_business() || saved.is_some_and(AgyOAuthTokenFile::is_business);
                token.auth_method = Some(AuthMethod::Consumer);
                token.project_id = None;
                token.location = None;
                token.extra.remove("region");
            }
            Channel::Project(id, region) => {
                self.conflict = token.auth_method.is_some() && !token.is_business()
                    || token
                        .project_id
                        .as_ref()
                        .is_some_and(|project| *project != id)
                    || saved.is_some_and(|s| {
                        !s.is_business() || s.project_id.as_ref().is_some_and(|p| *p != id)
                    })
                    || region.as_deref().is_some_and(|observed| {
                        token
                            .effective_location()
                            .is_some_and(|expected| !observed.eq_ignore_ascii_case(expected))
                            || saved
                                .and_then(AgyOAuthTokenFile::effective_location)
                                .is_some_and(|expected| !observed.eq_ignore_ascii_case(expected))
                    });
                if !token.is_business() {
                    token.auth_method = Some(AuthMethod::Gcp);
                }
                token.project_id = Some(id);
                if region.is_some() || self.conflict {
                    token.location = region;
                    token.extra.remove("region");
                }
            }
        }
        if self.conflict {
            self.account = None;
            token.user_tier = None;
            token.id_token_email.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_login_only_and_no_assumptions_from_unknown_text() {
        let channel = |raw: &str| super::channel(raw, "user@example.test");
        assert!(matches!(
            channel("\x1b[32mLogged in as Google OAuth.\x1b[0m"),
            Some(Channel::Consumer)
        ));
        assert!(matches!(
            channel("Logged in as user@example.test (Google OAuth)."),
            Some(Channel::Consumer)
        ));
        assert!(
            matches!(channel("Logged in as fixture (Project: demo-1, Location: global)."),Some(Channel::Project(id,Some(region))) if id=="demo-1" && region=="global")
        );
        assert!(
            matches!(channel("Logged in as fixture.\nGCP Project: demo-1"),Some(Channel::Project(id,None)) if id=="demo-1")
        );
        assert_eq!(
            channel("Logged in as other@example.test (Project: demo-1, Location: global)."),
            Some(Channel::Conflict)
        );
        assert_eq!(
            channel("Logged in as Google OAuth.\nProject: demo-1"),
            Some(Channel::Conflict)
        );
        for raw in [
            "Google OAuth",
            "Not logged in as Google OAuth.",
            "Logged in as fixture.",
            "Logged in as fixture.\nLast Project: old",
            "Logged in as fixture.\nProject: A, Project: B",
            "Logged in as fixture (Project: ../test)",
        ] {
            assert!(channel(raw).is_none());
        }
    }
}
