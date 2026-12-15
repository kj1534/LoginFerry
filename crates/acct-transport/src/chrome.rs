//! Chrome profile discovery and safe deep-link opening.
//!
//! The desktop app opens the Antigravity console in the Chrome profile that owns the matching
//! Google account. Only `https` links on a small allowlist are opened, and only when they carry
//! no credential-bearing query or fragment.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Stdio,
};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    process::{self, hidden_command},
    redact,
};

/// Console opened when the caller names no URL.
pub const DEFAULT_URL: &str = "https://antigravity.google.com/";

/// One Chrome profile listed in `Local State`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromeProfileInfo {
    pub directory_name: String,
    pub display_name: String,
    pub email: Option<String>,
}

/// A request to open `url` in the Chrome profile that belongs to `email`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromeOpenRequest {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Outcome of an open attempt; `error_code` is machine-readable for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChromeOpenResult {
    pub ok: bool,
    pub message: String,
    pub profile: Option<ChromeProfileInfo>,
    pub error_code: Option<String>,
}

#[derive(Deserialize)]
struct ProfileEntry {
    name: Option<String>,
    user_name: Option<String>,
}

/// Read the Chrome profiles. A missing `Local State` file yields an empty list, not an error.
pub fn list_chrome_profiles(local_state: Option<&Path>) -> io::Result<Vec<ChromeProfileInfo>> {
    let default_path;
    let path = match local_state {
        Some(path) => path,
        None => {
            let Some(root) = env::var_os("LOCALAPPDATA") else {
                return Ok(Vec::new());
            };
            default_path = PathBuf::from(root).join("Google/Chrome/User Data/Local State");
            &default_path
        }
    };
    if acct_path_guard::checked_metadata(path, None)?.is_some_and(|meta| !meta.is_file()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular Chrome Local State file",
        ));
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    parse_profiles(&bytes)
}

fn parse_profiles(bytes: &[u8]) -> io::Result<Vec<ChromeProfileInfo>> {
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let state: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Chrome Local State"))?;
    let Some(cache) = state
        .pointer("/profile/info_cache")
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let mut profiles = Vec::new();
    for (directory, value) in cache {
        if !valid_directory(directory) {
            continue;
        }
        let Ok(entry) = ProfileEntry::deserialize(value) else {
            continue;
        };
        profiles.push(ChromeProfileInfo {
            directory_name: directory.clone(),
            display_name: entry
                .name
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| directory.clone()),
            email: entry
                .user_name
                .map(|email| email.trim().to_owned())
                .filter(|email| !email.is_empty()),
        });
    }
    profiles.sort_by(|a, b| a.directory_name.cmp(&b.directory_name));
    Ok(profiles)
}

/// A Chrome profile directory must be one plain path segment.
fn valid_directory(directory: &str) -> bool {
    let stem = directory
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    !device
        && !directory.trim().is_empty()
        && !directory.starts_with(' ')
        && !directory.ends_with(['.', ' '])
        && !directory.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
        && !directory.chars().any(char::is_control)
}

/// Pick the profile that owns `email`, or the explicit override directory.
///
/// Ambiguous matches are rejected rather than guessed: the user is asked to open the link in the
/// right account instead of the app picking one.
pub fn matching_profile<'a>(
    profiles: &'a [ChromeProfileInfo],
    email: &str,
    override_dir: Option<&str>,
) -> Option<&'a ChromeProfileInfo> {
    let email = email.trim();
    if email.is_empty() {
        return None;
    }
    let mut matching = profiles.iter().filter(|profile| {
        valid_directory(&profile.directory_name)
            && if let Some(override_dir) = override_dir {
                profile.directory_name.eq_ignore_ascii_case(override_dir)
            } else {
                profile
                    .email
                    .as_ref()
                    .is_some_and(|saved| saved.eq_ignore_ascii_case(email))
            }
    });
    let first = matching.next()?;
    (matching.next().is_none()
        && profiles
            .iter()
            .filter(|profile| {
                profile
                    .directory_name
                    .eq_ignore_ascii_case(&first.directory_name)
            })
            .nth(1)
            .is_none())
    .then_some(first)
}

/// Accept only allowlisted `https` links that carry no credentials.
///
/// The base policy — scheme, host allowlist, userinfo, port and the multi-pass decoding of
/// credential-bearing query and fragment parameters — lives in `acct_protocol`, so the desktop
/// app and this transport cannot drift apart. The value-level scan below stays here because a
/// token shape can sit in a path segment that no parameter rule covers.
pub fn safe_url(value: &str) -> Option<Url> {
    let url = acct_protocol::parse_safe_agy_action_url(value)?;
    if [url.query(), url.fragment()]
        .into_iter()
        .flatten()
        .any(has_sensitive_params)
    {
        return None;
    }
    Some(url)
}

fn has_sensitive_params(text: &str) -> bool {
    let mut decoded = text.replace('+', " ");
    for _ in 0..=4 {
        if redact::redact_token_values(&decoded) != decoded
            || decoded.split(['?', '&', '#', ';', '/']).any(|part| {
                let key = part.split_once('=').map_or(part, |(key, _)| key).trim();
                redact::credential_key(key)
            })
        {
            return true;
        }
        let Some(next) = redact::decode_escapes(&decoded) else {
            return false;
        };
        decoded = next;
    }
    true
}

fn failed(code: &str, message: &str) -> ChromeOpenResult {
    ChromeOpenResult {
        ok: false,
        message: message.into(),
        profile: None,
        error_code: Some(code.into()),
    }
}

/// Open `request.url` (or [`DEFAULT_URL`]) in the Chrome profile that matches `request.email`.
pub fn open_in_chrome_profile(
    request: &ChromeOpenRequest,
    override_dir: Option<&str>,
) -> ChromeOpenResult {
    let Some(url) = safe_url(request.url.as_deref().unwrap_or(DEFAULT_URL)) else {
        return failed("invalid_url", "Refusing to open this link in Chrome.");
    };
    let missing = || {
        failed(
            "profile_not_found",
            "No Chrome profile matches this account; copy the link and open it manually.",
        )
    };
    if request.email.trim().is_empty() {
        return missing();
    }
    let profiles = match list_chrome_profiles(None) {
        Ok(profiles) => profiles,
        Err(_) => {
            return failed(
                "chrome_profiles_unavailable",
                "Could not read the Chrome profiles.",
            )
        }
    };
    let Some(profile) = matching_profile(&profiles, &request.email, override_dir) else {
        return missing();
    };
    let Some(chrome) = chrome_executable() else {
        return failed("chrome_not_found", "Could not find chrome.exe.");
    };
    let mut command = crate::process::hidden_command(chrome);
    command
        .arg(format!("--profile-directory={}", profile.directory_name))
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if command.spawn().is_err() {
        return failed("chrome_launch_failed", "Could not start Chrome.");
    }
    ChromeOpenResult {
        ok: true,
        message: "Opened the link in Chrome.".into(),
        profile: Some(profile.clone()),
        error_code: None,
    }
}

fn chrome_executable() -> Option<PathBuf> {
    if let Some(executable) =
        process::find_application("chrome.exe", Some("Google/Chrome/Application"))
    {
        return Some(executable);
    }
    for root in ["HKCU", "HKLM"] {
        let key = format!(r"{root}\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe");
        let mut command = hidden_command(process::system_program("reg.exe", "reg.exe"));
        command.args(["query", &key, "/ve"]);
        let Ok(output) = process::run(command, 2) else {
            continue;
        };
        if !output.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some((_, path)) = line.split_once("REG_SZ") {
                let path = PathBuf::from(path.trim().trim_matches('"'));
                if path.is_absolute()
                    && path
                        .file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case("chrome.exe"))
                    && path.is_file()
                {
                    return Some(path);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(directory: &str, email: &str) -> ChromeProfileInfo {
        ChromeProfileInfo {
            directory_name: directory.into(),
            display_name: directory.into(),
            email: Some(email.into()),
        }
    }

    #[test]
    fn reads_profiles_from_local_state_and_skips_invalid_directories() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("Local State");
        let state = serde_json::json!({
            "profile": {
                "info_cache": {
                    "Profile 1": { "name": "Work", "user_name": " work@example.com " },
                    "Profile 2": { "name": "", "user_name": "" },
                    "../escape": { "name": "Evil", "user_name": "evil@example.com" },
                    "Trailing.": { "name": "Dot", "user_name": "dot@example.com" },
                    "Broken": "not an object"
                }
            }
        });
        let mut bytes = vec![0xef, 0xbb, 0xbf];
        bytes.extend(serde_json::to_vec(&state).unwrap());
        fs::write(&path, &bytes).unwrap();

        let profiles = list_chrome_profiles(Some(&path)).unwrap();
        assert_eq!(
            profiles,
            [
                ChromeProfileInfo {
                    directory_name: "Profile 1".into(),
                    display_name: "Work".into(),
                    email: Some("work@example.com".into()),
                },
                ChromeProfileInfo {
                    directory_name: "Profile 2".into(),
                    display_name: "Profile 2".into(),
                    email: None,
                },
            ]
        );
        assert!(list_chrome_profiles(Some(&temp.path().join("missing")))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn reports_invalid_local_state_instead_of_guessing() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("Local State");
        fs::write(&path, b"not json").unwrap();
        assert!(list_chrome_profiles(Some(&path)).is_err());
        fs::write(&path, b"{}").unwrap();
        assert!(list_chrome_profiles(Some(&path)).unwrap().is_empty());
    }

    #[test]
    fn matches_a_profile_by_email_case_insensitively() {
        let profiles = [
            profile("Profile 1", "work@example.com"),
            profile("Profile 2", "Home@Example.com"),
        ];
        assert_eq!(
            matching_profile(&profiles, " WORK@example.com ", None)
                .map(|p| p.directory_name.as_str()),
            Some("Profile 1")
        );
        assert_eq!(
            matching_profile(&profiles, "home@example.com", None)
                .map(|p| p.directory_name.as_str()),
            Some("Profile 2")
        );
        assert_eq!(
            matching_profile(&profiles, "work@example.com", Some("profile 2"))
                .map(|p| p.directory_name.as_str()),
            Some("Profile 2")
        );
        assert_eq!(matching_profile(&profiles, "", None), None);
        assert_eq!(
            matching_profile(&profiles, "missing@example.com", None),
            None
        );
    }

    #[test]
    fn an_override_must_name_a_profile_that_really_exists() {
        let profiles = [profile("Profile 1", "work@example.com")];
        assert_eq!(
            matching_profile(&profiles, "work@example.com", Some("profile 1"))
                .map(|profile| profile.directory_name.as_str()),
            Some("Profile 1"),
            "覆盖目录忽略大小写"
        );
        assert!(
            matching_profile(&profiles, "work@example.com", Some("Profile 9")).is_none(),
            "不存在的覆盖目录不得被采用"
        );
    }

    #[test]
    fn refuses_ambiguous_email_matches() {
        let profiles = [
            profile("Profile 1", "same@example.com"),
            profile("Profile 2", "same@example.com"),
        ];
        assert_eq!(matching_profile(&profiles, "same@example.com", None), None);
        assert_eq!(
            matching_profile(&profiles, "same@example.com", Some("Profile 2"))
                .map(|p| p.directory_name.as_str()),
            Some("Profile 2")
        );
    }

    #[test]
    fn accepts_only_allowlisted_https_links_without_credentials() {
        for url in [
            "https://antigravity.google.com/",
            "https://antigravity.google.com/usage?period=week",
            "https://accounts.google.com/signin",
            "https://accounts.google.com:443/signin#help",
            "https://myaccount.google.com/security?hl=en",
            "https://support.google.com/",
        ] {
            assert!(safe_url(url).is_some(), "{url} should be allowed");
        }
        for url in [
            "http://antigravity.google.com/",
            "https://antigravity.google.com:8443/",
            "https://evil.example.com/",
            "https://antigravity.google.com.evil.example/",
            "https://user:pass@antigravity.google.com/",
            "https://@antigravity.google.com/",
            "https://antigravity.google.com. /",
            "https://antigravity.google.com/\t",
            "https://antigravity.google.com/?access_token=fixture",
            "https://antigravity.google.com/?token=fixture",
            "https://antigravity.google.com/?key=fixture",
            "https://antigravity.google.com/?secret=fixture",
            "https://antigravity.google.com/?password=fixture",
            "https://antigravity.google.com/?refresh_token=fixture",
            "https://antigravity.google.com/#id_token=fixture",
            "https://antigravity.google.com/#token=fixture",
            "https://antigravity.google.com/#/route?code=fixture",
            "https://antigravity.google.com/#/route%3FRefreshToken%3Dfixture",
            "https://antigravity.google.com/#%2574oken%253Dfixture",
            "https://accounts.google.com/?x=1;id_token=fixture",
            "https://accounts.google.com/?login_hint=1%2F%2Ffixture",
            "https://accounts.google.com/?next=https%3A%2F%2Fexample.invalid%2F%3Fcookie%3Dfixture",
            "javascript:alert(1)",
            "not a url",
        ] {
            assert!(safe_url(url).is_none(), "{url} must be refused");
        }
    }

    #[test]
    fn rejects_unsafe_and_ambiguous_profile_directories() {
        for directory in [
            "..", "NUL.txt", "COM¹", "CONOUT$", " Profile", "C:drive", "a\\b", "a\"b", "a\0b",
        ] {
            assert!(!valid_directory(directory), "{directory}");
            let profiles = [profile(directory, "work@example.com")];
            assert!(matching_profile(&profiles, "work@example.com", Some(directory)).is_none());
        }
        let profiles = [
            profile("Profile 1", "home@example.com"),
            profile("profile 1", "work@example.com"),
        ];
        assert!(matching_profile(&profiles, "work@example.com", None).is_none());
        assert!(matching_profile(&profiles, "work@example.com", Some("Profile 1")).is_none());
        assert!(matching_profile(&profiles, "work@example.com", Some("")).is_none());
    }

    #[test]
    fn refuses_unsafe_links_before_launching_a_browser() {
        let request = ChromeOpenRequest {
            email: "work@example.com".into(),
            url: Some("https://evil.example.com/?access_token=fixture".into()),
        };
        let result = open_in_chrome_profile(&request, None);
        assert!(!result.ok);
        assert_eq!(result.error_code.as_deref(), Some("invalid_url"));
        assert!(!result.message.contains("fixture"));

        let missing_email = ChromeOpenRequest {
            email: " ".into(),
            url: None,
        };
        let result = open_in_chrome_profile(&missing_email, None);
        assert!(!result.ok);
        assert_eq!(result.error_code.as_deref(), Some("profile_not_found"));
    }
}
