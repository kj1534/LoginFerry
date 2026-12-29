//! Install the desktop's matching offline archive or a published `acct` release.
//!
//! The archives are produced by `scripts/release/`: one `acct` binary per platform, published on
//! a GitHub Release together with `SHA256SUMS.txt`. This module resolves the repository, fetches
//! the sums and the platform archive over HTTPS, verifies the archive hash, extracts the binary
//! and installs it atomically. The network is confined to [`fetch_bytes`]; everything else runs
//! through the [`Transport`] so the whole flow is testable without network access.

mod notices;

use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    discovery::{self, DiscoveryCandidate, ProbeCandidateResult},
    peer_bootstrap::BootstrapPreflight,
    process, ExecOutput, NodeTarget, Transport, TransportError,
};

/// Release manifest listing one `<sha256>  <file>` line per asset.
const SUMS_ASSET: &str = "SHA256SUMS.txt";
/// The release ships one statically linked binary, so a download stays far below this.
const MAX_RELEASE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 64 * 1024;
const DOWNLOAD_TIMEOUT_SECS: u64 = 300;
/// Uploading a binary through `ssh` or `wsl` is slower than a probe but still bounded.
const INSTALL_TIMEOUT_SECS: u64 = 120;
/// The staged binary is executed once for verification, which must not stall the install.
const VERIFY_TIMEOUT_SECS: u64 = 30;
/// Redirect hops one release download may take before the address is treated as untrusted.
const MAX_REDIRECTS: u32 = 5;
/// Hosts a GitHub release download is served from, always over HTTPS.
const RELEASE_HOSTS: [&str; 4] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];
/// Release hosts also cover per-owner asset subdomains such as `<owner>.githubusercontent.com`.
const GITHUB_ASSET_HOST_SUFFIX: &str = ".githubusercontent.com";

/// Install the released `acct` binary on the candidate's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallAcctRequest {
    /// Machine to install on; its target selects the transport and the install directory.
    pub candidate: DiscoveryCandidate,
    /// Operating system of the target, as reported by a probe; inferred for local targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Architecture of the target, as reported by a probe; inferred for local targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// `owner/repo` of the GitHub Release; falls back to `ACCT_RELEASE_REPO` and the git remote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Release tag such as `v0.1.0`; `None` installs the latest release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// Outcome of a successful install, including the verification probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallAcctResult {
    /// Absolute path of the installed executable on the target machine.
    pub installed_path: String,
    /// Version reported by the target after installing, when the probe reports one.
    pub version: Option<String>,
    /// Post-install probe; always `ok` and `acct_available`.
    pub probe: ProbeCandidateResult,
    /// Release asset that was downloaded.
    pub asset: String,
    /// Verified SHA-256 of that asset, lowercase hex.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallAcctError {
    pub code: &'static str,
    pub message: String,
    pub technical_details: Box<crate::TechnicalDetails>,
}

impl From<TransportError> for InstallAcctError {
    fn from(error: TransportError) -> Self {
        let technical_details = error.technical_details();
        let (code, message) = match error {
            TransportError::Http { status: 404 | 410, .. } | TransportError::MissingReleaseAsset(_) => (
                "release_asset_unavailable",
                "找不到适用于此设备的 acct GitHub Release 资产。请确认仓库、版本和平台对应的资产已发布。",
            ),
            TransportError::Http { .. } => ("download_failed", "下载 acct GitHub Release 资产失败。"),
            TransportError::CommandFailed { .. } => ("install_command_failed", "设备上的 acct 安装命令执行失败。"),
            _ => ("install_failed", technical_details.message.as_str()),
        };
        Self {
            code,
            message: message.into(),
            technical_details: Box::new(technical_details),
        }
    }
}

fn offline_dir() -> Option<PathBuf> {
    Some(
        env::current_exe()
            .ok()?
            .parent()?
            .join("offline")
            .join(env!("CARGO_PKG_VERSION")),
    )
}

fn bundled_file(dir: &Path, name: &str) -> bool {
    acct_path_guard::checked_metadata(&dir.join(name), None)
        .is_ok_and(|meta| meta.is_some_and(|m| m.is_file()))
}

/// Only look beside the running app, never in the current directory or on PATH.
pub fn bundled_asset(os: &str, arch: &str) -> Option<String> {
    let dir = offline_dir()?;
    let asset = asset_name(os, arch).ok()?;
    (bundled_file(&dir, asset) && bundled_file(&dir, SUMS_ASSET)).then(|| asset.to_owned())
}

/// Show the source that an untagged install would actually use.
pub fn install_source(os: &str, arch: &str, repo: Option<&str>) -> Option<String> {
    asset_name(os, arch).ok()?;
    if repo.is_none_or(|r| r.trim().is_empty()) && bundled_asset(os, arch).is_some() {
        return Some(format!("随附离线包 · acct {}", env!("CARGO_PKG_VERSION")));
    }
    resolve_release_repo(repo)
        .ok()
        .map(|repo| format!("GitHub · {repo}"))
}

/// A requested repository or tag always selects its own release.
pub fn install_acct<T: Transport + ?Sized>(
    transport: &T,
    request: InstallAcctRequest,
) -> Result<InstallAcctResult, TransportError> {
    install_with_source(transport, request, offline_dir().as_deref(), |url| {
        fetch_bytes(url, MAX_RELEASE_BYTES)
    })
}

/// Install `acct`, taking every download from `fetch`.
///
/// The closure receives an absolute HTTPS URL and returns the response body, so unit tests can
/// serve fixtures without network access.
pub fn install_remote_acct_with<T, F>(
    transport: &T,
    request: InstallAcctRequest,
    fetch: F,
) -> Result<InstallAcctResult, TransportError>
where
    T: Transport + ?Sized,
    F: Fn(&str) -> Result<Vec<u8>, TransportError>,
{
    install_with_source(transport, request, None, fetch)
}

/// Install only the package bundled beside the running application. Missing
/// or unreadable archives fail closed; never fall back to another release.
pub fn install_bundled_acct<T: Transport + ?Sized>(
    transport: &T,
    request: InstallAcctRequest,
) -> Result<InstallAcctResult, TransportError> {
    if request.repo.is_some() || request.tag.is_some() {
        return Err(TransportError::invalid_target(
            "bundled installation does not accept a repository or tag",
        ));
    }
    let bundled = offline_dir().ok_or_else(|| {
        TransportError::invalid_target("bundled archive directory is unavailable")
    })?;
    install_with_source(transport, request, Some(&bundled), |_| {
        Err(TransportError::invalid_target(
            "matching offline CLI archive is unavailable; no network fallback",
        ))
    })
}

/// Host enrollment installs only after proving the original scoped SSH session
/// and negotiated key trace independently for every remote write.
pub(crate) fn install_peer_acct<T: Transport + ?Sized>(
    transport: &T,
    request: InstallAcctRequest,
    scope: &BootstrapPreflight,
) -> Result<InstallAcctResult, TransportError> {
    if request.candidate.target != scope.node().target
        || request.os.as_deref() != Some(scope.os())
        || request.arch.as_deref() != Some(scope.arch())
    {
        return Err(TransportError::invalid_target(
            "The scoped install target changed",
        ));
    }
    if request.repo.is_none() && request.tag.is_none() {
        let bundled = offline_dir().ok_or_else(|| {
            TransportError::invalid_target("bundled archive directory is unavailable")
        })?;
        install_with_source_guarded(transport, request, Some(&bundled), Some(scope), |_| {
            Err(TransportError::invalid_target(
                "matching offline CLI archive is unavailable; no network fallback",
            ))
        })
    } else {
        install_with_source_guarded(transport, request, None, Some(scope), |url| {
            fetch_bytes(url, MAX_RELEASE_BYTES)
        })
    }
}

fn install_with_source<T, F>(
    transport: &T,
    request: InstallAcctRequest,
    bundled: Option<&Path>,
    fetch: F,
) -> Result<InstallAcctResult, TransportError>
where
    T: Transport + ?Sized,
    F: Fn(&str) -> Result<Vec<u8>, TransportError>,
{
    install_with_source_guarded(transport, request, bundled, None, fetch)
}

fn install_with_source_guarded<T, F>(
    transport: &T,
    request: InstallAcctRequest,
    bundled: Option<&Path>,
    scope: Option<&BootstrapPreflight>,
    fetch: F,
) -> Result<InstallAcctResult, TransportError>
where
    T: Transport + ?Sized,
    F: Fn(&str) -> Result<Vec<u8>, TransportError>,
{
    let target = &request.candidate.target;
    target.validate()?;
    let os = resolve_os(target, request.os.as_deref())?;
    if os == crate::WSL_WINDOWS && !matches!(target, NodeTarget::Ssh { .. }) {
        return Err(TransportError::invalid_target(
            "Windows via WSL requires an SSH host",
        ));
    }
    let arch = resolve_arch(target, request.arch.as_deref())?;
    let asset = asset_name(&os, &arch)?;
    let tag = request
        .tag
        .as_deref()
        .map(validate_tag)
        .transpose()?
        .map(str::to_owned);

    let local = bundled.filter(|dir| {
        tag.is_none()
            && request
                .repo
                .as_deref()
                .is_none_or(|repo| repo.trim().is_empty())
            && bundled_file(dir, asset)
            && bundled_file(dir, SUMS_ASSET)
    });
    let repo = if local.is_some() {
        None
    } else {
        Some(resolve_release_repo(request.repo.as_deref())?)
    };
    let read = |name: &str, limit| {
        if let Some(dir) = local {
            let path = dir.join(name);
            check_install_path(&path)?;
            read_bounded(fs::File::open(path)?, limit)
        } else {
            fetch(&release_url(
                repo.as_deref().expect("release repo"),
                tag.as_deref(),
                name,
            ))
        }
    };
    let sums = read(SUMS_ASSET, MAX_SUMS_BYTES as u64)?;
    if sums.len() > MAX_SUMS_BYTES {
        return Err(TransportError::protocol(
            "SHA256SUMS.txt exceeds the download limit",
            "",
        ));
    }
    let expected = expected_sha256(&sums, asset)?;
    let archive = read(asset, MAX_RELEASE_BYTES)?;
    if archive.len() as u64 > MAX_RELEASE_BYTES {
        return Err(TransportError::protocol(
            format!("{asset} exceeds the download limit"),
            "",
        ));
    }
    let sha256 = sha256_hex(&archive);
    if sha256 != expected {
        return Err(TransportError::protocol(
            format!("{asset} failed SHA-256 verification (expected {expected}, got {sha256})"),
            "",
        ));
    }

    let files = extract_release(asset, &archive)?;
    let installed_path = install_release(transport, target, &os, &files, &sha256, scope)?;
    let probe = verify_install(transport, &request.candidate, &installed_path, &os)?;
    Ok(InstallAcctResult {
        installed_path,
        version: probe
            .acct_version
            .clone()
            .or_else(|| local.map(|_| format!("acct {}", env!("CARGO_PKG_VERSION")))),
        probe,
        asset: asset.to_owned(),
        sha256,
    })
}

/// Operating system to pick an asset for: explicit hint, or the local platform.
fn resolve_os(target: &NodeTarget, requested: Option<&str>) -> Result<String, TransportError> {
    let os = requested.map(str::to_owned).or_else(|| match target {
        NodeTarget::Local => Some(env::consts::OS.to_owned()),
        // A WSL distribution is always Linux.
        NodeTarget::Wsl { .. } => Some("linux".to_owned()),
        NodeTarget::Ssh { .. } => None,
    });
    os.map(|os| os.trim().to_ascii_lowercase())
        .filter(|os| !os.is_empty())
        .ok_or_else(|| {
            TransportError::invalid_target(
                "the operating system of the target is unknown; probe the device first",
            )
        })
}

/// Architecture to pick an asset for: explicit hint, or the local platform.
fn resolve_arch(target: &NodeTarget, requested: Option<&str>) -> Result<String, TransportError> {
    let arch = requested.map(str::to_owned).or_else(|| match target {
        NodeTarget::Local => Some(env::consts::ARCH.to_owned()),
        NodeTarget::Wsl { .. } | NodeTarget::Ssh { .. } => None,
    });
    arch.map(|arch| arch.trim().to_ascii_lowercase())
        .filter(|arch| !arch.is_empty())
        .ok_or_else(|| {
            TransportError::invalid_target(
                "the architecture of the target is unknown; probe the device first",
            )
        })
}

fn normalize_arch(arch: &str) -> &str {
    match arch {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

/// Release asset that carries the `acct` binary for one platform.
fn asset_name(os: &str, arch: &str) -> Result<&'static str, TransportError> {
    let os = os.trim().to_ascii_lowercase();
    let arch = arch.trim().to_ascii_lowercase();
    let arch = normalize_arch(&arch);
    let asset = match (os.as_str(), arch) {
        ("linux" | "wsl", "x86_64") => "acct-x86_64-unknown-linux-musl.tar.gz",
        ("linux" | "wsl", "aarch64") => "acct-aarch64-unknown-linux-musl.tar.gz",
        ("windows" | crate::WSL_WINDOWS, "x86_64") => "acct-x86_64-pc-windows-msvc.zip",
        ("windows" | crate::WSL_WINDOWS, "aarch64") => "acct-aarch64-pc-windows-msvc.zip",
        _ => {
            return Err(TransportError::invalid_target(format!(
                "no prebuilt acct release for {os}/{arch}; supported platforms are linux \
                 x86_64, linux aarch64, windows x86_64 and windows aarch64"
            )))
        }
    };
    Ok(asset)
}

/// Release repository: explicit preference, environment, then the git `origin` remote.
fn resolve_release_repo(explicit: Option<&str>) -> Result<String, TransportError> {
    let from_env = env::var_os("ACCT_RELEASE_REPO").map(|repo| repo.to_string_lossy().into_owned());
    let remote = [explicit, from_env.as_deref()]
        .into_iter()
        .flatten()
        .all(|repo| repo.trim().is_empty())
        .then(git_origin_remote)
        .flatten();
    configured_repo(explicit, from_env.as_deref(), remote.as_deref())
}

fn configured_repo(
    explicit: Option<&str>,
    env_value: Option<&str>,
    git_remote: Option<&str>,
) -> Result<String, TransportError> {
    for candidate in [explicit, env_value].into_iter().flatten() {
        if !candidate.trim().is_empty() {
            return validate_repo(candidate);
        }
    }
    if let Some(repo) = git_remote.and_then(parse_github_remote) {
        return Ok(repo);
    }
    Err(TransportError::invalid_target(
        "GitHub Release repository is not configured; set release_repo in preferences or \
         ACCT_RELEASE_REPO",
    ))
}

/// Accept only `owner/repo` with characters that are safe inside a URL path.
fn validate_repo(repo: &str) -> Result<String, TransportError> {
    let invalid = || {
        TransportError::invalid_target(
            "the GitHub Release repository must be written as owner/repo",
        )
    };
    let repo = repo.trim().trim_end_matches('/');
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid());
    };
    let safe = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && !matches!(part, "." | "..")
            && part
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    };
    if !safe(owner) || !safe(name) {
        return Err(invalid());
    }
    Ok(format!("{owner}/{name}"))
}

/// Read the `origin` remote, which is where a checkout usually publishes from.
fn git_origin_remote() -> Option<String> {
    let mut command = process::hidden_command("git");
    command.args(["remote", "get-url", "origin"]);
    let output = process::run(command, 10).ok()?;
    if !output.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

/// Parse a GitHub remote URL into `owner/repo`; other hosts are ignored.
fn parse_github_remote(remote: &str) -> Option<String> {
    let path = [
        "https://github.com/",
        "http://github.com/",
        "ssh://git@github.com/",
        "git@github.com:",
        "github.com/",
    ]
    .into_iter()
    .find_map(|prefix| remote.trim().strip_prefix(prefix))?;
    validate_repo(path).ok()
}

fn validate_tag(tag: &str) -> Result<&str, TransportError> {
    let tag = tag.trim();
    let valid = !tag.is_empty()
        && !tag.starts_with(['-', '.'])
        && tag
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if valid {
        Ok(tag)
    } else {
        Err(TransportError::invalid_target("invalid release tag"))
    }
}

/// GitHub Release download URL for one asset, latest when no tag is pinned.
fn release_url(repo: &str, tag: Option<&str>, file: &str) -> String {
    match tag {
        Some(tag) => format!("https://github.com/{repo}/releases/download/{tag}/{file}"),
        None => format!("https://github.com/{repo}/releases/latest/download/{file}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Read the expected hash of `asset` from `SHA256SUMS.txt`.
fn expected_sha256(sums: &[u8], asset: &str) -> Result<String, TransportError> {
    let text = std::str::from_utf8(sums)
        .map_err(|_| TransportError::protocol("SHA256SUMS.txt is not valid UTF-8", ""))?;
    let mut found = None;
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}');
        let Some((hash, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        // `sha256sum -b` marks binary mode with a leading `*`.
        if name.trim().trim_start_matches('*') != asset {
            continue;
        }
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(TransportError::protocol(
                format!("SHA256SUMS.txt has an invalid hash for {asset}"),
                "",
            ));
        }
        if found.replace(hash).is_some() {
            return Err(TransportError::protocol(
                format!("SHA256SUMS.txt lists {asset} more than once"),
                "",
            ));
        }
    }
    found.ok_or_else(|| {
        TransportError::MissingReleaseAsset(format!("SHA256SUMS.txt does not list {asset}"))
    })
}

/// Fetch one release file over HTTPS, checking every redirect target before following it.
fn fetch_bytes(url: &str, limit: u64) -> Result<Vec<u8>, TransportError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS)))
        .https_only(true)
        // Redirects are followed by hand, so each hop's host is allowlisted before it is called.
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();
    let download_url = url;
    let mut url = Url::parse(download_url)
        .map_err(|_| TransportError::protocol(format!("invalid release URL {url}"), ""))?;
    for _ in 0..=MAX_REDIRECTS {
        ensure_release_host(&url)?;
        let mut response = agent.get(url.as_str()).call().map_err(|error| {
            TransportError::protocol(format!("could not download {download_url}: {error}"), "")
        })?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| {
                    TransportError::protocol(format!("{url} redirected without a location"), "")
                })?;
            url = url.join(location).map_err(|_| {
                TransportError::protocol(format!("{url} redirected to an invalid location"), "")
            })?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(TransportError::Http {
                message: format!("could not download {download_url}"),
                status,
            });
        }
        return response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|_| {
                TransportError::protocol(format!("could not read the download of {url}"), "")
            });
    }
    Err(TransportError::protocol(
        format!("{url} redirected more than {MAX_REDIRECTS} times"),
        "",
    ))
}

/// Accept only HTTPS URLs on the GitHub hosts a release download is served from.
fn ensure_release_host(url: &Url) -> Result<(), TransportError> {
    let host_allowed = url.host_str().is_some_and(|host| {
        RELEASE_HOSTS.contains(&host)
            || host
                .strip_suffix(GITHUB_ASSET_HOST_SUFFIX)
                .is_some_and(|owner| !owner.is_empty())
    });
    let allowed = url.scheme() == "https"
        && matches!(url.port(), None | Some(443))
        && url.username().is_empty()
        && url.password().is_none()
        && host_allowed;
    if allowed {
        Ok(())
    } else {
        Err(TransportError::protocol(
            format!("refusing to download the release from {url}"),
            "",
        ))
    }
}

const NOTICE_FILE: &str = "THIRD-PARTY-NOTICES.txt";
const NOTICE_MANIFEST: &str = "THIRD-PARTY-MANIFEST.json";
const LINUX_NOTICE: &str = "Rust-Linux-LICENSE.html";
const WINDOWS_NOTICE: &str = "Rust-Windows-LICENSE.html";
const WINDOWS_LAUNCHER: &str = "acct-scheduled.exe";
#[cfg(windows)]
const WINDOWS_INSTALL_LOCK: &str = ".acct-install.lock";
const MAX_NOTICE_BYTES: usize = 4 * 1024 * 1024;

/// A legacy archive contains just the executable. New releases include all four
/// notices at the root. Never use a path supplied by the archive as a destination.
#[derive(Default)]
struct ReleaseFiles {
    binary: Vec<u8>,
    companion: Option<Vec<u8>>,
    notices: std::collections::BTreeMap<&'static str, Vec<u8>>,
}

impl ReleaseFiles {
    fn check_entry(
        &self,
        name: &'static str,
        path: &str,
        size: usize,
    ) -> Result<&'static str, TransportError> {
        if size == 0 || size as u64 > MAX_RELEASE_BYTES {
            return Err(malformed_archive(
                "an entry is empty or exceeds the size limit",
            ));
        }
        if path.strip_prefix("./").unwrap_or(path) == name {
            if !self.binary.is_empty() {
                return Err(malformed_archive(
                    "the archive holds more than one acct binary",
                ));
            }
            return Ok(name);
        }
        if name == "acct.exe" && path == WINDOWS_LAUNCHER {
            if self.companion.is_some() {
                return Err(malformed_archive("the scheduler companion is duplicated"));
            }
            return Ok(WINDOWS_LAUNCHER);
        }
        let platform = if name == "acct" {
            LINUX_NOTICE
        } else {
            WINDOWS_NOTICE
        };
        let notice = ["LICENSE", NOTICE_FILE, NOTICE_MANIFEST, platform]
            .into_iter()
            .find(|&item| item == path)
            .ok_or_else(|| malformed_archive("unexpected archive entry"))?;
        if self.notices.contains_key(notice) || size > MAX_NOTICE_BYTES {
            return Err(malformed_archive(
                "a release notice is duplicated or too large",
            ));
        }
        Ok(notice)
    }

    fn add(&mut self, name: &'static str, bytes: Vec<u8>) -> Result<(), TransportError> {
        if matches!(name, "acct" | "acct.exe") {
            self.binary = bytes;
        } else if name == WINDOWS_LAUNCHER {
            self.companion = Some(bytes);
        } else {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| malformed_archive("a release notice is not UTF-8"))?;
            if text.trim().is_empty() || text.contains('\0') {
                return Err(malformed_archive(
                    "a release notice is empty or contains binary data",
                ));
            }
            self.notices.insert(name, bytes);
        }
        Ok(())
    }

    fn verify_notices(&self, runtime: &str) -> Result<(), TransportError> {
        if self.notices.is_empty() {
            return Ok(());
        }
        if self.notices.len() != 4 {
            return Err(malformed_archive("the release notices are incomplete"));
        }
        #[derive(Deserialize)]
        struct Summary {
            notices: DigestRecord,
            dependencies: Vec<Dependency>,
        }
        #[derive(Deserialize)]
        struct Dependency {
            copyright: Option<DigestRecord>,
        }
        #[derive(Deserialize)]
        struct DigestRecord {
            file: String,
            sha256: String,
        }
        let manifest: Summary = serde_json::from_slice(&self.notices[NOTICE_MANIFEST])
            .map_err(|_| malformed_archive("invalid third-party manifest"))?;
        // Hash each body only once, even if a manifest repeats the same record.
        let mut records = manifest
            .dependencies
            .iter()
            .filter_map(|entry| entry.copyright.as_ref())
            .filter(|record| record.file == runtime);
        if manifest.notices.file != NOTICE_FILE
            || manifest.notices.sha256 != sha256_hex(&self.notices[NOTICE_FILE])
            || records
                .next()
                .is_none_or(|record| record.sha256 != sha256_hex(&self.notices[runtime]))
            || records.next().is_some()
        {
            return Err(malformed_archive(
                "the release notices do not match the manifest",
            ));
        }
        Ok(())
    }
}

fn extract_release(asset: &str, archive: &[u8]) -> Result<ReleaseFiles, TransportError> {
    let (name, platform, files) = if asset.ends_with(".tar.gz") {
        ("acct", LINUX_NOTICE, extract_from_tar_gz(archive)?)
    } else if asset.ends_with(".zip") {
        ("acct.exe", WINDOWS_NOTICE, extract_from_zip(archive)?)
    } else {
        return Err(TransportError::invalid_target(format!(
            "unsupported release asset {asset}"
        )));
    };
    if files.binary.is_empty() {
        return Err(TransportError::protocol(
            format!("{asset} does not contain the acct binary `{name}` at the archive root"),
            "",
        ));
    }
    files.verify_notices(platform)?;
    Ok(files)
}

#[cfg(test)]
fn extract_acct_binary(asset: &str, archive: &[u8]) -> Result<Vec<u8>, TransportError> {
    Ok(extract_release(asset, archive)?.binary)
}

/// A release archive that is truncated, unsafe or inconsistent is never worth installing.
fn malformed_archive(reason: &str) -> TransportError {
    TransportError::protocol(
        format!("the acct release archive is not usable: {reason}"),
        "",
    )
}

/// Read a decoder to a clean end of stream, refusing anything over `limit`.
///
/// A truncated or corrupt stream surfaces as an error instead of a short buffer, so a partial
/// archive can never pass as a complete one.
fn read_bounded<R: Read>(mut reader: R, limit: u64) -> Result<Vec<u8>, TransportError> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(bytes),
            Ok(count) => {
                if bytes.len() as u64 + count as u64 > limit {
                    return Err(malformed_archive(
                        "the decompressed archive exceeds the size limit",
                    ));
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(malformed_archive(&format!(
                    "the archive could not be decompressed: {error}"
                )))
            }
        }
    }
}

/// Read the whole tar stream, including the two end markers and gzip trailer.
fn extract_from_tar_gz(archive: &[u8]) -> Result<ReleaseFiles, TransportError> {
    let mut gzip = flate2::bufread::GzDecoder::new(archive);
    let tar = read_bounded(&mut gzip, MAX_RELEASE_BYTES)?;
    if !gzip.into_inner().is_empty() {
        return Err(malformed_archive("unexpected data after the gzip stream"));
    }
    let mut offset = 0usize;
    let mut files = ReleaseFiles::default();
    let mut ended = false;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            // A tar archive ends with two zero records; anything after them is zero padding.
            let end = offset + 1024;
            if end > tar.len() || !tar[offset..end].iter().all(|byte| *byte == 0) {
                return Err(malformed_archive(
                    "the tar archive has no complete end-of-archive marker",
                ));
            }
            if !tar[end..].iter().all(|byte| *byte == 0) {
                return Err(malformed_archive(
                    "the tar archive holds data after its end",
                ));
            }
            ended = true;
            break;
        }
        let entry = tar_name(header)
            .ok_or_else(|| malformed_archive("a tar entry has an unreadable name"))?;
        let size = tar_size(header)
            .ok_or_else(|| malformed_archive("a tar entry has an unreadable size"))?;
        let data_start = offset + 512;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| malformed_archive("a tar entry declares an impossible size"))?;
        if data_end > tar.len() {
            return Err(malformed_archive(
                "a tar entry extends past the end of the archive",
            ));
        }
        offset = data_end + (512 - size % 512) % 512;
        if !matches!(header[156], b'0' | 0) {
            return Err(malformed_archive("only regular tar files are supported"));
        }
        let key = files.check_entry("acct", &entry, size)?;
        files.add(key, tar[data_start..data_end].to_vec())?;
    }
    if !ended {
        return Err(malformed_archive(
            "the tar archive ends without an end-of-archive marker",
        ));
    }
    Ok(files)
}

/// NUL-terminated name field, joined with the `ustar` prefix when present.
fn tar_name(header: &[u8]) -> Option<String> {
    fn field(bytes: &[u8]) -> Option<&str> {
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        if bytes[end..].iter().any(|&byte| byte != 0) {
            return None;
        }
        std::str::from_utf8(&bytes[..end]).ok()
    }
    let name = field(&header[..100])?;
    let prefix = field(&header[345..500])?;
    Some(if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    })
}

/// Octal size field of a tar header.
fn tar_size(header: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(&header[124..136]).ok()?;
    usize::from_str_radix(text.trim_matches(['\0', ' ']), 8).ok()
}

/// Validate every entry against both the ZIP directory and its local header.
fn extract_from_zip(archive: &[u8]) -> Result<ReleaseFiles, TransportError> {
    const CENTRAL_HEADER: u32 = 0x0201_4b50;
    const LOCAL_HEADER: u32 = 0x0403_4b50;
    let truncated = || malformed_archive("the zip archive is truncated");
    let eocd = find_zip_eocd(archive)
        .ok_or_else(|| malformed_archive("the zip archive has no end record"))?;
    let entries = zip_u16(archive, eocd + 10).ok_or_else(truncated)? as usize;
    let central_start = zip_u32(archive, eocd + 16).ok_or_else(truncated)? as usize;
    let central_len = zip_u32(archive, eocd + 12).ok_or_else(truncated)? as usize;
    if entries > 6
        || zip_u32(archive, eocd + 4) != Some(0)
        || zip_u16(archive, eocd + 8) != Some(entries as u16)
        || central_start.checked_add(central_len) != Some(eocd)
        || eocd + 22 + zip_u16(archive, eocd + 20).ok_or_else(truncated)? as usize != archive.len()
    {
        return Err(malformed_archive(
            "invalid ZIP directory extent or entry count",
        ));
    }
    let mut offset = central_start;
    let mut next_local = 0;
    let mut files = ReleaseFiles::default();
    let mut total = 0u64;
    for _ in 0..entries {
        if zip_u32(archive, offset).ok_or_else(truncated)? != CENTRAL_HEADER {
            return Err(malformed_archive("the zip central directory is malformed"));
        }
        let central_flags = zip_u16(archive, offset + 8).ok_or_else(truncated)?;
        let method = zip_u16(archive, offset + 10).ok_or_else(truncated)?;
        let crc = zip_u32(archive, offset + 16).ok_or_else(truncated)?;
        let compressed = zip_u32(archive, offset + 20).ok_or_else(truncated)? as usize;
        let uncompressed = zip_u32(archive, offset + 24).ok_or_else(truncated)? as usize;
        let name_len = zip_u16(archive, offset + 28).ok_or_else(truncated)? as usize;
        let extra_len = zip_u16(archive, offset + 30).ok_or_else(truncated)? as usize;
        let comment_len = zip_u16(archive, offset + 32).ok_or_else(truncated)? as usize;
        let attributes = zip_u32(archive, offset + 38).ok_or_else(truncated)?;
        let local = zip_u32(archive, offset + 42).ok_or_else(truncated)? as usize;
        let raw_name = archive
            .get(offset + 46..offset + 46 + name_len)
            .ok_or_else(truncated)?;
        offset = offset
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or_else(truncated)?;
        let entry_name = std::str::from_utf8(raw_name)
            .map_err(|_| malformed_archive("a zip entry name is not UTF-8"))?;
        // The DOS directory bit and Unix file type both have to describe a regular file.
        let file_type = attributes >> 16 & 0o170000;
        if attributes & 0x10 != 0 || !matches!(file_type, 0 | 0o100000) {
            return Err(malformed_archive("only regular zip files are supported"));
        }
        let key = files.check_entry("acct.exe", entry_name, uncompressed)?;
        total += uncompressed as u64;
        if total > MAX_RELEASE_BYTES || compressed as u64 > MAX_RELEASE_BYTES {
            return Err(malformed_archive("the expanded zip exceeds the size limit"));
        }
        if central_flags & 0x01 != 0 {
            return Err(malformed_archive("encrypted zip entries are unsupported"));
        }
        // The local header must repeat the central metadata and sit before the central directory.
        if local >= central_start || local != next_local {
            return Err(malformed_archive(
                "a zip entry points outside the archive data",
            ));
        }
        if zip_u32(archive, local).ok_or_else(truncated)? != LOCAL_HEADER {
            return Err(malformed_archive("a zip local header is malformed"));
        }
        let local_flags = zip_u16(archive, local + 6).ok_or_else(truncated)?;
        let local_method = zip_u16(archive, local + 8).ok_or_else(truncated)?;
        let local_crc = zip_u32(archive, local + 14).ok_or_else(truncated)?;
        let local_compressed = zip_u32(archive, local + 18).ok_or_else(truncated)? as usize;
        let local_uncompressed = zip_u32(archive, local + 22).ok_or_else(truncated)? as usize;
        let local_name_len = zip_u16(archive, local + 26).ok_or_else(truncated)? as usize;
        let local_extra_len = zip_u16(archive, local + 28).ok_or_else(truncated)? as usize;
        let local_name = archive
            .get(local + 30..local + 30 + local_name_len)
            .ok_or_else(truncated)?;
        if local_name != raw_name {
            return Err(malformed_archive(
                "a zip entry name differs between its local and central header",
            ));
        }
        if local_flags != central_flags || local_method != method {
            return Err(malformed_archive(
                "a zip entry header disagrees with its central directory",
            ));
        }
        let data_start = local + 30 + local_name_len + local_extra_len;
        let data_end = data_start.checked_add(compressed).ok_or_else(truncated)?;
        if local_flags & 0x08 != 0 {
            if local_crc != 0 || local_compressed != 0 || local_uncompressed != 0 {
                return Err(malformed_archive(
                    "a zip entry mixes local sizes with a data descriptor flag",
                ));
            }
            const DATA_DESCRIPTOR: u32 = 0x0807_4b50;
            let matches_descriptor = |start: usize| {
                start.checked_add(12).is_some_and(|end| {
                    end <= central_start
                        && zip_u32(archive, start) == Some(crc)
                        && zip_u32(archive, start + 4) == Some(compressed as u32)
                        && zip_u32(archive, start + 8) == Some(uncompressed as u32)
                })
            };
            let signed_ok = zip_u32(archive, data_end) == Some(DATA_DESCRIPTOR)
                && matches_descriptor(data_end + 4);
            let unsigned_ok = matches_descriptor(data_end);
            if !signed_ok && !unsigned_ok {
                return Err(malformed_archive(
                    "a zip entry data descriptor disagrees with its central directory",
                ));
            }
            next_local = data_end + if signed_ok { 16 } else { 12 };
        } else {
            next_local = data_end;
            if data_end > central_start {
                return Err(malformed_archive(
                    "a zip entry extends past the archive data area",
                ));
            }
            if local_crc != crc
                || local_compressed != compressed
                || local_uncompressed != uncompressed
            {
                return Err(malformed_archive(
                    "a zip entry header disagrees with its central directory",
                ));
            }
        }
        let data = archive
            .get(data_start..data_end)
            .ok_or_else(|| malformed_archive("a zip entry extends past the end of the archive"))?;
        let bytes = match method {
            0 => {
                if compressed != uncompressed {
                    return Err(malformed_archive(
                        "a stored zip entry has an inconsistent size",
                    ));
                }
                data.to_vec()
            }
            8 => read_bounded(flate2::read::DeflateDecoder::new(data), uncompressed as u64)?,
            _ => {
                return Err(malformed_archive(
                    "a zip entry uses unsupported compression",
                ))
            }
        };
        if bytes.len() != uncompressed {
            return Err(malformed_archive(
                "a zip entry does not decompress to its declared size",
            ));
        }
        if crc32(&bytes) != crc {
            return Err(malformed_archive("a zip entry fails its CRC check"));
        }
        files.add(key, bytes)?;
    }
    if next_local != central_start || offset != eocd {
        return Err(malformed_archive("unlisted data in the zip archive"));
    }
    Ok(files)
}

/// CRC-32 as used by the zip format.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn find_zip_eocd(archive: &[u8]) -> Option<usize> {
    const EOCD: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    let last = archive.len().checked_sub(EOCD.len())?;
    let first = last.saturating_sub(0xffff + 22);
    (first..=last)
        .rev()
        .find(|offset| archive[*offset..*offset + 4] == EOCD)
}

fn zip_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn zip_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// Install the matching license set before the existing binary transaction.
/// A new archive never replaces the notices for a previous working version.
fn install_release<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    os: &str,
    files: &ReleaseFiles,
    archive_hash: &str,
    scope: Option<&BootstrapPreflight>,
) -> Result<String, TransportError> {
    if matches!(target, NodeTarget::Local) {
        let (path, mode) = if os == "windows" {
            let root = env::var_os("LOCALAPPDATA").ok_or_else(|| {
                TransportError::invalid_target(
                    "LOCALAPPDATA is not set, so the per-user install directory is unknown",
                )
            })?;
            (windows_install_path(Path::new(&root)), None)
        } else {
            let home = env::var_os("HOME").ok_or_else(|| {
                TransportError::invalid_target("HOME is not set, so ~/.local/bin is unknown")
            })?;
            (
                Path::new(&home).join(".local").join("bin").join("acct"),
                Some(0o755),
            )
        };
        #[cfg(windows)]
        let _install_lock = if os == "windows" {
            Some(acquire_windows_install_lock(&path)?)
        } else {
            None
        };
        notices::install_local(&path, files, archive_hash)?;
        if let Some(companion) = &files.companion {
            install_windows_pair_local(&path, &files.binary, companion)?;
        } else {
            install_local(&path, &files.binary, mode)?;
        }
        return Ok(path.to_string_lossy().into_owned());
    }
    let windows = matches!(target, NodeTarget::Ssh { .. }) && crate::windows_shell(Some(os));
    let via_wsl = os == crate::WSL_WINDOWS;
    if !files.notices.is_empty() {
        notices::install_remote(
            transport,
            target,
            files,
            archive_hash,
            windows,
            via_wsl,
            scope,
        )?;
    }
    let binary_hash = sha256_hex(&files.binary);
    if windows {
        windows_ssh_install(
            transport,
            target,
            &files.binary,
            &binary_hash,
            files.companion.as_deref(),
            via_wsl,
            scope,
        )
    } else {
        posix_install(transport, target, &files.binary, &binary_hash, scope)
    }
}

/// Per-user Windows install path, shared with the probe and the desktop app.
fn windows_install_path(local_app_data: &Path) -> PathBuf {
    local_app_data
        .join("AccountSwitcher")
        .join("bin")
        .join("acct.exe")
}

/// The same per-directory exclusive file handle is used by the local and SSH
/// Windows installers. Never unlink a lock file: its handle is the lock.
#[cfg(windows)]
fn acquire_windows_install_lock(path: &Path) -> Result<fs::File, TransportError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let directory = path
        .parent()
        .ok_or_else(|| TransportError::invalid_target("invalid install directory"))?;
    let lock = directory.join(WINDOWS_INSTALL_LOCK);
    let lock_error = |error: io::Error| {
        if matches!(error.raw_os_error(), Some(32 | 33)) {
            TransportError::invalid_target(
                "another acct installation is in progress; retry after it finishes",
            )
        } else {
            error.into()
        }
    };
    let inspect = || -> Result<(), TransportError> {
        if acct_path_guard::checked_metadata(&lock, None)
            .map_err(lock_error)?
            .is_some_and(|meta| !meta.is_file())
        {
            return Err(TransportError::invalid_target(
                "invalid acct installation lock file",
            ));
        }
        Ok(())
    };
    inspect()?;
    fs::create_dir_all(directory)?;
    inspect()?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        // FILE_FLAG_OPEN_REPARSE_POINT: never follow a redirected final entry.
        .custom_flags(0x0020_0000)
        .open(&lock)
        .map_err(lock_error)?;
    acct_path_guard::check_parent(&lock)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 {
        return Err(TransportError::invalid_target(
            "invalid acct installation lock file",
        ));
    }
    Ok(file)
}

/// A binary staged next to its destination: replacing it is one rename, and a failed install
/// leaves neither a truncated `acct` nor a stray temporary file behind.
#[derive(Debug)]
struct StagedBinary {
    path: PathBuf,
    target: PathBuf,
    keep: bool,
}

impl StagedBinary {
    fn commit(mut self) -> Result<(), TransportError> {
        self.commit_in_place()
    }

    fn commit_in_place(&mut self) -> Result<(), TransportError> {
        check_install_path(&self.path)?;
        check_install_path(&self.target)?;
        fs::rename(&self.path, &self.target)?;
        self.keep = true;
        Ok(())
    }
}

impl Drop for StagedBinary {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn check_install_path(path: &Path) -> Result<(), TransportError> {
    if let Some(meta) = acct_path_guard::checked_metadata(path, None)? {
        if !meta.is_file() {
            return Err(TransportError::invalid_target(format!(
                "the install path {} is a directory or another non-regular file",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Write the binary into an exclusively created temporary file beside `path`.
fn stage_binary(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<StagedBinary, TransportError> {
    let directory = path.parent().ok_or_else(|| {
        TransportError::invalid_target("the install path has no parent directory")
    })?;
    check_install_path(path)?;
    fs::create_dir_all(directory)?;
    check_install_path(path)?;
    let mut attempt = 0u32;
    let (mut file, staged) = loop {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let temp = directory.join(format!(
            ".acct.tmp.{}.{stamp}.{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => {
                break (
                    file,
                    StagedBinary {
                        path: temp,
                        target: path.to_owned(),
                        keep: false,
                    },
                )
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged.path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(staged)
}

/// Stage, verify and then atomically replace the installed binary.
fn install_local(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), TransportError> {
    let staged = stage_binary(path, bytes, mode)?;
    check_install_path(&staged.path)?;
    verify_staged_digest(&staged.path, &sha256_hex(bytes))?;
    verify_staged_binary(&staged.path)?;
    staged.commit()
}

/// Validate both files before replacing either. The launcher is committed first
/// so that a failed update never activates a new CLI without its companion.
fn install_windows_pair_local(
    path: &Path,
    binary: &[u8],
    companion: &[u8],
) -> Result<(), TransportError> {
    let launcher = path.with_file_name(WINDOWS_LAUNCHER);
    let main = stage_binary(path, binary, None)?;
    let helper = stage_binary(&launcher, companion, None)?;
    let helper_hash = sha256_hex(companion);
    verify_staged_digest(&main.path, &sha256_hex(binary))?;
    verify_staged_digest(&helper.path, &helper_hash)?;
    let primary = verify_staged_binary(&main.path)?;
    let secondary = verify_staged_binary(&helper.path)?;
    verify_pair_version(&primary, &secondary)?;
    commit_windows_pair(main, helper, &helper_hash)
}

fn commit_windows_pair(
    main: StagedBinary,
    helper: StagedBinary,
    helper_hash: &str,
) -> Result<(), TransportError> {
    let launcher = helper.target.clone();
    check_install_path(&launcher)?;
    let backup = if launcher.exists() {
        if fs::metadata(&launcher)?.len() > MAX_RELEASE_BYTES {
            return Err(malformed_archive(
                "existing scheduler companion is too large to restore",
            ));
        }
        let bytes = fs::read(&launcher)?;
        let digest = sha256_hex(&bytes);
        let staged = stage_binary(&launcher, &bytes, None)?;
        verify_staged_digest(&staged.path, &digest)?;
        Some((staged, digest))
    } else {
        None
    };
    helper.commit()?;
    if let Err(error) = main.commit() {
        return match restore_windows_companion(&launcher, helper_hash, backup) {
            Ok(()) => Err(error),
            Err(rollback) => Err(TransportError::protocol(
                format!("acct installation failed: {error}; scheduler companion restoration failed: {rollback}"),
                "",
            )),
        };
    }
    Ok(())
}

fn restore_windows_companion(
    launcher: &Path,
    helper_hash: &str,
    mut backup: Option<(StagedBinary, String)>,
) -> Result<(), TransportError> {
    // Only restore/remove the exact helper installed by this attempt.
    let restored = (|| -> Result<(), TransportError> {
        check_install_path(launcher)?;
        verify_staged_digest(launcher, helper_hash)?;
        if let Some((staged, digest)) = backup.as_mut() {
            check_install_path(&staged.path)?;
            verify_staged_digest(&staged.path, digest)?;
            staged.commit_in_place()?;
        } else {
            fs::remove_file(launcher)?;
        }
        Ok(())
    })();
    if let Err(error) = restored {
        if let Some((staged, digest)) = backup.as_mut() {
            // Recovery belongs to the user. A failed restoration must not
            // trigger Drop's deletion of the only remaining previous binary.
            staged.keep = true;
            return Err(TransportError::protocol(
                format!(
                    "{error}; previous companion backup retained at {} (expected SHA-256 {digest})",
                    staged.path.display()
                ),
                "",
            ));
        }
        return Err(error);
    }
    Ok(())
}

fn verify_pair_version(primary: &str, secondary: &str) -> Result<(), TransportError> {
    let main = primary.trim().strip_prefix("acct ");
    let helper = secondary.trim().strip_prefix("acct-scheduled ");
    if main.is_none_or(|v| v.is_empty() || v.chars().any(char::is_whitespace)) || main != helper {
        return Err(TransportError::protocol(
            "acct and scheduler companion versions do not match",
            "",
        ));
    }
    Ok(())
}

/// Re-read the staged file and require the digest of the bytes that were verified and extracted.
fn verify_staged_digest(path: &Path, expected: &str) -> Result<(), TransportError> {
    let actual = sha256_hex(&fs::read(path)?);
    if actual != expected {
        return Err(TransportError::protocol(
            format!(
                "the staged acct file changed on disk (expected SHA-256 {expected}, got {actual})"
            ),
            "",
        ));
    }
    Ok(())
}

/// Run a bounded `--version` check on a freshly staged binary before it replaces an install.
fn verify_staged_binary(path: &Path) -> Result<String, TransportError> {
    let mut command = process::hidden_command(path);
    command.arg("--version");
    let output = process::run(command, VERIFY_TIMEOUT_SECS).map_err(|error| {
        TransportError::protocol(
            format!("the staged acct binary could not be verified: {error}",),
            "",
        )
    })?;
    if !output.success() {
        return Err(TransportError::command_failed(
            "the staged acct binary failed `acct --version`",
            &output,
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// POSIX install script: the binary arrives on stdin, its SHA-256 is checked against the
/// verified release before it is executed, and the destination file is then replaced atomically
/// without ever descending into a directory.
const POSIX_INSTALL_SCRIPT: &str = r#"set -eu
dir="$HOME/.local/bin"
target="$dir/acct"
expected='@SHA256@'
mkdir -p "$dir"
if [ -d "$target" ]; then
    printf 'refusing to install over the directory %s\n' "$target" >&2
    exit 1
fi
tmp=$(mktemp "$dir/.acct.tmp.XXXXXX")
cleanup() { rm -f "$tmp"; }
trap cleanup EXIT HUP INT TERM
cat > "$tmp"
chmod 0755 "$tmp"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmp" | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$tmp" | cut -d' ' -f1)
elif command -v openssl >/dev/null 2>&1; then
    actual=$(openssl dgst -sha256 "$tmp" | sed 's/^.*= *//')
else
    printf 'no SHA-256 tool is available to verify the staged acct binary\n' >&2
    exit 1
fi
if [ "$actual" != "$expected" ]; then
    printf 'the staged acct binary failed its SHA-256 check\n' >&2
    exit 1
fi
if command -v timeout >/dev/null 2>&1; then
    timeout 30 "$tmp" --version >/dev/null 2>&1 || { printf 'the downloaded acct binary failed --version\n' >&2; exit 1; }
else
    "$tmp" --version >/dev/null 2>&1 || { printf 'the downloaded acct binary failed --version\n' >&2; exit 1; }
fi
replace_file() {
    if [ -d "$2" ]; then
        printf 'refusing to install over the directory %s\n' "$2" >&2
        exit 1
    fi
    if mv -fT "$1" "$2" 2>/dev/null; then
        return 0
    fi
    if command -v perl >/dev/null 2>&1 &&
        perl -e 'rename($ARGV[0], $ARGV[1]) or die "$!\n"' "$1" "$2" 2>/dev/null; then
        return 0
    fi
    if command -v python3 >/dev/null 2>&1 &&
        python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$1" "$2" 2>/dev/null; then
        return 0
    fi
    printf 'no atomic file replace tool is available for %s\n' "$2" >&2
    exit 1
}
replace_file "$tmp" "$target"
if [ ! -f "$target" ] || [ ! -x "$target" ]; then
    printf 'the installed acct binary is missing at %s\n' "$target" >&2
    exit 1
fi
trap - EXIT HUP INT TERM
printf '%s\n' "$target"
"#;

/// The install script for one staged binary, carrying the digest it must verify.
fn posix_install_script(sha256: &str) -> String {
    POSIX_INSTALL_SCRIPT.replace("@SHA256@", sha256)
}

fn install_payload<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    source: &str,
    payload: &[u8],
    windows: bool,
    via_wsl: bool,
    scope: Option<&BootstrapPreflight>,
) -> Result<ExecOutput, TransportError> {
    if let Some(scope) = scope {
        let command = scope.install_command(source)?;
        // Opaque staged command has an independently negotiated SSH key and
        // scope check in this very invocation. No upload occurs before READY.
        return transport.exec_peer_with_stdin(target, &command, payload, INSTALL_TIMEOUT_SECS);
    }
    let script = if windows {
        windows_command(source, via_wsl)
    } else {
        source.to_owned()
    };
    transport.exec_script_with_stdin(target, &script, payload, INSTALL_TIMEOUT_SECS)
}

fn posix_install<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    binary: &[u8],
    sha256: &str,
    scope: Option<&BootstrapPreflight>,
) -> Result<String, TransportError> {
    let output = install_payload(
        transport,
        target,
        &posix_install_script(sha256),
        binary,
        false,
        false,
        scope,
    )?;
    installed_path(&output, "/acct")
}

/// PowerShell install script: the binary arrives base64-encoded on stdin, so `cmd.exe` and
/// `ssh` never see binary bytes on the command line. Its SHA-256 is checked against the verified
/// release before it runs, and a destination directory is refused.
const WINDOWS_INSTALL_SCRIPT: &str = r#"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
if (-not $env:LOCALAPPDATA) { throw 'LOCALAPPDATA is not set' }
$app = Join-Path $env:LOCALAPPDATA 'AccountSwitcher'
$dir = Join-Path $app 'bin'
$target = Join-Path $dir 'acct.exe'
$helperTarget = Join-Path $dir 'acct-scheduled.exe'
$lockPath = Join-Path $dir '.acct-install.lock'
$expected = '@SHA256@'
$helperExpected = '@HELPER_SHA256@'
function Assert-AccountInstallPath {
    $parts = @($app, $dir, $target)
    if ($helperExpected) { $parts += $helperTarget }
    foreach ($part in $parts) {
        try { $item = Get-Item -LiteralPath $part -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "refusing redirected install path $part" }
        if ($item.PSIsContainer -ne ($part -eq $app -or $part -eq $dir)) { throw "unexpected install path type at $part" }
    }
}
function Assert-AccountLockPath {
    try { $item = Get-Item -LiteralPath $lockPath -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'invalid acct installation lock file'
    }
}
function Get-AccountDigest($file) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($file)
    try {
        [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}
function Read-AccountVersion($file) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $file
    $info.Arguments = '--version'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($info)
    try {
        $out = $child.StandardOutput.ReadToEndAsync()
        $err = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(30000)) {
            try { $child.Kill() } catch { }
            throw 'the downloaded acct binary did not finish --version'
        }
        if (-not $out.Wait(5000) -or -not $err.Wait(5000) -or $child.ExitCode -ne 0) {
            throw 'the downloaded acct binary failed --version'
        }
        $out.Result.Trim()
    } finally {
        $child.Dispose()
    }
}
Assert-AccountInstallPath
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Assert-AccountInstallPath
Assert-AccountLockPath
try {
    $installLock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
} catch [IO.IOException] {
    $code = $_.Exception.HResult -band 0xffff
    if ($code -eq 32 -or $code -eq 33) { throw 'another acct installation is in progress; retry after it finishes' }
    throw
}
$temp = Join-Path $dir ('.acct.tmp.' + [guid]::NewGuid().ToString('N'))
$helperTemp = Join-Path $dir ('.acct-scheduled.tmp.' + [guid]::NewGuid().ToString('N'))
$backup = Join-Path $dir ('.acct-scheduled.backup.' + [guid]::NewGuid().ToString('N'))
$helperInstalled = $false
$hadHelper = $false
$keepBackup = $false
$oldHelperHash = $null
try {
    Assert-AccountInstallPath
    Assert-AccountLockPath
    $encoded = [Console]::In.ReadToEnd().Trim()
    $mainPayload = $encoded
    if ($helperExpected) {
        $parts = $encoded -split '\n'
        if ($parts.Count -ne 2) { throw 'invalid scheduler companion payload' }
        $mainPayload = $parts[0]
        [IO.File]::WriteAllBytes($helperTemp, [Convert]::FromBase64String($parts[1].Trim()))
        if ((Get-AccountDigest $helperTemp) -ne $helperExpected) { throw 'the staged scheduler companion failed its SHA-256 check' }
    }
    [IO.File]::WriteAllBytes($temp, [Convert]::FromBase64String($mainPayload.Trim()))
    if ((Get-AccountDigest $temp) -ne $expected) { throw 'the staged acct binary failed its SHA-256 check' }
    $mainVersion = Read-AccountVersion $temp
    if ($helperExpected) {
        $helperVersion = Read-AccountVersion $helperTemp
        $match = [regex]::Match($mainVersion, '^acct (\S+)$')
        if (-not $match.Success) { throw 'the staged acct binary reported an invalid version' }
        if ($helperVersion -cne ('acct-scheduled ' + $match.Groups[1].Value)) { throw 'acct and scheduler companion versions do not match' }
    }
    Assert-AccountInstallPath
    if ($helperExpected) {
        $hadHelper = Test-Path -LiteralPath $helperTarget -PathType Leaf
        Assert-AccountInstallPath
        if ($hadHelper) {
            $oldHelperHash = Get-AccountDigest $helperTarget
            [IO.File]::Replace($helperTemp, $helperTarget, $backup)
        } else {
            [IO.File]::Move($helperTemp, $helperTarget)
        }
        $helperInstalled = $true
        if ($hadHelper -and (Get-AccountDigest $backup) -ne $oldHelperHash) {
            throw 'the previous scheduler companion backup did not verify'
        }
    }
    Assert-AccountInstallPath
    if ($helperExpected) {
        if (Test-Path -LiteralPath $target -PathType Leaf) {
            [IO.File]::Replace($temp, $target, $null)
        } else {
            [IO.File]::Move($temp, $target)
        }
    } else {
        Move-Item -LiteralPath $temp -Destination $target -Force
    }
    # Both binaries were staged and version-checked before either replacement.
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "the installed acct binary is missing at $target" }
} catch {
    $failure = $_
    if ($helperInstalled) {
        try {
            Assert-AccountInstallPath
            if ((Get-AccountDigest $helperTarget) -ne $helperExpected) { throw 'the scheduler companion changed during installation' }
            if ($hadHelper) {
                $backupItem = Get-Item -LiteralPath $backup -Force
                if ($backupItem.PSIsContainer -or ($backupItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-AccountDigest $backup) -ne $oldHelperHash) {
                    throw 'the previous scheduler companion backup did not verify'
                }
                [IO.File]::Replace($backup, $helperTarget, $null)
            } else {
                Remove-Item -LiteralPath $helperTarget -Force
            }
        } catch {
            $keepBackup = $true
            $recovery = if ($hadHelper) { "; previous companion backup retained at $backup (expected SHA-256 $oldHelperHash)" } else { "" }
            throw "acct installation failed: $failure; scheduler companion restoration failed: $_$recovery"
        }
    }
    throw $failure
} finally {
    Remove-Item -LiteralPath $temp, $helperTemp -Force -ErrorAction SilentlyContinue
    if (-not $keepBackup) { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }
    $installLock.Dispose()
}
[Console]::WriteLine($target)
"#;

/// The install script for one legacy binary; a current Windows archive can also
/// carry its fixed-name scheduler companion.
fn windows_install_script(sha256: &str) -> String {
    windows_pair_install_script(sha256, None)
}

fn windows_pair_install_script(sha256: &str, companion: Option<&[u8]>) -> String {
    WINDOWS_INSTALL_SCRIPT.replace("@SHA256@", sha256).replace(
        "@HELPER_SHA256@",
        &companion.map(sha256_hex).unwrap_or_default(),
    )
}

fn windows_command(source: &str, via_wsl: bool) -> String {
    let command = format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}",
        process::powershell_encode(source)
    );
    if via_wsl {
        crate::windows_via_wsl(&command)
    } else {
        command
    }
}

fn windows_ssh_install<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    binary: &[u8],
    sha256: &str,
    companion: Option<&[u8]>,
    via_wsl: bool,
    scope: Option<&BootstrapPreflight>,
) -> Result<String, TransportError> {
    let source = match companion {
        Some(bytes) => windows_pair_install_script(sha256, Some(bytes)),
        None => windows_install_script(sha256),
    };
    let mut payload = STANDARD.encode(binary);
    if let Some(bytes) = companion {
        payload.push('\n');
        payload.push_str(&STANDARD.encode(bytes));
    }
    let output = install_payload(
        transport,
        target,
        &source,
        payload.as_bytes(),
        true,
        via_wsl,
        scope,
    )?;
    installed_path(&output, "acct.exe")
}

/// Last stdout line of an install script is the installed path.
fn installed_path(output: &ExecOutput, suffix: &str) -> Result<String, TransportError> {
    if !output.success() {
        return Err(TransportError::command_failed(
            format!(
                "the acct install script failed (exit code {:?})",
                output.exit_code
            ),
            output,
        ));
    }
    let stdout = output.stdout_text();
    let path = stdout
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .rfind(|line| !line.trim().is_empty())
        .unwrap_or_default();
    if !path.ends_with(suffix) {
        return Err(TransportError::command_failed(
            "the acct install script did not report the installed path",
            output,
        ));
    }
    Ok(path.to_owned())
}

#[cfg(test)]
#[test]
fn install_errors_include_status_or_redacted_command_output() {
    let error = InstallAcctError::from(TransportError::Http {
        message: "could not download the release checksum".into(),
        status: 404,
    });
    assert_eq!(error.code, "release_asset_unavailable");
    assert_eq!(error.technical_details.http_status, Some(404));
    let no_asset = expected_sha256(b"", "acct-fixture.zip").unwrap_err();
    assert_eq!(
        InstallAcctError::from(no_asset).code,
        "release_asset_unavailable"
    );

    let output = ExecOutput {
        exit_code: Some(7),
        stdout: b"installing fixture\n".to_vec(),
        stderr: b"permission denied; access_token=synthetic-secret\n".to_vec(),
    };
    let error = InstallAcctError::from(installed_path(&output, "acct").unwrap_err());
    assert_eq!(error.code, "install_command_failed");
    assert_eq!(error.technical_details.exit_code, Some(7));
    assert_eq!(
        error.technical_details.stdout.as_deref(),
        Some("installing fixture")
    );
    let stderr = error.technical_details.stderr.unwrap();
    assert!(stderr.contains("permission denied"));
    assert!(!stderr.contains("synthetic-secret"));
}

/// Re-probe the candidate so a broken install fails here instead of in the next `acct` call.
///
/// The probe must report the exact path this install wrote, otherwise the next command would
/// silently run an older `acct` that happens to win on `PATH`. A local target is probed at that
/// path directly, so a sibling or `PATH` copy can never stand in for the file just installed.
fn verify_install<T: Transport + ?Sized>(
    transport: &T,
    candidate: &DiscoveryCandidate,
    installed_path: &str,
    os: &str,
) -> Result<ProbeCandidateResult, TransportError> {
    let installed = Path::new(installed_path);
    let local_acct_bin = match candidate.target {
        NodeTarget::Local => {
            if crate::exact_acct_path(installed).is_none() {
                return Err(TransportError::protocol(
                    format!(
                        "acct was installed to {installed_path} but that file is not an \
                         executable"
                    ),
                    "",
                ));
            }
            Some(installed)
        }
        _ => None,
    };
    let mut node =
        crate::ManagedNode::new(&candidate.id, &candidate.name, candidate.target.clone());
    node.os_hint = Some(os.into());
    if candidate.target != NodeTarget::Local {
        node.acct_bin = Some(installed_path.into());
    }
    let probe = discovery::probe_node(transport, &node, local_acct_bin);
    if !probe.ok {
        return Err(TransportError::protocol(
            format!(
                "acct was installed but the device probe failed ({})",
                probe.error.as_deref().unwrap_or("unknown error")
            ),
            "",
        ));
    }
    if !probe.acct_available {
        return Err(TransportError::protocol(
            "acct was installed but the device still does not report it",
            "",
        ));
    }
    let reported = probe.acct_bin_hint.as_deref().ok_or_else(|| {
        TransportError::protocol(
            format!("acct was installed to {installed_path} but the device reports no acct path"),
            "",
        )
    })?;
    let windows = crate::windows_shell(probe.os.as_deref());
    if !same_install_path(reported, installed_path, windows) {
        return Err(TransportError::protocol(
            format!("acct was installed to {installed_path} but the device reports {reported}"),
            "",
        ));
    }
    Ok(probe)
}

/// Compare two install paths the way the target filesystem would spell them.
fn same_install_path(reported: &str, installed: &str, windows: bool) -> bool {
    if windows {
        let normalize = |path: &str| path.trim().trim_end_matches(['/', '\\']).replace('\\', "/");
        normalize(reported).eq_ignore_ascii_case(&normalize(installed))
    } else {
        fn normalize_posix(path: &str) -> &str {
            if path == "/" {
                path
            } else {
                path.trim_end_matches('/')
            }
        }
        normalize_posix(reported) == normalize_posix(installed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockTransport;
    use std::io::Write;

    const BINARY: &[u8] = b"acct release fixture";

    fn candidate(target: NodeTarget) -> DiscoveryCandidate {
        DiscoveryCandidate {
            id: "node".into(),
            name: "Node".into(),
            target,
        }
    }

    fn wsl_request() -> InstallAcctRequest {
        InstallAcctRequest {
            candidate: candidate(NodeTarget::Wsl {
                distribution: "Ubuntu".into(),
                user: None,
            }),
            os: Some("linux".into()),
            arch: Some("x86_64".into()),
            repo: Some("owner/repo".into()),
            tag: Some("v0.1.0".into()),
        }
    }

    /// Serve one release: `SHA256SUMS.txt` plus the named asset.
    fn release_fetch(
        asset: &'static str,
        archive: Vec<u8>,
    ) -> impl Fn(&str) -> Result<Vec<u8>, TransportError> {
        let sums = format!(
            "{}  {asset}\n{}  SHA256SUMS.txt\n",
            sha256_hex(&archive),
            sha256_hex(b"sums")
        );
        move |url: &str| {
            assert!(
                url.starts_with("https://github.com/owner/repo/releases/"),
                "{url}"
            );
            if url.ends_with(SUMS_ASSET) {
                Ok(sums.clone().into_bytes())
            } else if url.ends_with(asset) {
                Ok(archive.clone())
            } else {
                Err(TransportError::protocol(
                    format!("unexpected download {url}"),
                    "",
                ))
            }
        }
    }

    /// A transport that answers the post-install probe and the install script.
    fn install_transport(probe: &'static str, installed: &'static str) -> MockTransport {
        MockTransport::new(|_, _| Err(TransportError::invalid_target("unused")))
            .with_script_handler(move |_, _| Ok(crate::test_support::output(0, probe)))
            .with_stdin_script_handler(move |_, _, _| Ok(crate::test_support::output(0, installed)))
    }

    const POSIX_PROBE_REPORT: &str = "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctPath=/home/fixture/.local/bin/acct\nACCT_PROBE acctVersion=acct 0.1.0\n";

    #[test]
    fn maps_platforms_to_the_published_assets() {
        assert_eq!(
            asset_name("linux", "x86_64").unwrap(),
            "acct-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name("wsl", "amd64").unwrap(),
            "acct-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name("linux", "aarch64").unwrap(),
            "acct-aarch64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name("wsl", "arm64").unwrap(),
            "acct-aarch64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name("windows", "AMD64").unwrap(),
            "acct-x86_64-pc-windows-msvc.zip"
        );
        assert_eq!(
            asset_name("windows", "arm64").unwrap(),
            "acct-aarch64-pc-windows-msvc.zip"
        );
        for (os, arch) in [
            ("macos", "aarch64"),
            ("linux", "i686"),
            ("windows", "riscv64"),
        ] {
            let error = asset_name(os, arch).expect_err("unsupported platform");
            assert!(
                error.to_string().contains("no prebuilt acct release"),
                "{error}"
            );
        }
    }

    #[test]
    fn resolves_the_release_repository_from_every_source() {
        assert_eq!(
            configured_repo(Some(" owner/repo "), None, None).unwrap(),
            "owner/repo"
        );
        assert_eq!(
            configured_repo(None, Some("owner/env"), None).unwrap(),
            "owner/env"
        );
        assert_eq!(
            configured_repo(None, None, Some("https://github.com/owner/repo.git")).unwrap(),
            "owner/repo"
        );
        assert_eq!(
            configured_repo(
                Some(""),
                Some("owner/env"),
                Some("git@github.com:owner/repo.git")
            )
            .unwrap(),
            "owner/env"
        );
        for remote in [
            "https://github.com/owner/repo.git",
            "https://github.com/owner/repo/",
            "http://github.com/owner/repo",
            "git@github.com:owner/repo.git",
            "ssh://git@github.com/owner/repo.git",
        ] {
            assert_eq!(
                parse_github_remote(remote).as_deref(),
                Some("owner/repo"),
                "{remote}"
            );
        }
        for remote in [
            "https://gitlab.com/owner/repo.git",
            "git@example.invalid:owner/repo.git",
            "https://github.com/owner",
            "https://github.com/owner/repo/extra",
            "https://github.com/../repo",
        ] {
            assert_eq!(parse_github_remote(remote), None, "{remote}");
        }
        for repo in [
            "owner",
            "owner/repo/extra",
            "../repo",
            "owner/repo?x=1",
            "owner/re po",
            "-owner/repo",
        ] {
            assert!(validate_repo(repo).is_err(), "{repo} must be rejected");
        }
        assert_eq!(validate_repo("owner/repo\n").unwrap(), "owner/repo");
        let error = configured_repo(None, None, None).expect_err("unconfigured");
        assert!(error.to_string().contains("ACCT_RELEASE_REPO"), "{error}");
        assert_eq!(validate_tag("v0.1.0").unwrap(), "v0.1.0");
        for tag in ["", "-v1", "../v1", "v1 x"] {
            assert!(validate_tag(tag).is_err(), "{tag}");
        }
        assert_eq!(
            release_url("owner/repo", Some("v0.1.0"), SUMS_ASSET),
            "https://github.com/owner/repo/releases/download/v0.1.0/SHA256SUMS.txt"
        );
        assert_eq!(
            release_url("owner/repo", None, SUMS_ASSET),
            "https://github.com/owner/repo/releases/latest/download/SHA256SUMS.txt"
        );
    }

    #[test]
    fn reads_the_expected_hash_from_the_sums_manifest() {
        let hash = "a".repeat(64);
        let sums = format!("{hash}  acct-x86_64-unknown-linux-musl.tar.gz\r\n");
        assert_eq!(
            expected_sha256(sums.as_bytes(), "acct-x86_64-unknown-linux-musl.tar.gz").unwrap(),
            hash
        );
        let binary_marker = format!("{hash} *acct-x86_64-pc-windows-msvc.zip\n");
        assert_eq!(
            expected_sha256(binary_marker.as_bytes(), "acct-x86_64-pc-windows-msvc.zip").unwrap(),
            hash
        );
        let error = expected_sha256(sums.as_bytes(), "acct-aarch64-pc-windows-msvc.zip")
            .expect_err("missing asset");
        assert!(error.to_string().contains("does not list"), "{error}");
        let duplicated = format!("{hash}  asset.zip\n{hash}  asset.zip\n");
        assert!(expected_sha256(duplicated.as_bytes(), "asset.zip").is_err());
        let malformed = "not-a-hash  asset.zip\n";
        assert!(expected_sha256(malformed.as_bytes(), "asset.zip").is_err());
        assert!(expected_sha256(b"\xff\xfe", "asset.zip").is_err());
    }

    fn notice_fixture(runtime: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "notices": {"file": NOTICE_FILE, "sha256":sha256_hex(b"Notices")},
            "dependencies":[{"copyright":{"file":runtime,"sha256":sha256_hex(b"Rust copyright")}}]
        }))
        .unwrap()
    }

    fn release_entries<'a>(
        binary: &'static str,
        runtime: &'static str,
        manifest: &'a [u8],
    ) -> [(&'static str, &'a [u8]); 5] {
        [
            (binary, BINARY),
            ("LICENSE", b"MIT"),
            (NOTICE_FILE, b"Notices"),
            (NOTICE_MANIFEST, manifest),
            (runtime, b"Rust copyright"),
        ]
    }

    #[test]
    fn accepts_the_complete_platform_specific_notice_set_or_a_legacy_binary() {
        let linux = notice_fixture(LINUX_NOTICE);
        let windows = notice_fixture(WINDOWS_NOTICE);
        let tar = tar_gz(&release_entries("acct", LINUX_NOTICE, &linux));
        assert_eq!(extract_acct_binary("linux.tar.gz", &tar).unwrap(), BINARY);
        for method in [0, 8] {
            let mut entries = release_entries("acct.exe", WINDOWS_NOTICE, &windows);
            entries.reverse();
            assert_eq!(
                extract_acct_binary("windows.zip", &zip(&entries, method)).unwrap(),
                BINARY
            );
        }
        assert_eq!(
            extract_acct_binary("linux.tar.gz", &tar_gz(&[("./acct", BINARY)])).unwrap(),
            BINARY
        );
        assert_eq!(
            extract_acct_binary("windows.zip", &zip(&[("acct.exe", BINARY)], 8)).unwrap(),
            BINARY
        );
        for (asset, archive) in [("linux.tar.gz", tar_gz(&[])), ("windows.zip", zip(&[], 8))] {
            let error = extract_acct_binary(asset, &archive).expect_err("no binary");
            assert!(error.to_string().contains("does not contain"), "{error}");
        }
        assert!(extract_acct_binary("acct.tar.gz", b"not gzip").is_err());
        assert!(extract_acct_binary("acct.txt", b"plain").is_err());
    }

    #[test]
    fn rejects_unlisted_duplicate_wrong_platform_or_unverified_notices() {
        for (binary, runtime, asset) in [
            ("acct", LINUX_NOTICE, "linux.tar.gz"),
            ("acct.exe", WINDOWS_NOTICE, "windows.zip"),
        ] {
            let archive = |entries: &[(&str, &[u8])]| {
                if binary == "acct" {
                    tar_gz(entries)
                } else {
                    zip(entries, 8)
                }
            };
            let manifest = notice_fixture(runtime);
            let mut entries = release_entries(binary, runtime, &manifest);
            assert!(extract_acct_binary(asset, &archive(&entries[..4])).is_err());
            let mut duplicated: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
            let deps = duplicated["dependencies"].as_array_mut().unwrap();
            deps.push(deps[0].clone());
            let repeated = serde_json::to_vec(&duplicated).unwrap();
            let wrong_platform = if runtime == LINUX_NOTICE {
                WINDOWS_NOTICE
            } else {
                LINUX_NOTICE
            };
            for (position, name, data) in [
                (1, "README.md", b"unlisted".as_slice()),
                (1, "../LICENSE", b"traversal"),
                (1, "nested/LICENSE", b"nested"),
                (1, "LICENSE", b""),
                (1, "LICENSE", b"\xff"),
                (1, "LICENSE", b"MIT\0"),
                (1, NOTICE_FILE, b"duplicate"),
                (2, NOTICE_FILE, b"modified"),
                (3, NOTICE_MANIFEST, b"{}"),
                (3, NOTICE_MANIFEST, &repeated),
                (4, wrong_platform, b"Rust copyright"),
                (4, runtime, b"modified"),
            ] {
                let mut damaged = entries;
                damaged[position] = (name, data);
                assert!(
                    extract_acct_binary(asset, &archive(&damaged)).is_err(),
                    "{asset} {name}"
                );
            }
            let large = vec![b'A'; MAX_NOTICE_BYTES + 1];
            entries[1] = ("LICENSE", &large);
            assert!(extract_acct_binary(asset, &archive(&entries)).is_err());
        }
    }

    #[test]
    fn verifies_the_notice_record_itself_and_rejects_skipped_entries() {
        let manifest = notice_fixture(WINDOWS_NOTICE);
        let mut renamed = zip(&release_entries("acct.exe", WINDOWS_NOTICE, &manifest), 0);
        let at = renamed.windows(7).position(|x| x == b"LICENSE").unwrap();
        renamed[at] = b'X';
        assert!(extract_acct_binary("windows.zip", &renamed).is_err());
        let mut hidden = zip(&[("acct.exe", BINARY), ("extra", b"data")], 0);
        let pos = find_zip_eocd(&hidden).unwrap();
        hidden[pos + 8..pos + 12].copy_from_slice(&[1, 0, 1, 0]);
        assert!(extract_acct_binary("windows.zip", &hidden).is_err());
        for &kind in b"125x" {
            let archive = tar_gz_typed(&[("acct", BINARY, b'0'), ("LICENSE", b"MIT", kind)]);
            assert!(extract_acct_binary("linux.tar.gz", &archive).is_err());
        }
        let one = tar_gz(&[("acct", BINARY)]);
        let concat = [one.as_slice(), one.as_slice()].concat();
        assert!(extract_acct_binary("linux.tar.gz", &concat).is_err());
    }

    #[test]
    fn refuses_archives_that_are_not_one_root_level_binary() {
        const TAR: &str = "acct-x86_64-unknown-linux-musl.tar.gz";
        const ZIP: &str = "acct-x86_64-pc-windows-msvc.zip";
        for (label, archive) in [
            ("nested", tar_gz(&[("acct-0.1.0/acct", BINARY)])),
            (
                "two binaries",
                tar_gz(&[("acct", BINARY), ("./acct", BINARY)]),
            ),
            (
                "extra binary",
                tar_gz(&[("acct", BINARY), ("tools/acct", b"other")]),
            ),
            ("traversal", tar_gz(&[("../acct", BINARY)])),
            ("absolute", tar_gz(&[("/tmp/acct", BINARY)])),
            ("symlink", tar_gz_typed(&[("acct", b"acct-real", b'2')])),
            ("empty", tar_gz(&[("acct", b"")])),
        ] {
            let error = extract_acct_binary(TAR, &archive).expect_err(label);
            assert!(error.to_string().contains("not usable"), "{label}: {error}");
        }
        let mut corrupt = zip(&[("acct.exe", BINARY)], 0);
        let at = corrupt
            .windows(BINARY.len())
            .position(|window| window == BINARY)
            .expect("stored payload");
        corrupt[at] ^= 0xff;
        for (label, archive) in [
            ("nested", zip(&[("acct-0.1.0/acct.exe", BINARY)], 8)),
            (
                "two binaries",
                zip(&[("acct.exe", BINARY), ("./acct.exe", BINARY)], 8),
            ),
            ("absolute", zip(&[("/acct.exe", BINARY)], 8)),
            ("unsupported method", zip(&[("acct.exe", BINARY)], 12)),
            ("corrupt payload", corrupt),
            ("truncated", {
                let mut bytes = zip(&[("acct.exe", BINARY)], 8);
                bytes.truncate(bytes.len() - 8);
                bytes
            }),
        ] {
            let error = extract_acct_binary(ZIP, &archive).expect_err(label);
            assert!(error.to_string().contains("not usable"), "{label}: {error}");
        }
    }

    #[test]
    fn refuses_a_truncated_tar_without_end_of_archive_blocks() {
        const TAR: &str = "acct-x86_64-unknown-linux-musl.tar.gz";
        let entry = [("acct", BINARY, b'0')];
        for end_blocks in [0, 1] {
            let archive = gzip(&tar_body(&entry, end_blocks));
            let error = extract_acct_binary(TAR, &archive).expect_err("truncated tar");
            assert!(error.to_string().contains("end-of-archive"), "{error}");
        }
        // A complete archive is accepted, and so is extra zero padding after its end.
        assert_eq!(
            extract_acct_binary(TAR, &gzip(&tar_body(&entry, 2))).unwrap(),
            BINARY
        );
        let mut padded = tar_body(&entry, 2);
        padded.resize(padded.len() + 8192, 0);
        assert_eq!(extract_acct_binary(TAR, &gzip(&padded)).unwrap(), BINARY);
        // Data after the end-of-archive marker is refused instead of ignored.
        let mut trailing = tar_body(&entry, 2);
        trailing.extend_from_slice(b"data after the end");
        let error = extract_acct_binary(TAR, &gzip(&trailing)).expect_err("data after the end");
        assert!(error.to_string().contains("after its end"), "{error}");
    }

    #[test]
    fn refuses_zip_entries_that_are_not_one_matching_regular_file() {
        const ZIP: &str = "acct-x86_64-pc-windows-msvc.zip";
        // The local header must repeat the central-directory name and metadata.
        let mut renamed = zip(&[("acct.exe", BINARY)], 0);
        renamed[30] = b'x';
        let error = extract_acct_binary(ZIP, &renamed).expect_err("local name mismatch");
        assert!(error.to_string().contains("local and central"), "{error}");

        let mut bad_crc = zip(&[("acct.exe", BINARY)], 0);
        bad_crc[14] ^= 0xff;
        let error = extract_acct_binary(ZIP, &bad_crc).expect_err("local crc mismatch");
        assert!(error.to_string().contains("disagrees"), "{error}");

        assert!(same_install_path(
            r"C:\Bin\acct.exe\",
            r"c:/bin/acct.exe",
            true
        ));
        assert!(!same_install_path(r"/home/a\acct", "/home/a/acct", false));
        assert!(!same_install_path("/home/a/acct ", "/home/a/acct", false));

        for (label, mode) in [
            ("symlink", 0o120_777),
            ("directory", 0o040_755),
            ("fifo", 0o010_644),
        ] {
            let archive = zip_with_mode(&[("acct.exe", BINARY)], 0, mode);
            let error = extract_acct_binary(ZIP, &archive).expect_err(label);
            assert!(error.to_string().contains("not usable"), "{label}: {error}");
        }
        // A regular file with an explicit Unix mode is still accepted.
        assert_eq!(
            extract_acct_binary(ZIP, &zip_with_mode(&[("acct.exe", BINARY)], 0, 0o100_755))
                .unwrap(),
            BINARY
        );
    }

    #[test]
    fn allows_only_https_github_release_hosts() {
        for url in [
            "https://github.com/owner/repo/releases/download/v1/acct.tar.gz",
            "https://objects.githubusercontent.com/blob",
            "https://release-assets.githubusercontent.com/blob",
            "https://codeload.github.com/owner/repo/tar.gz/v1",
            "https://release-assets.githubusercontent.com:443/blob",
            "https://owner.githubusercontent.com/blob",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(ensure_release_host(&url).is_ok(), "{url}");
        }
        for url in [
            "http://github.com/owner/repo",
            "https://evil.example.com/owner/repo",
            "https://github.com.evil.example/owner/repo",
            "https://github.com:8443/owner/repo",
            "https://user:pass@github.com/owner/repo",
            "https://.githubusercontent.com/blob",
            "file:///etc/passwd",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(ensure_release_host(&url).is_err(), "{url}");
        }
    }

    #[test]
    fn rejects_a_checksum_mismatch_before_installing() {
        let archive = tar_gz(&[("acct", BINARY)]);
        let transport = install_transport(POSIX_PROBE_REPORT, "/home/fixture/.local/bin/acct\n");
        let request = wsl_request();
        let error = install_remote_acct_with(&transport, request, |url| {
            if url.ends_with(SUMS_ASSET) {
                Ok(format!(
                    "{}  acct-x86_64-unknown-linux-musl.tar.gz\n",
                    "b".repeat(64)
                )
                .into_bytes())
            } else {
                Ok(archive.clone())
            }
        })
        .expect_err("hash mismatch");
        assert!(error.to_string().contains("SHA-256"), "{error}");
        assert!(transport.scripts().is_empty());
        assert!(transport.stdin_scripts().is_empty());
    }

    #[test]
    fn bundled_install_needs_no_repository_and_never_downloads_a_corrupt_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive = tar_gz(&[("acct", BINARY)]);
        let asset = asset_name("linux", "x86_64").unwrap();
        let path = dir.path().join(asset);
        fs::write(&path, &archive).unwrap();
        fs::write(
            dir.path().join(SUMS_ASSET),
            format!("{}  {asset}\n", sha256_hex(&archive)),
        )
        .unwrap();
        let transport = install_transport(
            "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctPath=/home/test/.local/bin/acct\n",
            "/home/test/.local/bin/acct\n",
        );
        let request = InstallAcctRequest {
            repo: None,
            tag: None,
            ..wsl_request()
        };
        let install = || {
            install_with_source(&transport, request.clone(), Some(dir.path()), |_| {
                panic!("offline installation must not request GitHub")
            })
        };
        let result = install().unwrap();
        assert_eq!(result.asset, asset);
        assert_eq!(
            result.version,
            Some(format!("acct {}", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(transport.stdin_scripts().len(), 1);
        fs::write(path, b"not the verified binary").unwrap();
        assert!(install().unwrap_err().to_string().contains("SHA-256"));
        assert_eq!(transport.stdin_scripts().len(), 1);
    }

    #[test]
    fn scoped_install_stages_each_write_and_stops_before_the_next_on_readiness_failure() {
        use crate::{peer_bootstrap::probe_bootstrap, ManagedNode};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let manifest = notice_fixture(LINUX_NOTICE);
        let archive = tar_gz(&release_entries("acct", LINUX_NOTICE, &manifest));
        let asset = asset_name("linux", "x86_64").unwrap();
        let hash = sha256_hex(&archive);
        let target = NodeTarget::Ssh {
            host: "fixture".into(),
            user: Some("fixture".into()),
        };
        let node = ManagedNode::new("fixture", "Fixture", target.clone());
        for reject_at in [0usize, 1, 2] {
            let probes = AtomicUsize::new(0);
            let writes = AtomicUsize::new(0);
            let receipt = format!("acct-licenses:{hash}");
            let transport = MockTransport::new(|_, _| panic!("unexpected generic exec"))
                .with_script_handler(move |_, _| {
                    let n = probes.fetch_add(1, Ordering::SeqCst);
                    if n == 1 {
                        let bin = STANDARD.encode("/home/fixture/.local/bin/acct");
                        let ident = "a".repeat(64);
                        let digest = "b".repeat(64);
                        Ok(crate::test_support::output(
                            0,
                            &format!("ACCT_PEER_PREFLIGHT {ident} {bin} {digest} {digest}\n"),
                        ))
                    } else {
                        Ok(crate::test_support::output(0, POSIX_PROBE_REPORT))
                    }
                })
                .with_stdin_script_handler(move |_, script, payload| {
                    let n = writes.fetch_add(1, Ordering::SeqCst);
                    assert!(script.starts_with("exec /bin/sh -c"));
                    if n == reject_at {
                        return Err(TransportError::CommandFailed {
                            message: "synthetic scoped readiness mismatch".into(),
                            exit_code: Some(125),
                            stdout: String::new(),
                            stderr: String::new(),
                        });
                    }
                    if payload == BINARY {
                        Ok(crate::test_support::output(
                            0,
                            "/home/fixture/.local/bin/acct\n",
                        ))
                    } else {
                        Ok(crate::test_support::output(0, &receipt))
                    }
                });
            let scope = probe_bootstrap(&transport, &node).unwrap();
            let request = InstallAcctRequest {
                candidate: DiscoveryCandidate {
                    id: node.id.clone(),
                    name: node.name.clone(),
                    target: target.clone(),
                },
                os: Some("linux".into()),
                arch: Some("x86_64".into()),
                repo: Some("owner/repo".into()),
                tag: Some("v0.4.0".into()),
            };
            let result = install_with_source_guarded(
                &transport,
                request,
                None,
                Some(&scope),
                release_fetch(asset, archive.clone()),
            );
            assert_eq!(result.is_ok(), reject_at == 2);
            assert_eq!(transport.peer_staged_calls(), (reject_at + 1).min(2));
            if reject_at < 2 {
                assert!(matches!(
                    result,
                    Err(TransportError::CommandFailed {
                        exit_code: Some(125),
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn requires_confirmation_for_the_same_archive_before_sending_the_executable() {
        let manifest = notice_fixture(LINUX_NOTICE);
        let archive = tar_gz(&release_entries("acct", LINUX_NOTICE, &manifest));
        let asset = asset_name("linux", "x86_64").unwrap();
        let hash = sha256_hex(&archive);
        for ok in [false, true] {
            let receipt = if ok {
                format!("acct-licenses:{hash}")
            } else {
                "acct-licenses:stale".to_owned()
            };
            let transport = install_transport(POSIX_PROBE_REPORT, "").with_stdin_script_handler(
                move |_, _, payload| {
                    Ok(crate::test_support::output(
                        0,
                        if payload == BINARY {
                            "/home/fixture/.local/bin/acct\n"
                        } else {
                            &receipt
                        },
                    ))
                },
            );
            let result = install_remote_acct_with(
                &transport,
                wsl_request(),
                release_fetch(asset, archive.clone()),
            );
            assert_eq!(result.is_ok(), ok, "{result:?}");
            let calls = transport.stdin_scripts();
            assert!(calls[0].1.contains(&hash));
            assert!(calls[0].1.contains("acct-licenses"));
            assert!(!calls[0].1.contains("Rust copyright"));
            assert_eq!(
                calls[0].2.len(),
                manifest.len() + b"MITNoticesRust copyright".len()
            );
            if ok {
                assert_eq!(calls.len(), 2);
                assert_eq!(calls[1].2, BINARY);
            } else {
                assert_eq!(calls.len(), 1);
                assert!(transport.scripts().is_empty());
            }
        }
    }

    #[test]
    fn installs_on_a_posix_target_through_the_stdin_script() {
        let archive = tar_gz(&[("acct", BINARY)]);
        let transport = install_transport(POSIX_PROBE_REPORT, "/home/fixture/.local/bin/acct\n");
        let result = install_remote_acct_with(
            &transport,
            wsl_request(),
            release_fetch("acct-x86_64-unknown-linux-musl.tar.gz", archive.clone()),
        )
        .expect("install succeeds");

        assert_eq!(result.installed_path, "/home/fixture/.local/bin/acct");
        assert_eq!(result.version.as_deref(), Some("acct 0.1.0"));
        assert_eq!(result.asset, "acct-x86_64-unknown-linux-musl.tar.gz");
        assert_eq!(result.sha256, sha256_hex(&archive));
        assert!(result.probe.ok && result.probe.acct_available);
        assert_eq!(result.probe.arch.as_deref(), Some("x86_64"));

        let scripts = transport.stdin_scripts();
        assert_eq!(scripts.len(), 1);
        let (target, script, stdin) = &scripts[0];
        assert!(matches!(target, NodeTarget::Wsl { .. }));
        assert_eq!(script, &posix_install_script(&sha256_hex(BINARY)));
        assert_eq!(stdin, BINARY);
        assert!(script.contains(r#"mkdir -p "$dir""#));
        // The staged binary is verified before it replaces the previous install.
        assert!(script.contains(r#"tmp=$(mktemp "$dir/.acct.tmp.XXXXXX")"#));
        assert!(script.contains(&format!("expected='{}'", sha256_hex(BINARY))));
        assert!(script.contains(r#""$actual" != "$expected""#));
        assert!(script.contains(r#""$tmp" --version"#));
        assert!(script.contains(r#"if [ -d "$target" ]"#));
        // The destination file itself is replaced, never a directory that appears there.
        assert!(script.contains(r#"mv -fT "$1" "$2""#));
        assert!(!script.contains(r#"mv -f "$tmp""#));
        // The verification probe runs after the install, never an `acct` execution.
        assert_eq!(transport.scripts().len(), 1);
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn windows_companion_is_optional_but_only_allowed_once_at_the_zip_root() {
        let legacy = extract_release("windows.zip", &zip(&[("acct.exe", BINARY)], 8)).unwrap();
        assert!(legacy.companion.is_none());
        let helper = b"fixture helper";
        let current = extract_release(
            "windows.zip",
            &zip(&[("acct.exe", BINARY), (WINDOWS_LAUNCHER, helper)], 8),
        )
        .unwrap();
        assert_eq!(current.binary, BINARY);
        assert_eq!(current.companion.as_deref(), Some(helper.as_slice()));
        let notices = notice_fixture(WINDOWS_NOTICE);
        let mut complete = release_entries("acct.exe", WINDOWS_NOTICE, &notices).to_vec();
        complete.push((WINDOWS_LAUNCHER, helper.as_slice()));
        let packaged = extract_release("windows.zip", &zip(&complete, 8)).unwrap();
        assert_eq!(packaged.notices.len(), 4);
        assert_eq!(packaged.companion.as_deref(), Some(helper.as_slice()));
        for entry in [
            "nested/acct-scheduled.exe",
            "/acct-scheduled.exe",
            "./acct-scheduled.exe",
            "ACCT-SCHEDULED.EXE",
        ] {
            assert!(extract_release(
                "windows.zip",
                &zip(&[("acct.exe", BINARY), (entry, helper)], 8)
            )
            .is_err());
        }
        assert!(extract_release(
            "windows.zip",
            &zip(
                &[
                    ("acct.exe", BINARY),
                    (WINDOWS_LAUNCHER, helper),
                    (WINDOWS_LAUNCHER, helper)
                ],
                8
            )
        )
        .is_err());
        assert!(extract_release(
            "linux.tar.gz",
            &tar_gz(&[("acct", BINARY), (WINDOWS_LAUNCHER, helper)])
        )
        .is_err());
        assert!(verify_pair_version("acct 0.3.0", "acct-scheduled 0.3.0").is_ok());
        assert!(verify_pair_version("acct 0.3.0", "acct-scheduled 0.2.0").is_err());
        assert!(verify_pair_version("acct 0.3.0", "acct 0.3.0").is_err());
    }

    #[test]
    fn windows_install_pair_uses_one_fixed_destination_script_and_two_payloads() {
        let helper = b"fixture helper";
        let archive = zip(&[("acct.exe", BINARY), (WINDOWS_LAUNCHER, helper)], 8);
        let transport = install_transport(
            r#"ACCT_PROBE {"os":"windows","arch":"x86_64","acctPath":"C:\\Users\\fixture\\AppData\\Local\\AccountSwitcher\\bin\\acct.exe","acctVersion":"0.3.0"}"#,
            "C:\\Users\\fixture\\AppData\\Local\\AccountSwitcher\\bin\\acct.exe\n",
        );
        let request = InstallAcctRequest {
            candidate: candidate(NodeTarget::Ssh {
                host: "fixture".into(),
                user: None,
            }),
            os: Some("windows".into()),
            arch: Some("amd64".into()),
            repo: Some("owner/repo".into()),
            tag: None,
        };
        let result = install_remote_acct_with(
            &transport,
            request,
            release_fetch("acct-x86_64-pc-windows-msvc.zip", archive),
        )
        .unwrap();
        assert!(result.installed_path.ends_with("acct.exe"));
        let scripts = transport.stdin_scripts();
        assert_eq!(scripts.len(), 1);
        let payload = std::str::from_utf8(&scripts[0].2).unwrap();
        let parts: Vec<_> = payload.lines().collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(STANDARD.decode(parts[0]).unwrap(), BINARY);
        assert_eq!(STANDARD.decode(parts[1]).unwrap(), helper);
        let script = windows_pair_install_script(&sha256_hex(BINARY), Some(helper));
        assert!(script.contains(&format!("$helperExpected = '{}'", sha256_hex(helper))));
        assert!(script.contains(
            "$helperTarget = Join-Path $dir 'acct-scheduled.exe'
$lockPath = Join-Path $dir '.acct-install.lock'"
        ));
        assert!(script.contains("acct and scheduler companion versions do not match"));
        assert!(script.contains("scheduler companion restoration failed"));
        for source in [script, windows_install_script(&sha256_hex(BINARY))] {
            assert!(source.contains("$lockPath = Join-Path $dir '.acct-install.lock'"));
            assert!(source.contains("[IO.FileShare]::None"));
            assert!(source.contains("$installLock.Dispose()"));
            assert!(!source.contains("Remove-Item -LiteralPath $lockPath"));
            assert!(source.contains("previous companion backup retained"));
        }
    }

    #[test]
    fn installs_on_a_windows_target_through_a_powershell_payload() {
        let archive = zip(&[("acct.exe", BINARY)], 8);
        let transport = install_transport(
            "ACCT_PROBE {\"os\":\"windows\",\"arch\":\"x86_64\",\"acctPath\":\"C:\\\\Users\\\\fixture\\\\AppData\\\\Local\\\\AccountSwitcher\\\\bin\\\\acct.exe\",\"acctVersion\":\"0.1.0\"}\n",
            "C:\\Users\\fixture\\AppData\\Local\\AccountSwitcher\\bin\\acct.exe\n",
        );
        let request = InstallAcctRequest {
            candidate: candidate(NodeTarget::Ssh {
                host: "office".into(),
                user: None,
            }),
            os: Some("windows".into()),
            arch: Some("amd64".into()),
            repo: Some("owner/repo".into()),
            tag: None,
        };
        let result = install_remote_acct_with(
            &transport,
            request,
            release_fetch("acct-x86_64-pc-windows-msvc.zip", archive.clone()),
        )
        .expect("install succeeds");

        assert_eq!(
            result.installed_path,
            r"C:\Users\fixture\AppData\Local\AccountSwitcher\bin\acct.exe"
        );
        assert_eq!(result.sha256, sha256_hex(&archive));
        let scripts = transport.stdin_scripts();
        assert_eq!(scripts.len(), 1);
        let (_, script, stdin) = &scripts[0];
        assert!(
            script
                .starts_with("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "),
            "{script}"
        );
        assert!(
            !script.contains("acct.exe"),
            "the payload stays off the command line"
        );
        let payload = std::str::from_utf8(stdin).unwrap();
        assert_eq!(STANDARD.decode(payload).unwrap(), BINARY);
        // The PowerShell script carries the digest of the verified binary.
        let script = windows_install_script(&sha256_hex(BINARY));
        assert!(script.contains(&format!("$expected = '{}'", sha256_hex(BINARY))));
        assert!(script.contains("[Security.Cryptography.SHA256]::Create()"));
    }

    #[test]
    fn wsl_windows_install_uses_windows_asset_and_rechecks_same_route() {
        let archive = zip(&[("acct.exe", BINARY)], 8);
        let transport = install_transport(
            r#"ACCT_PROBE {"os":"windows","arch":"aarch64","acctPath":"D:\\Apps\\acct.exe","acctVersion":"0.3.0"}"#,
            "D:\\Apps\\acct.exe\n",
        );
        let request = InstallAcctRequest {
            candidate: candidate(NodeTarget::Ssh {
                host: "fixture".into(),
                user: None,
            }),
            os: Some("wsl-windows".into()),
            arch: Some("arm64".into()),
            repo: Some("owner/repo".into()),
            tag: None,
        };
        let result = install_remote_acct_with(
            &transport,
            request,
            release_fetch("acct-aarch64-pc-windows-msvc.zip", archive),
        )
        .unwrap();
        assert_eq!(result.probe.os.as_deref(), Some("wsl-windows"));
        assert_eq!(result.installed_path, r"D:\Apps\acct.exe");
        assert_eq!(transport.scripts().len(), 1);
        assert!(transport.scripts()[0].1.contains(" wsl-windows "));
        assert!(transport.stdin_scripts()[0].1.contains(" wsl-windows "));
    }

    #[test]
    fn requires_the_platform_of_a_remote_target_and_a_usable_platform() {
        let transport = install_transport(POSIX_PROBE_REPORT, "/home/fixture/.local/bin/acct\n");
        let mut request = wsl_request();
        request.os = None;
        request.arch = None;
        // A WSL target is Linux by construction, so only the architecture is missing.
        let error = install_remote_acct_with(&transport, request.clone(), |_| unreachable!())
            .expect_err("missing architecture");
        assert!(error.to_string().contains("architecture"), "{error}");

        let mut ssh = request.clone();
        ssh.arch = Some("x86_64".into());
        ssh.candidate = candidate(NodeTarget::Ssh {
            host: "office".into(),
            user: None,
        });
        let error = install_remote_acct_with(&transport, ssh, |_| unreachable!())
            .expect_err("missing operating system");
        assert!(error.to_string().contains("operating system"), "{error}");

        let mut macos = request;
        macos.os = Some("macos".into());
        macos.arch = Some("x86_64".into());
        let error = install_remote_acct_with(&transport, macos, |_| unreachable!())
            .expect_err("unsupported platform");
        assert!(
            error.to_string().contains("no prebuilt acct release"),
            "{error}"
        );
    }

    #[test]
    fn reports_a_target_that_cannot_be_probed_after_installing() {
        let archive = tar_gz(&[("acct", BINARY)]);
        let transport =
            install_transport("ACCT_PROBE os=linux\n", "/home/fixture/.local/bin/acct\n");
        let error = install_remote_acct_with(
            &transport,
            wsl_request(),
            release_fetch("acct-x86_64-unknown-linux-musl.tar.gz", archive),
        )
        .expect_err("the probe must confirm the install");
        assert!(error.to_string().contains("does not report it"), "{error}");
    }

    #[test]
    fn refuses_an_install_the_probe_reports_at_another_path() {
        let archive = tar_gz(&[("acct", BINARY)]);
        let transport = install_transport(
            "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctPath=/usr/local/bin/acct\n",
            "/home/fixture/.local/bin/acct\n",
        );
        let error = install_remote_acct_with(
            &transport,
            wsl_request(),
            release_fetch("acct-x86_64-unknown-linux-musl.tar.gz", archive),
        )
        .expect_err("the probe reports a different acct");
        assert!(
            error.to_string().contains("reports /usr/local/bin/acct"),
            "{error}"
        );
    }

    #[test]
    fn reports_an_install_script_that_fails_or_lies() {
        let archive = tar_gz(&[("acct", BINARY)]);
        let failing = MockTransport::new(|_, _| unreachable!())
            .with_script_handler(|_, _| unreachable!())
            .with_stdin_script_handler(|_, _, _| {
                let mut output = crate::test_support::output(1, "");
                output.stderr = b"mkdir: permission denied".to_vec();
                Ok(output)
            });
        let error = install_remote_acct_with(
            &failing,
            wsl_request(),
            release_fetch("acct-x86_64-unknown-linux-musl.tar.gz", archive.clone()),
        )
        .expect_err("script failure");
        assert!(
            error.to_string().contains("install script failed"),
            "{error}"
        );

        let silent = MockTransport::new(|_, _| unreachable!())
            .with_script_handler(|_, _| unreachable!())
            .with_stdin_script_handler(|_, _, _| Ok(crate::test_support::output(0, "")));
        let error = install_remote_acct_with(
            &silent,
            wsl_request(),
            release_fetch("acct-x86_64-unknown-linux-musl.tar.gz", archive),
        )
        .expect_err("no reported path");
        assert!(error.to_string().contains("did not report"), "{error}");
    }

    #[test]
    fn compares_install_paths_by_the_target_filesystem_rules() {
        assert!(same_install_path(
            r"C:\Users\fixture\AppData\Local\AccountSwitcher\bin\acct.exe",
            "c:/users/fixture/appdata/local/accountswitcher/bin/acct.exe",
            true
        ));
        assert!(same_install_path(
            "/home/fixture/.local/bin/acct/",
            "/home/fixture/.local/bin/acct",
            false
        ));
        assert!(!same_install_path(
            "/home/fixture/.local/bin/ACCT",
            "/home/fixture/.local/bin/acct",
            false
        ));
        assert!(!same_install_path(
            "/usr/local/bin/acct",
            "/home/fixture/.local/bin/acct",
            false
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_install_lock_serializes_competing_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let primary = tmp.path().join("acct.exe");
        let companion = tmp.path().join(WINDOWS_LAUNCHER);
        let first = acquire_windows_install_lock(&primary).unwrap();
        let main = stage_binary(&primary, b"main A", None).unwrap();
        let helper = stage_binary(&companion, b"helper A", None).unwrap();
        std::thread::scope(|scope| {
            let second = scope.spawn(|| acquire_windows_install_lock(&primary).unwrap_err());
            let error = second.join().unwrap();
            assert!(
                error.to_string().contains("installation is in progress"),
                "{error}"
            );
        });
        commit_windows_pair(main, helper, &sha256_hex(b"helper A")).unwrap();
        assert_eq!(fs::read(&primary).unwrap(), b"main A");
        assert_eq!(fs::read(&companion).unwrap(), b"helper A");
        drop(first);

        let second = acquire_windows_install_lock(&primary).unwrap();
        let main = stage_binary(&primary, b"main B", None).unwrap();
        let helper = stage_binary(&companion, b"helper B", None).unwrap();
        commit_windows_pair(main, helper, &sha256_hex(b"helper B")).unwrap();
        drop(second);
        assert_eq!(fs::read(&primary).unwrap(), b"main B");
        assert_eq!(fs::read(&companion).unwrap(), b"helper B");
        assert!(tmp.path().join(WINDOWS_INSTALL_LOCK).is_file());
    }

    #[test]
    fn windows_companion_backup_survives_failed_restoration() {
        let tmp = tempfile::tempdir().unwrap();
        let companion = tmp.path().join(WINDOWS_LAUNCHER);
        let backup = stage_binary(&companion, b"verified previous helper", None).unwrap();
        let backup_path = backup.path.clone();
        let backup_hash = sha256_hex(b"verified previous helper");
        verify_staged_digest(&backup_path, &backup_hash).unwrap();
        // A modified destination cannot safely be overwritten or removed.
        fs::write(&companion, b"unrelated replacement").unwrap();
        let error = restore_windows_companion(
            &companion,
            &sha256_hex(b"our replacement"),
            Some((backup, backup_hash.clone())),
        )
        .unwrap_err();
        assert!(error.to_string().contains("backup retained"));
        assert!(error.to_string().contains(&backup_hash));
        assert_eq!(fs::read(&companion).unwrap(), b"unrelated replacement");
        assert_eq!(fs::read(&backup_path).unwrap(), b"verified previous helper");
    }

    #[cfg(windows)]
    #[test]
    fn windows_pair_rolls_back_helper_when_main_is_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        for had_helper in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let main_path = tmp.path().join("acct.exe");
            let helper_path = tmp.path().join(WINDOWS_LAUNCHER);
            fs::write(&main_path, b"old cli").unwrap();
            if had_helper {
                fs::write(&helper_path, b"old helper").unwrap();
            }

            // Only synthetic files: no binary execution or real install location.
            let main = stage_binary(&main_path, b"new cli", None).unwrap();
            let helper = stage_binary(&helper_path, b"new helper", None).unwrap();
            let helper_hash = sha256_hex(b"new helper");
            verify_staged_digest(&main.path, &sha256_hex(b"new cli")).unwrap();
            verify_staged_digest(&helper.path, &helper_hash).unwrap();

            // Deliberately deny the Windows rename of the original CLI.
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&main_path)
                .unwrap();
            let error = commit_windows_pair(main, helper, &helper_hash).unwrap_err();
            drop(held);
            assert!(!error.to_string().contains("restoration failed"), "{error}");
            assert_eq!(fs::read(&main_path).unwrap(), b"old cli");
            if had_helper {
                assert_eq!(fs::read(&helper_path).unwrap(), b"old helper");
            } else {
                assert!(!helper_path.exists());
            }
            assert_eq!(temporary_files(tmp.path()), 0);
        }
    }

    #[test]
    fn stages_windows_installs_under_the_per_user_application_data() {
        assert_eq!(
            windows_install_path(Path::new(r"C:\Users\fixture\AppData\Local")),
            PathBuf::from(r"C:\Users\fixture\AppData\Local")
                .join("AccountSwitcher")
                .join("bin")
                .join("acct.exe")
        );
        let temp = tempfile::tempdir().unwrap();
        let path = temp
            .path()
            .join("AccountSwitcher")
            .join("bin")
            .join("acct.exe");
        let staged = stage_binary(&path, BINARY, None).unwrap();
        let staged_path = staged.path.clone();
        assert_eq!(fs::read(&staged_path).unwrap(), BINARY);
        assert!(!path.exists(), "staging never touches the installed path");
        staged.commit().unwrap();
        assert_eq!(fs::read(&path).unwrap(), BINARY);
        assert!(
            !staged_path.exists(),
            "the temporary file is moved, not copied"
        );
        // Concurrent writers get distinct exclusive temporary files.
        let first = stage_binary(&path, b"second", None).unwrap();
        let second = stage_binary(&path, b"third", None).unwrap();
        assert_ne!(first.path, second.path);
        // Dropping an uncommitted stage removes its temporary file.
        drop(second);
        first.commit().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        // A binary that cannot run `--version` never replaces the install and leaves no litter.
        let error = install_local(&path, BINARY, None).expect_err("not an executable");
        assert!(error.to_string().contains("acct binary"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(temporary_files(path.parent().unwrap()), 0);
    }

    #[cfg(windows)]
    #[test]
    fn staging_refuses_an_internal_junction_before_creating_bin() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let link = tmp.path().join("AccountSwitcher");
        let result = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(stage_binary(&windows_install_path(tmp.path()), BINARY, None).is_err());
        assert!(!outside.join("bin").exists());
    }

    #[test]
    fn refuses_to_install_over_a_directory() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("acct");
        fs::create_dir(&path).unwrap();
        let error = stage_binary(&path, BINARY, None).expect_err("destination is a directory");
        assert!(error.to_string().contains("is a directory"), "{error}");
        assert!(path.is_dir(), "the directory is left untouched");
        assert_eq!(temporary_files(temp.path()), 0);
    }

    #[cfg(unix)]
    #[test]
    fn installs_a_verified_binary_and_replaces_the_previous_one() {
        use std::os::unix::fs::PermissionsExt;
        let script = b"#!/bin/sh\n[ \"$1\" = \"--version\" ] && exit 0\nexit 2\n";
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bin").join("acct");
        install_local(&path, script, Some(0o755)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), script);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        install_local(&path, b"#!/bin/sh\nexit 0\n", Some(0o755)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"#!/bin/sh\nexit 0\n");
        assert_eq!(temporary_files(path.parent().unwrap()), 0);
    }

    #[cfg(unix)]
    #[test]
    fn the_posix_script_verifies_before_it_replaces_an_install() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let run = |payload: &[u8]| {
            let mut command = process::hidden_command("sh");
            command
                .args(["-c", &posix_install_script(&sha256_hex(payload))])
                .env("HOME", home);
            process::run_with_stdin(command, payload, 60)
        };
        let good = b"#!/bin/sh\n[ \"$1\" = \"--version\" ] && exit 0\nexit 1\n";
        let output = run(good).expect("the install script runs");
        assert!(output.success(), "{}", output.stderr_text());
        let installed = home.join(".local").join("bin").join("acct");
        assert_eq!(
            output.stdout_text().trim_end().to_owned(),
            installed.display().to_string()
        );
        assert_eq!(fs::read(&installed).unwrap(), good);
        // A payload that cannot report a version is rejected before it replaces the install.
        let output = run(b"#!/bin/sh\nexit 1\n").expect("the install script runs");
        assert!(!output.success(), "{}", output.stdout_text());
        assert!(
            output.stderr_text().contains("failed --version"),
            "{}",
            output.stderr_text()
        );
        assert_eq!(fs::read(&installed).unwrap(), good);
        // A payload that does not match the verified digest never even runs.
        let mut command = process::hidden_command("sh");
        command
            .args(["-c", &posix_install_script(&sha256_hex(b"other binary"))])
            .env("HOME", home);
        let output = process::run_with_stdin(command, good, 60).expect("the install script runs");
        assert!(!output.success(), "{}", output.stdout_text());
        assert!(
            output.stderr_text().contains("SHA-256"),
            "{}",
            output.stderr_text()
        );
        assert_eq!(fs::read(&installed).unwrap(), good);
        // An existing directory is refused instead of being replaced or nested into.
        fs::remove_file(&installed).unwrap();
        fs::create_dir(&installed).unwrap();
        let output = run(good).expect("the install script runs");
        assert!(!output.success(), "{}", output.stdout_text());
        assert!(
            output.stderr_text().contains("directory"),
            "{}",
            output.stderr_text()
        );
        assert!(installed.is_dir());
        // Neither path leaves a temporary file behind.
        assert_eq!(temporary_files(installed.parent().unwrap()), 0);
    }

    fn temporary_files(directory: &Path) -> usize {
        fs::read_dir(directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".acct.tmp.")
            })
            .count()
    }

    #[cfg(unix)]
    #[test]
    fn extracts_the_archive_the_release_script_produces_on_posix() {
        let Some(tar) = process::find_in_path("tar") else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().join("staging");
        fs::create_dir(&staging).unwrap();
        let manifest = notice_fixture(LINUX_NOTICE);
        let entries = release_entries("acct", LINUX_NOTICE, &manifest);
        for (name, bytes) in entries {
            fs::write(staging.join(name), bytes).unwrap();
        }
        let archive = temp.path().join("acct-x86_64-unknown-linux-musl.tar.gz");
        let mut command = process::hidden_command(tar);
        command
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&staging)
            .args(entries.map(|(name, _)| name));
        let output = process::run(command, 120).expect("tar runs");
        assert!(output.success(), "{}", output.stderr_text());
        let bytes = fs::read(&archive).unwrap();
        assert_eq!(
            extract_acct_binary("acct-x86_64-unknown-linux-musl.tar.gz", &bytes).unwrap(),
            BINARY
        );
    }

    #[cfg(windows)]
    #[test]
    fn extracts_the_archive_the_release_script_produces() {
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().join("staging");
        fs::create_dir(&staging).unwrap();
        let manifest = notice_fixture(WINDOWS_NOTICE);
        for (name, bytes) in release_entries("acct.exe", WINDOWS_NOTICE, &manifest) {
            fs::write(staging.join(name), bytes).unwrap();
        }
        let archive = temp.path().join("acct-x86_64-pc-windows-msvc.zip");
        let mut command = process::hidden_command(process::powershell_program());
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Compress-Archive -Path '{}' -DestinationPath '{}' -Force",
                staging.join("*").display(),
                archive.display()
            ),
        ]);
        let output = process::run(command, 120).expect("Compress-Archive runs");
        assert!(output.success(), "{}", output.stderr_text());
        let bytes = fs::read(&archive).unwrap();
        assert_eq!(
            extract_acct_binary("acct-x86_64-pc-windows-msvc.zip", &bytes).unwrap(),
            BINARY
        );
    }

    /// Minimal valid tar archive, so the parser is tested against the format and not our writer.
    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let typed = entries
            .iter()
            .map(|(name, data)| (*name, *data, b'0'))
            .collect::<Vec<_>>();
        tar_gz_typed(&typed)
    }

    /// Same, with an explicit tar type flag per entry (`0` file, `2` symlink, `5` directory).
    fn tar_gz_typed(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
        gzip(&tar_body(entries, 2))
    }

    /// Gzip a tar body exactly as given, so tests can omit the end-of-archive blocks.
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Tar body with `end_blocks` trailing zero records (a real archive writes two).
    fn tar_body(entries: &[(&str, &[u8], u8)], end_blocks: usize) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data, kind) in entries {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000755\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[156] = *kind;
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            header[148..156].copy_from_slice(b"        ");
            let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            tar.resize(tar.len() + (512 - data.len() % 512) % 512, 0);
        }
        tar.resize(tar.len() + end_blocks * 512, 0);
        tar
    }

    /// Minimal zip archive with stored (`0`) or deflated (`8`) entries.
    fn zip(entries: &[(&str, &[u8])], method: u16) -> Vec<u8> {
        zip_with_mode(entries, method, 0)
    }

    /// Same, with a Unix mode in the high half of every entry's external attributes.
    fn zip_with_mode(entries: &[(&str, &[u8])], method: u16, unix_mode: u32) -> Vec<u8> {
        let mut body = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let stored = match method {
                8 => {
                    let mut encoder =
                        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                    encoder.write_all(data).unwrap();
                    encoder.finish().unwrap()
                }
                _ => data.to_vec(),
            };
            let offset = body.len() as u32;
            let crc = crc32(data);
            body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&method.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&crc.to_le_bytes());
            body.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&stored);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&(unix_mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let central_offset = body.len() as u32;
        body.extend_from_slice(&central);
        body.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        body.extend_from_slice(&(central.len() as u32).to_le_bytes());
        body.extend_from_slice(&central_offset.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body
    }
}
