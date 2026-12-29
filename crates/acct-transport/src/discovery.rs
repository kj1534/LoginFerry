//! Read-only device discovery: local machine, `~/.ssh/config` aliases and WSL distributions.
//!
//! Probes inspect OS and executable metadata without executing a discovered `acct`.

use std::{
    collections::HashSet,
    env, fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    parallel_map, process, redact, ExecOutput, LocalTransport, ManagedNode, NodeTarget, Transport,
    TransportError,
};

/// Upper bound on concurrently running probes, so discovery cannot flood `ssh` or `wsl`.
pub const MAX_CONCURRENT_PROBES: usize = 6;
/// Each probe is read-only and short; a slow host is reported as an error instead of stalling.
pub const PROBE_TIMEOUT_SECS: u64 = 12;

const MARKER: &str = "ACCT_PROBE ";

/// Read-only POSIX probe. Use shell builtins and read-only tests, even on an unconfigured host.
const POSIX_PROBE: &str = r#"
os=unknown
if [ -r /proc/sys/kernel/ostype ] && IFS= read -r kernel </proc/sys/kernel/ostype && [ "$kernel" = Linux ]; then
    os=linux
    if [ -r /proc/version ] && IFS= read -r version </proc/version; then
        case "$version" in *[Mm]icrosoft*) os=wsl;; esac
    fi
fi
case "$acct_bin" in
    '') acct= ;;
    */*) acct=$acct_bin ;;
    *) acct=$(PATH="$HOME/.local/bin:$PATH" command -v "$acct_bin") ;;
esac
if [ ! -f "$acct" ] || [ ! -x "$acct" ]; then acct=; fi
arch=$(uname -m 2>/dev/null)
case "$arch" in
    amd64) arch=x86_64 ;;
    arm64) arch=aarch64 ;;
esac
harnesses=
for tool in codex agy; do
    found=$(PATH="$HOME/.local/bin:$PATH" command -v "$tool")
    if [ -n "$found" ] && [ -f "$found" ] && [ -x "$found" ]; then
        if [ -n "$harnesses" ]; then harnesses="$harnesses,$tool"; else harnesses=$tool; fi
    fi
done
printf 'ACCT_PROBE os=%s\n' "$os"
printf 'ACCT_PROBE arch=%s\n' "$arch"
printf 'ACCT_PROBE acctPath=%s\n' "$acct"
printf 'ACCT_PROBE harnesses=%s\n' "$harnesses"
"#;

pub(crate) const WINDOWS_RESOLVE: &str = r#"
$acctPath = $null
if ($null -ne $acctBin) {
    if ($acctBin -and (Test-Path -LiteralPath $acctBin -PathType Leaf)) {
        $acctPath = (Get-Item -LiteralPath $acctBin -ErrorAction SilentlyContinue).FullName
    } elseif ($acctBin -and $acctBin -notmatch '[\\/:]') {
        $acct = Get-Command -Name ([WildcardPattern]::Escape($acctBin)) -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($acct) { $acctPath = $acct.Source }
    }
} else {
    # The standalone CLI install remains authoritative for unmanaged auto-discovery.
    # A fresh desktop install also carries acct; both per-user paths precede PATH.
    if ($env:LOCALAPPDATA) {
        foreach ($relative in 'AccountSwitcher\bin\acct.exe', 'Programs\LoginFerry\app\acct.exe') {
            $installed = Join-Path $env:LOCALAPPDATA $relative
            if (Test-Path -LiteralPath $installed -PathType Leaf) { $acctPath = $installed; break }
        }
    }
    if (-not $acctPath) {
        $acct = Get-Command acct.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($acct) { $acctPath = $acct.Source }
    }
}
if ($acctPath -and [IO.Path]::GetExtension($acctPath) -ine '.exe') { $acctPath = $null }
"#;

/// Read-only Windows probe, run through an encoded PowerShell command.
const WINDOWS_PROBE: &str = r#"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'x86_64' } 'ARM64' { 'aarch64' } default { $env:PROCESSOR_ARCHITECTURE } }
$version = if ($acctPath) { (Get-Item -LiteralPath $acctPath).VersionInfo.ProductVersion }
$harnesses = @()
$codex = Get-Command codex,codex.exe,codex.cmd -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($codex) { $harnesses += 'codex' }
$agy = Get-Command agy,agy.exe,agy.cmd -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $agy -and $env:LOCALAPPDATA) {
    $installed = Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe'
    if (Test-Path -LiteralPath $installed -PathType Leaf) { $agy = $installed }
}
if ($agy) { $harnesses += 'agy' }
$report = @{ os = 'windows'; arch = $arch; acctPath = $acctPath; acctVersion = if ($version) { [string]$version } else { $null }; harnesses = ($harnesses -join ',') }
[Console]::WriteLine('ACCT_PROBE ' + ($report | ConvertTo-Json -Compress))
"#;

/// A machine that could be added to the fleet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCandidate {
    pub id: String,
    pub name: String,
    pub target: NodeTarget,
}

/// What a read-only probe learned about one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCandidateResult {
    pub candidate: DiscoveryCandidate,
    pub ok: bool,
    pub os: Option<String>,
    /// Normalized CPU architecture (`x86_64` / `aarch64`), used to pick a release asset.
    #[serde(default)]
    pub arch: Option<String>,
    pub acct_available: bool,
    pub acct_version: Option<String>,
    pub acct_bin_hint: Option<String>,
    /// Agent harnesses (`codex`, `agy`) found on the target, in probe order.
    #[serde(default)]
    pub harnesses: Vec<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub connectivity: Option<DeviceConnectivity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Ready,
    MissingAcct,
    Unreachable,
    AcctError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConnectivity {
    pub state: DeviceState,
    pub summary: Option<String>,
    pub technical_details: Option<crate::TechnicalDetails>,
}

impl DeviceConnectivity {
    pub(crate) fn ready() -> Self {
        Self {
            state: DeviceState::Ready,
            summary: None,
            technical_details: None,
        }
    }

    fn missing_acct() -> Self {
        Self {
            state: DeviceState::MissingAcct,
            summary: Some("acct CLI is not installed or executable on this device".into()),
            technical_details: None,
        }
    }

    pub(crate) fn failed(state: DeviceState, error: &TransportError) -> Self {
        Self {
            state,
            summary: Some(probe_error(error)),
            technical_details: Some(error.technical_details()),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeReport {
    os: String,
    #[serde(default)]
    arch: Option<String>,
    acct_path: Option<String>,
    acct_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_harnesses")]
    harnesses: Vec<String>,
}

impl ProbeReport {
    fn connectivity(&self) -> DeviceConnectivity {
        if self.acct_path.is_some() {
            DeviceConnectivity::ready()
        } else {
            DeviceConnectivity::missing_acct()
        }
    }
}

/// Accept `"codex,agy"` or `["codex", "agy"]` and keep only known harnesses, in order.
fn normalize_harnesses(value: Option<&serde_json::Value>) -> Vec<String> {
    let candidates: Vec<&str> = match value {
        Some(serde_json::Value::String(text)) => text.split(',').collect(),
        Some(serde_json::Value::Array(items)) => {
            items.iter().filter_map(serde_json::Value::as_str).collect()
        }
        _ => Vec::new(),
    };
    let mut harnesses: Vec<String> = Vec::new();
    for candidate in candidates {
        let candidate = candidate.trim();
        if matches!(candidate, "codex" | "agy") && !harnesses.iter().any(|seen| seen == candidate) {
            harnesses.push(candidate.to_owned());
        }
    }
    harnesses
}

fn deserialize_harnesses<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(normalize_harnesses(value.as_ref()))
}

/// Read-only check for the agent harnesses this machine already has on `PATH`.
fn local_harnesses() -> Vec<String> {
    // On Windows, find_in_path already tries .exe for names without an extension.
    let extensions: &[&str] = if cfg!(windows) {
        &["cmd", "bat"]
    } else {
        &["exe", "cmd"]
    };
    let in_path = |name: &str| {
        process::find_in_path(name).is_some()
            || extensions
                .iter()
                .any(|ext| process::find_in_path(&format!("{name}.{ext}")).is_some())
    };
    let installed_agy = env::var_os("LOCALAPPDATA")
        .map(|root| PathBuf::from(root).join("agy").join("bin").join("agy.exe"))
        .is_some_and(|path| process::executable(&path));
    let mut harnesses = Vec::new();
    if in_path("codex") {
        harnesses.push("codex".to_owned());
    }
    if installed_agy || in_path("agy") {
        harnesses.push("agy".to_owned());
    }
    harnesses
}

fn posix_probe(acct_bin: Option<&Path>) -> String {
    let bin = crate::remote_acct_bin(acct_bin, false).unwrap_or_default();
    format!("acct_bin={}\n{POSIX_PROBE}", process::shell_quote(bin))
}

fn windows_probe_command(acct_bin: Option<&Path>) -> String {
    let bin = acct_bin.map_or_else(
        || "$null".into(),
        |path| {
            process::powershell_single_quote(
                crate::remote_acct_bin(Some(path), true).unwrap_or_default(),
            )
        },
    );
    format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}",
        process::powershell_encode(&format!(
            "$acctBin = {bin}\n{WINDOWS_RESOLVE}\n{WINDOWS_PROBE}"
        ))
    )
}

fn parse_probe_report(output: &ExecOutput) -> Option<ProbeReport> {
    if !output.success() {
        return None;
    }
    let mut windows = None;
    let mut fields = serde_json::Map::new();
    for line in std::str::from_utf8(&output.stdout).ok()?.lines() {
        let Some(body) = line.strip_prefix(MARKER) else {
            continue;
        };
        if body.starts_with('{') {
            if windows.is_some() {
                return None;
            }
            windows = Some(serde_json::from_str::<ProbeReport>(body).ok()?);
        } else {
            let (key, value) = body.split_once('=')?;
            if !matches!(
                key,
                "os" | "arch" | "acctPath" | "acctVersion" | "harnesses"
            ) || fields
                .insert(key.to_owned(), serde_json::Value::String(value.to_owned()))
                .is_some()
            {
                return None;
            }
        }
    }
    let mut report = match windows {
        Some(report) if fields.is_empty() && report.os == "windows" => report,
        None => serde_json::from_value(serde_json::Value::Object(fields)).ok()?,
        _ => return None,
    };
    if !matches!(report.os.as_str(), "linux" | "wsl" | "windows" | "unknown") {
        return None;
    }
    report.acct_path = report.acct_path.filter(|path| {
        crate::remote_acct_bin(Some(Path::new(path)), report.os == "windows").is_ok()
            && redact::redact_text(path, &[]) == *path
    });
    report.arch = report
        .arch
        .map(|arch| arch.trim().to_ascii_lowercase())
        .filter(|arch| {
            !arch.is_empty()
                && arch
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        });
    report.acct_version = report
        .acct_version
        .filter(|version| !version.trim().is_empty())
        .map(|version| redact::redact_text(&version, &[]));
    Some(report)
}

fn probe_script<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    script: &str,
) -> Result<ProbeReport, TransportError> {
    let output = transport.exec_script(target, script, PROBE_TIMEOUT_SECS)?;
    if !output.success() {
        return Err(TransportError::command_failed(
            "device probe failed",
            &output,
        ));
    }
    parse_probe_report(&output).ok_or_else(|| {
        TransportError::protocol("the device returned no probe report", output.stderr_text())
    })
}

fn probe_error(error: &TransportError) -> String {
    let details = error.technical_details();
    if let Some(output) = details.stderr.as_deref().or(details.stdout.as_deref()) {
        let excerpt: String = output
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or(output)
            .chars()
            .take(300)
            .collect();
        return format!("{} ({excerpt})", details.message);
    }
    details.message
}

pub(crate) fn ssh_connection_failed(error: &TransportError) -> bool {
    matches!(
        error.root_cause(),
        TransportError::CommandFailed {
            exit_code: Some(255),
            ..
        } | TransportError::Io(_)
    )
}

/// Probe the executable the app would use. On SSH, try the configured dialect first.
fn probe_report<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    acct_bin: Option<&Path>,
    os_hint: Option<&str>,
) -> Result<ProbeReport, TransportError> {
    target.validate()?;
    if crate::via_wsl(os_hint) {
        if !matches!(target, NodeTarget::Ssh { .. }) {
            return Err(TransportError::invalid_target(
                "Windows via WSL requires an SSH host",
            ));
        }
        crate::ssh_acct_bin(acct_bin, os_hint)?;
        let command = crate::windows_via_wsl(&windows_probe_command(acct_bin));
        let mut report = probe_script(transport, target, &command)?;
        if report.os != "windows" {
            return Err(TransportError::protocol(
                "Expected the Windows host through WSL",
                "",
            ));
        }
        report.os = crate::WSL_WINDOWS.into();
        return Ok(report);
    }
    let windows_hint = crate::windows_shell(os_hint);
    match target {
        NodeTarget::Local => {
            let acct_path = LocalTransport::new(None)
                .resolve(acct_bin)
                .ok()
                .and_then(|path| {
                    path.to_str()
                        .filter(|path| redact::redact_text(path, &[]) == *path)
                        .map(str::to_owned)
                });
            Ok(ProbeReport {
                acct_path,
                os: env::consts::OS.to_owned(),
                arch: Some(env::consts::ARCH.to_owned()),
                acct_version: None,
                harnesses: local_harnesses(),
            })
        }
        NodeTarget::Wsl { .. } => probe_script(transport, target, &posix_probe(acct_bin)),
        NodeTarget::Ssh { .. } => {
            let probe = |windows| {
                let script = if windows {
                    windows_probe_command(acct_bin)
                } else {
                    process::posix_remote_script(&posix_probe(acct_bin))
                };
                probe_script(transport, target, &script)
            };
            match probe(windows_hint) {
                Ok(report) => Ok(report),
                Err(error)
                    if ssh_connection_failed(&error)
                        || matches!(
                            error,
                            TransportError::Timeout(_) | TransportError::UnsupportedTarget
                        ) =>
                {
                    Err(error)
                }
                Err(first) => probe(!windows_hint).map_err(|second| {
                    let (posix, windows) = if windows_hint {
                        (second, first)
                    } else {
                        (first, second)
                    };
                    TransportError::protocol(
                        format!(
                            "POSIX probe failed ({}), Windows probe failed ({})",
                            probe_error(&posix),
                            probe_error(&windows)
                        ),
                        "",
                    )
                }),
            }
        }
    }
}

pub(crate) fn probe_connectivity<T: Transport + ?Sized>(
    transport: &T,
    node: &ManagedNode,
    local_acct_bin: Option<&Path>,
) -> Option<DeviceConnectivity> {
    let node_acct_bin = node.acct_bin_path();
    let acct_bin = node_acct_bin
        .as_deref()
        .or(local_acct_bin.filter(|_| node.target == NodeTarget::Local));
    match probe_report(transport, &node.target, acct_bin, node.os_hint.as_deref()) {
        Ok(report) => Some(report.connectivity()),
        Err(TransportError::UnsupportedTarget) => None,
        Err(error) => Some(DeviceConnectivity::failed(DeviceState::Unreachable, &error)),
    }
}

/// Check the exact endpoint and optional executable selected by a manual edit.
/// An explicit Windows-via-WSL route cannot fall back to the Linux installation.
pub fn probe_node<T: Transport + ?Sized>(
    transport: &T,
    node: &ManagedNode,
    local_acct_bin: Option<&Path>,
) -> ProbeCandidateResult {
    let candidate = DiscoveryCandidate {
        id: node.id.clone(),
        name: node.name.clone(),
        target: node.target.clone(),
    };
    let path = node.acct_bin_path();
    probe_candidate(
        transport,
        &candidate,
        path.as_deref()
            .or(local_acct_bin.filter(|_| node.target == NodeTarget::Local)),
        node.os_hint.as_deref(),
    )
}

fn probe_candidate<T: Transport + ?Sized>(
    transport: &T,
    candidate: &DiscoveryCandidate,
    acct_bin: Option<&Path>,
    os_hint: Option<&str>,
) -> ProbeCandidateResult {
    let report = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        probe_report(transport, &candidate.target, acct_bin, os_hint)
    }))
    .unwrap_or_else(|_| {
        Err(TransportError::protocol(
            "device probe stopped unexpectedly",
            "",
        ))
    });
    let (os, arch, acct_version, acct_bin_hint, acct_available, harnesses, error) = match &report {
        Ok(report) => (
            Some(report.os.clone()),
            report.arch.clone(),
            report.acct_version.clone(),
            report.acct_path.clone(),
            report.acct_path.is_some(),
            report.harnesses.clone(),
            None,
        ),
        Err(error) => (
            None,
            None,
            None,
            None,
            false,
            Vec::new(),
            Some(probe_error(error)),
        ),
    };
    let connectivity = match &report {
        Ok(report) => report.connectivity(),
        Err(error) => DeviceConnectivity::failed(DeviceState::Unreachable, error),
    };
    ProbeCandidateResult {
        candidate: candidate.clone(),
        ok: report.is_ok(),
        os,
        arch,
        acct_available,
        acct_version,
        acct_bin_hint,
        harnesses,
        error,
        connectivity: Some(connectivity),
    }
}

/// Probe every candidate concurrently, preserving the input order.
pub fn probe_candidates<T: Transport + ?Sized>(
    transport: &T,
    candidates: &[DiscoveryCandidate],
    local_acct_bin: Option<&Path>,
) -> Vec<ProbeCandidateResult> {
    parallel_map(candidates, MAX_CONCURRENT_PROBES, |candidate| {
        let path = local_acct_bin.filter(|_| candidate.target == NodeTarget::Local);
        probe_candidate(transport, candidate, path, None)
    })
}

/// Split one `ssh_config` line into words, honouring quotes, escapes and comments.
fn config_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = line.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars
                .peek()
                .is_some_and(|next| next.is_whitespace() || matches!(next, '"' | '\'' | '#')) =>
            {
                word.push(chars.next().expect("peeked character"));
            }
            '"' | '\'' if quote.is_none() => quote = Some(ch),
            '"' | '\'' if quote == Some(ch) => quote = None,
            '#' if quote.is_none() => break,
            ch if quote.is_none() && (ch.is_whitespace() || (ch == '=' && words.is_empty())) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                if words.len() == 1 && ch.is_whitespace() {
                    while chars.peek().is_some_and(|next| next.is_whitespace()) {
                        chars.next();
                    }
                    if chars.peek() == Some(&'=') {
                        chars.next();
                    }
                }
            }
            _ => word.push(ch),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

fn wildcard_matches(pattern: &str, value: &str) -> bool {
    let mut matches = vec![false; value.chars().count() + 1];
    matches[0] = true;
    for pattern_char in pattern.chars() {
        let mut previous = matches[0];
        matches[0] &= pattern_char == '*';
        for (index, value_char) in value.chars().enumerate() {
            let end = index + 1;
            let current = matches[end];
            matches[end] = match pattern_char {
                '*' => current || matches[index],
                '?' => previous,
                literal => previous && literal == value_char,
            };
            previous = current;
        }
    }
    matches.last().copied().unwrap_or(false)
}

// Bound work even when lots of files match a glob or an Include graph expands repeatedly.
const MAX_CONFIG_PATHS: usize = 256;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

fn include_paths(ssh_dir: &Path, relative: &Path) -> io::Result<Vec<PathBuf>> {
    if !relative.components().all(|part| {
        matches!(part, Component::Normal(name) if name.to_str().is_some_and(|name| {
            name.len() <= 255 && (!cfg!(windows) || !name.ends_with(['.', ' ']))
        }))
    }) {
        return Ok(Vec::new());
    }
    let mut paths = vec![ssh_dir.to_path_buf()];
    for component in relative.components() {
        let name = component.as_os_str().to_string_lossy();
        let mut next = Vec::new();
        for parent in paths {
            if !plain_metadata(&parent)?.is_some_and(|entry| entry.is_dir()) {
                continue;
            }
            if name.contains(['*', '?']) {
                for entry in fs::read_dir(parent)? {
                    let entry = entry?;
                    let file_name = entry.file_name();
                    let file_name = file_name.to_string_lossy();
                    if (name.starts_with('.') || !file_name.starts_with('.'))
                        && wildcard_matches(&name, &file_name)
                    {
                        next.push(entry.path());
                        if next.len() > MAX_CONFIG_PATHS {
                            return Err(config_limit());
                        }
                    }
                }
            } else {
                next.push(parent.join(component));
            }
        }
        paths = next;
    }
    paths.sort();
    Ok(paths)
}

fn config_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "SSH configuration exceeds the discovery limit",
    )
}

fn plain_metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Includes links, junctions and other volume or cloud redirects.
        if metadata.file_attributes() & 0x400 != 0 {
            return Ok(None);
        }
    }
    Ok((!metadata.file_type().is_symlink()).then_some(metadata))
}

#[cfg(windows)]
fn local_root(path: &Path) -> bool {
    use std::path::Prefix;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return false;
    };
    if !path.is_absolute() {
        return false;
    }
    let root = [drive.into(), b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a NUL-terminated drive root. Network mappings report DRIVE_REMOTE.
    matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6)
}

#[cfg(not(windows))]
fn local_root(path: &Path) -> bool {
    path.is_absolute() && !path.as_os_str().to_string_lossy().starts_with("//")
}

/// Collect literal `Host` aliases from `~/.ssh/config`, following `Include` directives.
///
/// Includes stay within the local `~/.ssh` tree and never follow links. Match criteria are
/// indexed without evaluation; probes then connect through the user's SSH config, so an alias
/// resolves to the same endpoint the managed connection uses.
pub fn ssh_aliases(home: &Path) -> io::Result<Vec<String>> {
    if !local_root(home) || home.components().any(|part| part == Component::ParentDir) {
        return Ok(Vec::new());
    }
    // The OS-provided home can be relocated to another local drive. Resolve this root
    // once. From .ssh onward, no link or reparse point is followed.
    let canonical_home = match fs::canonicalize(home) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let ssh_dir = canonical_home.join(".ssh");
    let original_ssh = home.join(".ssh");
    if !local_root(&canonical_home)
        || !plain_metadata(&ssh_dir)?.is_some_and(|entry| entry.is_dir())
    {
        return Ok(Vec::new());
    }
    let mut visited = HashSet::new();
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    let mut files = vec![ssh_dir.join("config")];
    while let Some(path) = files.pop() {
        if !visited.insert(path.clone())
            || !plain_metadata(&path)?.is_some_and(|entry| entry.is_file())
        {
            continue;
        }
        if visited.len() > MAX_CONFIG_PATHS {
            return Err(config_limit());
        }
        let mut config = String::new();
        fs::File::open(path)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut config)?;
        if config.len() as u64 > MAX_CONFIG_BYTES {
            return Err(config_limit());
        }
        let mut includes = Vec::new();
        for line in config.lines() {
            let words = config_words(line);
            let Some((directive, args)) = words.split_first() else {
                continue;
            };
            if directive.eq_ignore_ascii_case("host") {
                for alias in args.iter().filter(|alias| process::valid_ssh_host(alias)) {
                    if seen.insert(alias.to_ascii_lowercase()) {
                        aliases.push(alias.clone());
                    }
                }
            } else if directive.eq_ignore_ascii_case("include") {
                for arg in args {
                    if arg.starts_with(r"\\")
                        || arg.starts_with("//")
                        || arg.contains(':') && !cfg!(windows)
                        || Path::new(arg)
                            .components()
                            .any(|part| part == Component::ParentDir)
                    {
                        continue;
                    }
                    let path = if let Some(relative) =
                        arg.strip_prefix("~/").or_else(|| arg.strip_prefix("~\\"))
                    {
                        home.join(relative)
                    } else {
                        ssh_dir.join(arg)
                    };
                    if let Ok(relative) = path
                        .strip_prefix(&ssh_dir)
                        .or_else(|_| path.strip_prefix(&original_ssh))
                    {
                        // A colon in a relative Windows component can address an alternate data stream.
                        if relative.to_string_lossy().contains(':') {
                            continue;
                        }
                        includes.extend(include_paths(&ssh_dir, relative)?);
                        if visited.len() + files.len() + includes.len() > MAX_CONFIG_PATHS {
                            return Err(config_limit());
                        }
                    }
                }
            }
        }
        files.extend(includes.into_iter().rev());
    }
    Ok(aliases)
}

/// Decode `wsl -l -q`, which writes UTF-16LE on some Windows builds and UTF-8 on others.
pub fn parse_wsl_list(raw: &[u8]) -> Vec<String> {
    let decoded = if raw.starts_with(&[0xff, 0xfe]) || raw.contains(&0) {
        let bytes = raw.strip_prefix(&[0xff, 0xfe]).unwrap_or(raw);
        let (pairs, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return Vec::new();
        }
        let words = pairs.iter().copied().map(u16::from_le_bytes);
        String::from_utf16(&words.collect::<Vec<_>>()).ok()
    } else {
        std::str::from_utf8(raw).ok().map(str::to_owned)
    };
    let Some(decoded) = decoded else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    decoded
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|line| {
            process::validate_endpoint_token(line).is_some() && seen.insert(line.to_lowercase())
        })
        .map(str::to_owned)
        .collect()
}

/// Ask `wsl.exe` for installed distributions. Failure means "none found", never an error.
pub fn discover_wsl_distros() -> Vec<String> {
    let mut command = process::hidden_command(process::wsl_program());
    command.args(["-l", "-q"]);
    match process::run(command, 8) {
        Ok(output) if output.success() => parse_wsl_list(&output.stdout),
        _ => Vec::new(),
    }
}

/// Enumerate the local machine, SSH aliases and WSL distributions.
///
/// The local machine and the WSL distributions are always reported. An unreadable
/// `~/.ssh/config` only drops the SSH aliases, so a broken or unparsable configuration cannot
/// hide the machines the app already runs on.
pub fn discover_candidates() -> Result<Vec<DiscoveryCandidate>, TransportError> {
    let mut candidates = vec![DiscoveryCandidate {
        id: "local".into(),
        name: "Local".into(),
        target: NodeTarget::Local,
    }];
    let home = env::var_os("USERPROFILE")
        .filter(|home| !home.is_empty())
        .or_else(|| env::var_os("HOME").filter(|home| !home.is_empty()));
    if let Some(home) = home {
        if let Ok(aliases) = ssh_aliases(Path::new(&home)) {
            candidates.extend(aliases.into_iter().map(|alias| DiscoveryCandidate {
                id: format!("ssh:{alias}"),
                name: alias.clone(),
                target: NodeTarget::Ssh {
                    host: alias,
                    user: None,
                },
            }));
        }
    }
    candidates.extend(
        discover_wsl_distros()
            .into_iter()
            .map(|distribution| DiscoveryCandidate {
                id: format!("wsl:{distribution}"),
                name: distribution.clone(),
                target: NodeTarget::Wsl {
                    distribution,
                    user: None,
                },
            }),
    );
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockTransport;

    fn wsl_candidate(distribution: &str) -> DiscoveryCandidate {
        DiscoveryCandidate {
            id: format!("wsl:{distribution}"),
            name: distribution.into(),
            target: NodeTarget::Wsl {
                distribution: distribution.into(),
                user: None,
            },
        }
    }

    fn ssh_candidate(host: &str) -> DiscoveryCandidate {
        DiscoveryCandidate {
            id: format!("ssh:{host}"),
            name: host.into(),
            target: NodeTarget::Ssh {
                host: host.into(),
                user: None,
            },
        }
    }

    #[test]
    fn discovers_literal_aliases_from_relative_globs_and_include_cycles() {
        let temp = tempfile::tempdir().unwrap();
        let ssh = temp.path().join(".ssh");
        let conf = ssh.join("configs").join("inner configs");
        fs::create_dir_all(&conf).unwrap();
        fs::write(
            ssh.join("config"),
            r#"
# Host ignored
Host office OFFICE !excluded remote* qa? online
    HostName example.invalid
Match all
    Include "configs/inner configs/host-?.conf" extra.conf
Host = literal
"#,
        )
        .unwrap();
        fs::write(
            conf.join("host-b.conf"),
            "Host=office secondary\nInclude config\n",
        )
        .unwrap();
        fs::write(
            conf.join("host-a.conf"),
            "Host first\nInclude \"configs/inner configs/host-b.conf\"\n",
        )
        .unwrap();
        fs::write(conf.join("host-too-long.conf"), "Host not-a-match\n").unwrap();
        fs::write(
            ssh.join("extra.conf"),
            "Host \"named-alias\" # trailing comment\n",
        )
        .unwrap();

        assert_eq!(
            ssh_aliases(temp.path()).unwrap(),
            [
                "office",
                "online",
                "literal",
                "first",
                "secondary",
                "named-alias"
            ]
        );
    }

    #[test]
    fn ignores_match_criteria_and_missing_configs() {
        let temp = tempfile::tempdir().unwrap();
        assert!(ssh_aliases(temp.path()).unwrap().is_empty());
        let ssh = temp.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(
            ssh.join("config"),
            "Host real\nMatch host example.invalid exec echo boom\n    HostName conditional.invalid\nHost second\n",
        )
        .unwrap();
        // Match criteria are never evaluated, so the literal aliases are still discovered.
        assert_eq!(ssh_aliases(temp.path()).unwrap(), ["real", "second"]);
    }

    #[test]
    fn decodes_wsl_utf16le_with_and_without_bom_and_discards_blank_lines() {
        let fixture = "\r\nDebian\r\n \r\n工作站\nDEBIAN\r\nBad\0Name\n-o\nBad;Name\n";
        let wide = fixture
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(parse_wsl_list(&wide), ["Debian", "工作站"]);
        assert_eq!(
            parse_wsl_list(&[&[0xff, 0xfe][..], &wide].concat()),
            ["Debian", "工作站"]
        );
        assert_eq!(parse_wsl_list(b"\xef\xbb\xbfUbuntu\r\n\n"), ["Ubuntu"]);
        assert!(parse_wsl_list(b"\xff\xfeU").is_empty());
        assert!(parse_wsl_list(b"\xff\xfe\0\xd8").is_empty());
    }

    #[test]
    fn manual_ssh_probe_requires_the_configured_executable_and_not_a_version_string() {
        let transport = MockTransport::new(|_, _| panic!("probe must not run acct"))
            .with_script_handler(|_, script| {
                let prefix = process::posix_remote_script("acct_bin='/srv/bin/acct-custom'\n");
                assert!(script.starts_with(prefix.strip_suffix("')\"").unwrap()));
                Ok(crate::test_support::output(0,
                    "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctVersion=acct 0.2.0\n"))
            });
        let mut node = ManagedNode::new("manual", "manual", ssh_candidate("manual").target);
        node.acct_bin = Some("/srv/bin/acct-custom".into());
        let result = probe_node(&transport, &node, Some(Path::new("/local/acct")));
        assert!(!result.acct_available && result.acct_bin_hint.is_none());
        assert!(result.error.is_none());
    }

    #[test]
    fn probes_candidates_read_only_and_keeps_the_input_order() {
        let transport = MockTransport::new(|_, _| {
            Err(TransportError::invalid_target("unused"))
        })
        .with_script_handler(|target, script| {
            assert!(
                !script.contains("switch") && !script.contains("save"),
                "probes must stay read-only"
            );
            let output = match target {
                NodeTarget::Wsl { distribution, .. } => format!(
                    "ACCT_PROBE os=wsl\nACCT_PROBE arch=aarch64\nACCT_PROBE acctPath=/home/{distribution}/.local/bin/acct\nACCT_PROBE acctVersion=acct 0.1.0\nACCT_PROBE harnesses=codex,agy\n"
                ),
                NodeTarget::Ssh { host, .. } if host == "broken" => {
                    return Err(TransportError::Timeout(PROBE_TIMEOUT_SECS));
                }
                NodeTarget::Ssh { .. } => String::from(
                    "ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctPath=/usr/local/bin/acct\nACCT_PROBE acctVersion=acct 0.1.0\nACCT_PROBE harnesses=agy\n",
                ),
                NodeTarget::Local => String::new(),
            };
            Ok(crate::test_support::output(0, &output))
        });
        let candidates = [
            wsl_candidate("Ubuntu"),
            ssh_candidate("broken"),
            ssh_candidate("office"),
        ];
        let results = probe_candidates(&transport, &candidates, None);
        assert_eq!(
            results
                .iter()
                .map(|result| result.candidate.id.as_str())
                .collect::<Vec<_>>(),
            ["wsl:Ubuntu", "ssh:broken", "ssh:office"]
        );
        assert!(results[0].ok);
        assert_eq!(results[0].os.as_deref(), Some("wsl"));
        assert_eq!(results[0].arch.as_deref(), Some("aarch64"));
        assert!(results[0].acct_available);
        assert_eq!(
            results[0].acct_bin_hint.as_deref(),
            Some("/home/Ubuntu/.local/bin/acct")
        );
        assert_eq!(results[0].harnesses, ["codex", "agy"]);
        assert!(!results[1].ok);
        assert!(!results[1].acct_available);
        assert!(results[1].harnesses.is_empty());
        assert!(results[1].error.as_deref().unwrap().contains("timed out"));
        assert!(results[2].ok);
        assert_eq!(results[2].os.as_deref(), Some("linux"));
        assert_eq!(results[2].arch.as_deref(), Some("x86_64"));
        assert_eq!(results[2].harnesses, ["agy"]);
        assert_eq!(
            transport.scripts().len(),
            3,
            "a timed-out SSH probe is only attempted once"
        );
    }

    #[test]
    fn the_local_probe_reports_detected_harnesses_without_running_an_executable() {
        #[cfg(windows)]
        {
            const FIXTURE: &str = "ACCT_DISCOVERY_TEST_FIXTURE";
            if env::var_os(FIXTURE).is_none() {
                let dir = tempfile::tempdir().unwrap();
                fs::write(dir.path().join("codex.bat"), "@exit /b 1").unwrap();
                fs::write(dir.path().join("agy.cmd"), "@exit /b 1").unwrap();
                let output = std::process::Command::new(env::current_exe().unwrap())
                    .args(["--exact", "discovery::tests::the_local_probe_reports_detected_harnesses_without_running_an_executable"])
                    .env(FIXTURE, "1")
                    .env("PATH", dir.path())
                    .env_remove("LOCALAPPDATA")
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success() && stdout.contains("1 passed"),
                    "{stdout}"
                );
                return;
            }
        }
        let transport = MockTransport::new(|_, _| unreachable!());
        let candidates = [DiscoveryCandidate {
            id: "local".into(),
            name: "Local".into(),
            target: NodeTarget::Local,
        }];
        let results = probe_candidates(&transport, &candidates, None);
        assert!(results[0].ok);
        #[cfg(windows)]
        assert_eq!(results[0].harnesses, ["codex", "agy"]);
        assert!(results[0]
            .harnesses
            .iter()
            .all(|name| matches!(name.as_str(), "codex" | "agy")));
        assert!(transport.calls().is_empty());
        assert!(transport.scripts().is_empty());
    }

    #[test]
    fn parses_harnesses_from_comma_lists_and_arrays() {
        let mut output = crate::test_support::output(
            0,
            "ACCT_PROBE os=linux\nACCT_PROBE harnesses=codex, agy,codex,claude\n",
        );
        let report = parse_probe_report(&output).expect("report");
        assert_eq!(report.harnesses, ["codex", "agy"]);

        output.stdout =
            b"ACCT_PROBE {\"os\":\"windows\",\"harnesses\":[\"agy\",\"codex\",\"agy\",\"other\"]}\n"
                .to_vec();
        let report = parse_probe_report(&output).expect("report");
        assert_eq!(report.harnesses, ["agy", "codex"]);

        output.stdout = b"ACCT_PROBE os=wsl\nACCT_PROBE harnesses=\n".to_vec();
        let report = parse_probe_report(&output).expect("report");
        assert!(report.harnesses.is_empty());

        // Unknown report keys stay a protocol error instead of being silently dropped.
        output.stdout =
            b"ACCT_PROBE os=wsl\nACCT_PROBE harnesses=codex\nACCT_PROBE extra=1\n".to_vec();
        assert!(parse_probe_report(&output).is_none());
    }

    #[test]
    fn parses_a_normalized_architecture_and_drops_unsafe_values() {
        let mut output =
            crate::test_support::output(0, "ACCT_PROBE os=linux\nACCT_PROBE arch=X86_64\n");
        assert_eq!(
            parse_probe_report(&output).expect("report").arch.as_deref(),
            Some("x86_64")
        );

        output.stdout = b"ACCT_PROBE os=linux\nACCT_PROBE arch=aarch64\n".to_vec();
        assert_eq!(
            parse_probe_report(&output).expect("report").arch.as_deref(),
            Some("aarch64")
        );

        for unsafe_arch in ["", "x86 64", "x86_64;id", "arm/$HOME"] {
            output.stdout =
                format!("ACCT_PROBE os=linux\nACCT_PROBE arch={unsafe_arch}\n").into_bytes();
            assert_eq!(
                parse_probe_report(&output).expect("report").arch,
                None,
                "{unsafe_arch}"
            );
        }

        // An omitted architecture stays absent instead of failing the report.
        output.stdout = b"ACCT_PROBE os=wsl\n".to_vec();
        assert_eq!(parse_probe_report(&output).expect("report").arch, None);
    }

    #[test]
    fn parses_the_windows_report_when_no_acct_or_version_was_found() {
        let output = crate::test_support::output(
            0,
            "ACCT_PROBE {\"acctVersion\":null,\"harnesses\":\"codex,agy\",\"os\":\"windows\",\"acctPath\":null}\n",
        );
        let report = parse_probe_report(&output).expect("report");
        assert_eq!(report.os, "windows");
        assert!(report.acct_path.is_none());
        assert!(report.acct_version.is_none());
        assert_eq!(report.harnesses, ["codex", "agy"]);
    }

    #[test]
    fn wsl_windows_probe_fails_closed_without_interop_or_on_a_linux_report() {
        for (status, report) in [
            (126, ""),
            (
                0,
                "ACCT_PROBE os=linux\nACCT_PROBE acctPath=/usr/bin/acct\n",
            ),
        ] {
            let transport =
                MockTransport::new(|_, _| unreachable!()).with_script_handler(move |_, script| {
                    assert!(script.contains(
                        " wsl-windows -NoLogo -NoProfile -NonInteractive -EncodedCommand "
                    ));
                    Ok(crate::test_support::output(status, report))
                });
            let mut node = ManagedNode::new("bridge", "Windows", ssh_candidate("fixture").target);
            node.os_hint = Some("wsl-windows".into());
            let result = probe_node(&transport, &node, None);
            assert!(!result.ok && !result.acct_available);
            assert_eq!(result.connectivity.unwrap().state, DeviceState::Unreachable);
            assert_eq!(transport.scripts().len(), 1);
        }
    }

    #[test]
    fn wsl_windows_probe_keeps_route_and_native_program_path() {
        let transport=MockTransport::new(|_,_|unreachable!()).with_script_handler(move |_,_|{
            Ok(crate::test_support::output(0,r#"ACCT_PROBE {"os":"windows","arch":"aarch64","acctPath":"D:\\Apps\\acct.exe","harnesses":"agy"}"#))
        });
        let mut node = ManagedNode::new("bridge", "Windows", ssh_candidate("fixture").target);
        node.os_hint = Some("wsl-windows".into());
        let result = probe_node(&transport, &node, None);
        assert!(result.ok && result.acct_available);
        assert_eq!(result.os.as_deref(), Some("wsl-windows"));
        assert_eq!(result.acct_bin_hint.as_deref(), Some(r"D:\Apps\acct.exe"));
        assert_eq!(result.arch.as_deref(), Some("aarch64"));
        node.acct_bin = Some("/mnt/d/Apps/acct.exe".into());
        assert!(!probe_node(&transport, &node, None).ok);
        assert_eq!(transport.scripts().len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_resolver_prefers_standalone_then_new_desktop_then_path() {
        let temp = tempfile::tempdir().unwrap();
        // This is a synthetic per-child profile and PATH; only the resolver
        // script runs, never the fixture binaries or any provider.
        let root = temp.path().join("fixture's [Local]");
        let standalone = root.join(r"AccountSwitcher\bin\acct.exe");
        let desktop = root.join(r"Programs\LoginFerry\app\acct.exe");
        let legacy = root.join(r"AccountSwitcher\acct.exe");
        let path_dir = temp.path().join("path fixture");
        let path_acct = path_dir.join("acct.exe");
        for file in [&standalone, &desktop, &legacy, &path_acct] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b"fixture only").unwrap();
        }
        let resolve = |explicit: Option<&Path>| {
            let value = explicit.map_or_else(
                || "$null".into(),
                |path| process::powershell_single_quote(path.to_str().unwrap()),
            );
            let script = format!(
                "$acctBin = {value}\n{WINDOWS_RESOLVE}\n[Console]::WriteLine([string]$acctPath)"
            );
            let mut command = process::hidden_command(process::powershell_program());
            command
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    &process::powershell_encode(&script),
                ])
                .current_dir(temp.path())
                .env("LOCALAPPDATA", &root)
                .env("PATH", &path_dir);
            let output = process::run(command, PROBE_TIMEOUT_SECS).unwrap();
            assert!(output.success(), "synthetic PowerShell resolver failed");
            output.stdout_text().trim().to_owned()
        };
        assert_eq!(resolve(None), standalone.to_str().unwrap());
        assert_eq!(
            resolve(Some(Path::new("acct.exe"))),
            path_acct.to_str().unwrap()
        );
        assert_eq!(resolve(Some(&desktop)), desktop.to_str().unwrap());
        assert_eq!(resolve(Some(&standalone)), standalone.to_str().unwrap());
        fs::remove_file(&standalone).unwrap();
        assert_eq!(resolve(None), desktop.to_str().unwrap());
        assert_eq!(resolve(Some(&standalone)), "");
        fs::remove_file(&desktop).unwrap();
        assert_eq!(resolve(None), path_acct.to_str().unwrap());
        fs::remove_file(&path_acct).unwrap();
        assert_eq!(resolve(None), ""); // obsolete flat desktop file never selected
    }

    #[cfg(windows)]
    #[test]
    fn windows_ssh_probe_checks_the_literal_override_even_with_a_default_install() {
        let temp = tempfile::tempdir().unwrap();
        let default = temp.path().join(r"AccountSwitcher\bin\acct.exe");
        fs::create_dir_all(default.parent().unwrap()).unwrap();
        fs::write(default, "default fixture").unwrap();
        let custom = temp.path().join("fixture's [acct].exe");
        fs::write(&custom, "custom fixture").unwrap();
        let app_data = temp.path().to_path_buf();
        let transport =
            MockTransport::new(|_, _| unreachable!()).with_script_handler(move |_, script| {
                let args = script
                    .strip_prefix("powershell.exe ")
                    .expect("Windows SSH probe");
                let mut command = process::hidden_command(process::powershell_program());
                command
                    .args(args.split_whitespace())
                    .env("LOCALAPPDATA", &app_data);
                process::run(command, PROBE_TIMEOUT_SECS)
            });
        let mut node = ManagedNode::new("windows", "Windows", ssh_candidate("fixture").target);
        node.os_hint = Some("windows".into());
        node.acct_bin = Some(custom.to_str().unwrap().into());
        let state = || probe_connectivity(&transport, &node, None).unwrap().state;
        assert_eq!(state(), DeviceState::Ready);
        fs::remove_file(custom).unwrap();
        assert_eq!(state(), DeviceState::MissingAcct);
    }

    #[cfg(unix)]
    #[test]
    fn posix_probe_requires_the_configured_file_to_be_executable() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let default = temp.path().join("acct");
        let custom = temp.path().join("fixture's acct");
        for path in [&default, &custom] {
            fs::write(path, "fixture").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let probe = || {
            let mut command = process::hidden_command("/bin/sh");
            command
                .args(["-c", &posix_probe(Some(&custom))])
                .env("PATH", temp.path());
            parse_probe_report(&process::run(command, PROBE_TIMEOUT_SECS).unwrap())
                .unwrap()
                .connectivity()
                .state
        };
        assert_eq!(probe(), DeviceState::Ready);
        fs::set_permissions(&custom, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(probe(), DeviceState::MissingAcct);
    }

    #[test]
    fn probes_the_local_machine_without_running_an_executable() {
        let transport = MockTransport::new(|_, _| unreachable!());
        let candidates = [DiscoveryCandidate {
            id: "local".into(),
            name: "Local".into(),
            target: NodeTarget::Local,
        }];
        let results = probe_candidates(&transport, &candidates, None);
        assert!(results[0].ok);
        assert_eq!(results[0].os.as_deref(), Some(env::consts::OS));
        assert_eq!(results[0].arch.as_deref(), Some(env::consts::ARCH));
        assert!(results[0].acct_version.is_none());
        assert_eq!(
            results[0].acct_available,
            results[0].acct_bin_hint.is_some()
        );
        assert!(transport.calls().is_empty());
        assert!(transport.scripts().is_empty());
    }

    #[test]
    fn the_local_probe_reports_the_configured_acct_binary() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp
            .path()
            .join(if cfg!(windows) { "acct.exe" } else { "acct" });
        fs::write(&binary, b"fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let transport = MockTransport::new(|_, _| unreachable!());
        let candidates = [DiscoveryCandidate {
            id: "local".into(),
            name: "Local".into(),
            target: NodeTarget::Local,
        }];
        let results = probe_candidates(&transport, &candidates, Some(binary.as_path()));
        assert!(results[0].ok);
        assert_eq!(
            results[0].acct_bin_hint.as_deref(),
            Some(binary.to_string_lossy().as_ref())
        );
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn reports_a_missing_probe_report_as_an_error() {
        let transport = MockTransport::new(|_, _| Ok(crate::test_support::output(0, "no marker")))
            .with_script_handler(|_, _| Ok(crate::test_support::output(0, "no marker")));
        let results = probe_candidates(&transport, &[wsl_candidate("Ubuntu")], None);
        assert!(!results[0].ok);
        assert!(results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("no probe report"));
    }

    #[test]
    fn requires_success_and_an_unambiguous_stdout_report() {
        let mut output = ExecOutput {
            exit_code: Some(1),
            stdout:
                b"ACCT_PROBE {\"os\":\"windows\",\"acctVersion\":\"acct access_token=fixture\"}\n"
                    .to_vec(),
            stderr: b"ACCT_PROBE acctVersion=acct access_token=fixture\n".to_vec(),
        };
        assert!(parse_probe_report(&output).is_none());
        output.exit_code = Some(0);
        let report = parse_probe_report(&output).expect("report");
        assert_eq!(report.os, "windows");
        assert_eq!(
            report.acct_version.as_deref(),
            Some("acct access_token=[hidden]")
        );
        output.stdout.extend_from_slice(b"ACCT_PROBE os=linux\n");
        assert!(parse_probe_report(&output).is_none());
        output.stdout.clear();
        assert!(parse_probe_report(&output).is_none());
    }

    #[test]
    fn confines_ssh_includes_to_the_local_config_tree() {
        let temp = tempfile::tempdir().unwrap();
        let ssh = temp.path().join(".ssh");
        let outside = temp.path().join("outside");
        fs::create_dir(&ssh).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("escape.conf"), "Host escaped").unwrap();
        fs::write(ssh.join("inside.conf"), "Host internal").unwrap();
        fs::write(
            ssh.join("config"),
            format!(
                r#"
            Host local
            Include ../outside/*.conf ~/outside/*.conf
            Include "{}"
            Include //example.invalid/share/conf
            Include "\\?\UNC\example.invalid\share\conf"
            Include "~/../outside/escape.conf" ~/.ssh/inside.conf
            Include link/*.conf linked.conf
        "#,
                outside.join("escape.conf").display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ssh.join("link")).unwrap();
            std::os::unix::fs::symlink(outside.join("escape.conf"), ssh.join("linked.conf"))
                .unwrap();
        }
        #[cfg(windows)]
        {
            // A directory junction needs no developer mode or symlink privilege.
            use std::os::windows::process::CommandExt;
            let mut command =
                process::hidden_command(process::system_program("cmd.exe", "cmd.exe"));
            command.args(["/d", "/v:off", "/c"]).raw_arg(format!(
                r#"mklink /J "{}" "{}""#,
                ssh.join("link").display(),
                outside.display()
            ));
            assert!(process::run(command, 8).unwrap().success());
        }
        assert_eq!(ssh_aliases(temp.path()).unwrap(), ["local", "internal"]);
        assert!(!local_root(Path::new("//example.invalid/share/.ssh")));
        #[cfg(windows)]
        assert!(!local_root(Path::new(r"\\?\UNC\example.invalid\share")));
    }

    #[test]
    fn probe_panics_are_isolated_and_diagnostics_are_redacted() {
        let transport = MockTransport::new(|_, _| unreachable!()).with_script_handler(
            |target, _| match target {
                NodeTarget::Wsl { distribution, .. } if distribution == "Broken" => {
                    panic!("probe fixture")
                }
                NodeTarget::Wsl { distribution, .. } if distribution == "Denied" => {
                    Err(io::Error::other("Cookie: session=fixture-secret").into())
                }
                _ => Ok(crate::test_support::output(
                    0,
                    "ACCT_PROBE os=wsl\nACCT_PROBE acctPath=\n",
                )),
            },
        );
        let results = probe_candidates(
            &transport,
            &[
                wsl_candidate("Broken"),
                wsl_candidate("Denied"),
                wsl_candidate("Healthy"),
            ],
            None,
        );
        assert_eq!(results.len(), 3);
        assert!(results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("unexpectedly"));
        let error = results[1].error.as_deref().unwrap();
        assert!(error.contains("[hidden]"));
        assert!(!error.contains("fixture-secret"));
        assert!(results[2].ok);
        assert!(!results[2].acct_available);
    }
}
