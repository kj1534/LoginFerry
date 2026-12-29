//! Explicit enrollment over a trusted SSH endpoint. The SSH host-key policy is
//! unchanged. A scoped identity only detects target drift; it never replaces TLS.

use acct_peer::{
    AbandonmentDisposition, AbandonmentReceipt, AgentBinding, AgentEnrollmentInspection,
    HeartbeatReceipt, HostOverview, Invitation, JoinReceipt, PeerIdentityRotationReceipt,
    PublicEnrollmentReceipt, ScopedAgentEnrollmentInspection,
};
use acct_protocol::{Envelope, HostInfo, HostRelation, SCHEMA_VERSION};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::SocketAddr;

use crate::{
    discovery::{probe_node, DiscoveryCandidate},
    install::{install_peer_acct, InstallAcctRequest, InstallAcctResult},
    process, windows_shell, windows_via_wsl, ExecOutput, ExecRequest, ManagedNode, NodeTarget,
    Transport, TransportError, WSL_WINDOWS,
};

const PROBE_TIMEOUT: u64 = 15;
const COMMAND_TIMEOUT: u64 = 45;
const MAX_INVITATION_BYTES: usize = 16 * 1024;
const MAX_REPLY_BYTES: usize = 64 * 1024;
const IDENTITY_MARKER: &str = "ACCT_PEER_PREFLIGHT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapStage {
    Preflight,
    Install,
    AgentInit,
    Join,
    Heartbeat,
    PersistentStart,
    PersistentStatus,
    PersistentStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapFailureKind {
    UnsupportedTarget,
    InvalidPreflight,
    TargetChanged,
    InstallRequired,
    ExplicitPathConflict,
    InstallFailed,
    CommandFailed,
    InvalidResponse,
    Timeout,
    Transport,
    InvalidInvitation,
    ReceiptNotYetValid,
    ReceiptExpired,
    JoinUnconfirmed,
    HeartbeatUnconfirmed,
    PersistentUnavailable,
    PersistentConflict,
    PersistentUnconfirmed,
}

/// Never attach raw SSH stdout/stderr or transport errors: a remote command might
/// accidentally echo an invitation even when its legitimate implementation does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct BootstrapFailure {
    pub stage: BootstrapStage,
    pub kind: BootstrapFailureKind,
    pub message: &'static str,
    pub exit_code: Option<i32>,
}

fn failure(
    stage: BootstrapStage,
    kind: BootstrapFailureKind,
    message: &'static str,
) -> BootstrapFailure {
    BootstrapFailure {
        stage,
        kind,
        message,
        exit_code: None,
    }
}

fn transport_failure(stage: BootstrapStage, err: TransportError) -> BootstrapFailure {
    let (kind, message) = match err {
        TransportError::Timeout(_) => (BootstrapFailureKind::Timeout, "SSH command timed out"),
        TransportError::CommandFailed {
            exit_code: Some(125),
            ..
        } => (
            BootstrapFailureKind::TargetChanged,
            "The same SSH session did not confirm the checked scope and server identity",
        ),
        TransportError::UnsupportedTarget => (
            BootstrapFailureKind::UnsupportedTarget,
            "This endpoint does not support SSH bootstrap",
        ),
        _ => (
            BootstrapFailureKind::Transport,
            "SSH command did not complete",
        ),
    };
    failure(stage, kind, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapProgress {
    PreflightVerified,
    Installing,
    Installed,
    UsingExisting,
    InitializingAgent,
    AgentIdentityReady,
    Joining,
    Joined,
    CheckingHeartbeat,
    HeartbeatVerifiedOnce,
    PairedAwaitingStart,
}

/// Read-only proof of the exact node selected by the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPreflight {
    node: ManagedNode,
    os: String,
    arch: String,
    scope: DestinationScope,
    host_keys: Vec<String>,
}

impl BootstrapPreflight {
    pub fn node(&self) -> &ManagedNode {
        &self.node
    }
    pub fn os(&self) -> &str {
        &self.os
    }
    pub fn arch(&self) -> &str {
        &self.arch
    }
    pub fn acct_path(&self) -> Option<&str> {
        self.scope.acct_path.as_deref()
    }
    /// Non-secret continuity evidence for durable enrollment coordination.
    /// A first installation changes the binary, but not the approved route.
    pub fn enrollment_route_binding(&self) -> String {
        let mut keys = self.host_keys.clone();
        keys.sort();
        keys.dedup();
        digest_binding(&(
            "loginferry.peer-route.v1",
            &self.node.target,
            &self.os,
            &self.arch,
            &self.scope.fingerprint,
            &self.scope.default_path,
            keys,
        ))
    }
    pub fn enrollment_executable_binding(&self) -> Option<String> {
        Some(digest_binding(&(
            "loginferry.peer-executable.v1",
            self.scope.acct_path.as_ref()?,
            self.scope.acct_sha256.as_ref()?,
        )))
    }
    pub fn default_install_path(&self) -> &str {
        &self.scope.default_path
    }
}

fn digest_binding(data: &impl Serialize) -> String {
    // All callers provide only serializable strings/tuples and fixed enums.
    let bytes = serde_json::to_vec(data).expect("serializable enrollment binding");
    ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DestinationScope {
    fingerprint: String,
    default_path: String,
    acct_path: Option<String>,
    acct_sha256: Option<String>,
    default_acct_sha256: Option<String>,
}

/// The negotiated strictly-known SSH key trace accompanies the scope response.
#[doc(hidden)]
pub struct SshScopeReply {
    pub(crate) output: ExecOutput,
    pub(crate) host_keys: Vec<String>,
}

/// Opaque staging command, constructed only from the validated preflight and
/// fixed crate-owned operations, never caller-provided arbitrary shell text.
#[doc(hidden)]
pub struct PeerStdinCommand {
    target: NodeTarget,
    script: String,
    ready: String,
    host_keys: Vec<String>,
}

impl PeerStdinCommand {
    pub(crate) fn target(&self) -> &NodeTarget {
        &self.target
    }
    pub(crate) fn script(&self) -> &str {
        &self.script
    }
    pub(crate) fn ready(&self) -> &str {
        &self.ready
    }
    pub(crate) fn host_keys(&self) -> &[String] {
        &self.host_keys
    }
}

impl BootstrapPreflight {
    fn staged_command(
        &self,
        build: impl FnOnce(&str) -> String,
    ) -> Result<PeerStdinCommand, TransportError> {
        use ring::rand::{SecureRandom, SystemRandom};
        if self.host_keys.is_empty() {
            return Err(TransportError::invalid_target(
                "Missing negotiated SSH server identity",
            ));
        }
        let mut random = [0u8; 32];
        SystemRandom::new().fill(&mut random).map_err(|_| {
            TransportError::invalid_target("Could not create SSH readiness challenge")
        })?;
        let ready = format!("ACCT_PEER_READY {}", STANDARD.encode(random));
        let script = scope_script(
            &self.os,
            &self.arch,
            self.scope.acct_path.as_deref(),
            Some(&self.scope),
        );
        let guard = if windows_shell(Some(&self.os)) {
            format!(
                r#"try {{
{script}
}} catch {{ exit 125 }}
$readyMarker = {}
[Console]::WriteLine($readyMarker)
$readyBytes = [Text.Encoding]::ASCII.GetBytes($readyMarker)
$readyInput = [Console]::OpenStandardInput()
foreach ($expectedByte in $readyBytes) {{ if ($readyInput.ReadByte() -ne $expectedByte) {{ exit 125 }} }}"#,
                process::powershell_single_quote(&ready)
            )
        } else {
            format!("(\n{script}\n) || exit 125\nprintf '%s\\n' {}\npeer_ack=$(dd bs=1 count={} 2>/dev/null) || exit 125\n[ \"$peer_ack\" = {} ] || exit 125\nset -eu", process::shell_quote(&ready), ready.len(), process::shell_quote(&ready))
        };
        let command = build(&guard);
        if self.os == "windows" && command.encode_utf16().count() > 7800 {
            return Err(TransportError::invalid_target(
                "The scoped Windows SSH command exceeds the supported command-line limit",
            ));
        }
        Ok(PeerStdinCommand {
            target: self.node.target.clone(),
            script: command,
            ready,
            host_keys: self.host_keys.clone(),
        })
    }

    pub(crate) fn install_command(&self, source: &str) -> Result<PeerStdinCommand, TransportError> {
        self.staged_command(|guard| {
            let script = format!("{guard}\n{source}");
            if windows_shell(Some(&self.os)) {
                encoded_windows(&script, &self.os)
            } else {
                process::posix_remote_script(&script)
            }
        })
    }
}

/// Installing a selected release is an explicitly approved action, not a fallback
/// when an existing executable or its version check fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapInstall {
    UseExisting,
    InstallDefault {
        repo: Option<String>,
        tag: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEnrollmentTarget {
    target: BootstrapPreflight,
    installed: bool,
    archive_sha256: Option<String>,
}
impl PreparedEnrollmentTarget {
    pub fn preflight(&self) -> &BootstrapPreflight {
        &self.target
    }
}

pub fn prepare_enrollment_target<T: Transport + ?Sized, P: FnMut(BootstrapProgress)>(
    transport: &T,
    preflight: &BootstrapPreflight,
    install: BootstrapInstall,
    progress: P,
) -> Result<PreparedEnrollmentTarget, BootstrapFailure> {
    prepare_target_with(
        transport,
        preflight,
        install,
        |t, req| install_peer_acct(t, req, preflight),
        progress,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedBootstrap {
    target: BootstrapPreflight,
    acct_version: String,
    installed: bool,
    archive_sha256: Option<String>,
    device_id: String,
}

impl PreparedBootstrap {
    pub fn node(&self) -> &ManagedNode {
        &self.target.node
    }
    pub fn preflight(&self) -> &BootstrapPreflight {
        &self.target
    }
    pub fn acct_path(&self) -> &str {
        self.target
            .scope
            .acct_path
            .as_deref()
            .expect("prepared executable")
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn installed(&self) -> bool {
        self.installed
    }
    pub fn acct_version(&self) -> &str {
        &self.acct_version
    }
    pub fn archive_sha256(&self) -> Option<&str> {
        self.archive_sha256.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapHost {
    pub host_id: String,
    pub endpoint: SocketAddr,
    pub fingerprint: String,
}

/// Host creates this invitation after the exact remote Agent is initialized.
/// Bytes are borrowed, not serializable, and intentionally have no Debug.
pub struct BootstrapRequest<'a> {
    pub prepared: &'a PreparedBootstrap,
    pub host: &'a BootstrapHost,
    pub invitation: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapReceipt {
    pub installed: bool,
    pub joined: JoinReceipt,
    /// Host-confirmed heartbeat from one invocation, NOT a persistent agent.
    pub heartbeat: Option<HeartbeatReceipt>,
    pub agent_once_exit: Option<i32>,
    pub online_verified_once: bool,
    pub heartbeat_failure: Option<BootstrapFailure>,
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_bin(path: &str, os: &str) -> bool {
    if path.len() > 4096 || path.chars().any(char::is_control) {
        return false;
    }
    if windows_shell(Some(os)) {
        let b = path.as_bytes();
        b.len() > 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\')
            && !path[2..].contains([':', '*', '?', '<', '>', '|', '"'])
            && path
                .split(['/', '\\'])
                .next_back()
                .is_some_and(|p| p.eq_ignore_ascii_case("acct.exe"))
            && !path[3..]
                .split(['/', '\\'])
                .any(|p| matches!(p, "." | ".."))
    } else {
        path.starts_with('/')
            && path.ends_with("/acct")
            && !path.split('/').any(|p| matches!(p, "." | ".."))
    }
}

fn same_bin(left: &str, right: &str, os: &str) -> bool {
    if windows_shell(Some(os)) {
        left.replace('/', "\\")
            .eq_ignore_ascii_case(&right.replace('/', "\\"))
    } else {
        left == right
    }
}

fn exact_node(preflight: &BootstrapPreflight) -> ManagedNode {
    let mut node = preflight.node.clone();
    node.os_hint = Some(preflight.os.clone());
    node.acct_bin = preflight.scope.acct_path.clone();
    node
}

// Only hashed identity/scope, default executable path, and selected binary digest
// leave the device. Raw machine identity and SID are never printed.
const POSIX_SCOPE: &str = r#"
set -eu
[ -n "$HOME" ] && [ -r /etc/machine-id ] && [ -r /proc/sys/kernel/ostype ] || exit 125
IFS= read -r kernel </proc/sys/kernel/ostype || exit 125
[ "$kernel" = Linux ] || exit 125
actual_os=linux
if [ -r /proc/version ] && IFS= read -r version </proc/version; then
    case "$version" in *[Mm]icrosoft*) actual_os=wsl;; esac
fi
actual_arch=$(uname -m) || exit 125
case "$actual_arch" in amd64) actual_arch=x86_64;; arm64) actual_arch=aarch64;; esac
[ "$actual_os" = "$expected_os" ] && [ "$actual_arch" = "$expected_arch" ] || exit 125
IFS= read -r machine </etc/machine-id || exit 125
[ -n "$machine" ] || exit 125
hash_input() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256
    else exit 125; fi
}
uid=$(id -u) || exit 125
fingerprint=$(printf '%s\n' 'acct-peer-ssh-scope-v1' "$machine" "$uid" "$HOME" | hash_input | cut -d ' ' -f1) || exit 125
path=$(printf '%s' "$HOME/.local/bin/acct" | base64 | tr -d '\r\n') || exit 125
checked_digest() {
    [ -f "$1" ] && [ -x "$1" ] || return 125
    result=$(hash_input < "$1") || return 125
    printf '%s' "$result" | cut -d ' ' -f1
}
digest=-
if [ -n "$bin" ]; then digest=$(checked_digest "$bin") || exit 125; fi
default_bin="$HOME/.local/bin/acct"
default_digest=-
if [ -e "$default_bin" ] || [ -L "$default_bin" ]; then
    default_digest=$(checked_digest "$default_bin") || exit 125
fi
if [ -n "$expected_fingerprint" ]; then
    [ "$fingerprint" = "$expected_fingerprint" ] && [ "$path" = "$expected_path" ] && [ "$digest" = "$expected_digest" ] && [ "$default_digest" = "$expected_default_digest" ] || exit 125
else
    printf 'ACCT_PEER_PREFLIGHT %s %s %s %s\n' "$fingerprint" "$path" "$digest" "$default_digest"
fi
"#;

const WINDOWS_SCOPE: &str = r#"
$ErrorActionPreference = 'Stop'
$actualArch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'x86_64' } 'ARM64' { 'aarch64' } default { $env:PROCESSOR_ARCHITECTURE } }
if ($actualArch -cne $expectedArch) { exit 125 }
$machine = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not $machine -or -not $sid -or -not $env:LOCALAPPDATA) { throw 'Device scope unavailable' }
$defaultPath = Join-Path $env:LOCALAPPDATA 'AccountSwitcher\bin\acct.exe'
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $scope = "acct-peer-ssh-scope-v1" + [char]0 + $machine + [char]0 + $sid + [char]0 + $env:LOCALAPPDATA.ToUpperInvariant()
    $fingerprint = ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($scope)))).Replace('-', '').ToLowerInvariant()
} finally { $hash.Dispose() }
$path = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($defaultPath))
$digest = '-'
if ($bin) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) { throw 'Executable unavailable' }
    $digest = (Get-FileHash -LiteralPath $bin -Algorithm SHA256).Hash.ToLowerInvariant()
}
$defaultDigest = '-'
if (Test-Path -LiteralPath $defaultPath) {
    if (-not (Test-Path -LiteralPath $defaultPath -PathType Leaf)) { exit 125 }
    $defaultDigest = (Get-FileHash -LiteralPath $defaultPath -Algorithm SHA256).Hash.ToLowerInvariant()
}
if ($expectedFingerprint) {
    if ($fingerprint -cne $expectedFingerprint -or $path -cne $expectedPath -or $digest -cne $expectedDigest -or $defaultDigest -cne $expectedDefaultDigest) { exit 125 }
} else {
    [Console]::WriteLine("ACCT_PEER_PREFLIGHT $fingerprint $path $digest $defaultDigest")
}
"#;

/// Keep fixed, data-encoded PowerShell commands below the default Windows SSH
/// cmd.exe ceiling. Large scripts use a fixed no-dollar/no-expansion loader and
/// only a generated Base64 GZip body; user strings never enter shell syntax.
fn encoded_windows(script: &str, os: &str) -> String {
    use std::io::Write;
    let encoded = process::powershell_encode(script);
    let command = if encoded.len() <= 6900 {
        format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}")
    } else {
        let mut compressor = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        compressor
            .write_all(script.as_bytes())
            .expect("writing to Vec");
        let compressed = STANDARD.encode(compressor.finish().expect("writing to Vec"));
        format!(
            r#"powershell.exe -NoLogo -NoProfile -NonInteractive -Command "& ([ScriptBlock]::Create([IO.StreamReader]::new([IO.Compression.GzipStream]::new([IO.MemoryStream]::new([Convert]::FromBase64String('{compressed}')),[IO.Compression.CompressionMode]::Decompress),[Text.Encoding]::UTF8).ReadToEnd()))""#
        )
    };
    if os == WSL_WINDOWS {
        windows_via_wsl(&command)
    } else {
        command
    }
}

fn scope_script(
    os: &str,
    arch: &str,
    acct_path: Option<&str>,
    expected: Option<&DestinationScope>,
) -> String {
    let bin = acct_path.unwrap_or("");
    let fingerprint = expected.map(|s| s.fingerprint.as_str()).unwrap_or("");
    let path = expected
        .map(|s| STANDARD.encode(s.default_path.as_bytes()))
        .unwrap_or_default();
    let digest = expected
        .and_then(|s| s.acct_sha256.as_deref())
        .unwrap_or("-");
    let default_digest = expected
        .and_then(|s| s.default_acct_sha256.as_deref())
        .unwrap_or("-");
    if windows_shell(Some(os)) {
        format!("$bin = {}\n$expectedFingerprint = {}\n$expectedPath = {}\n$expectedDigest = {}\n$expectedDefaultDigest = {}\n$expectedArch = {}\n{WINDOWS_SCOPE}",
            process::powershell_single_quote(bin), process::powershell_single_quote(fingerprint),
            process::powershell_single_quote(&path), process::powershell_single_quote(digest), process::powershell_single_quote(default_digest), process::powershell_single_quote(arch))
    } else {
        format!(
            "bin={}\nexpected_fingerprint={}\nexpected_path={}\nexpected_digest={}\nexpected_default_digest={}\nexpected_os={}\nexpected_arch={}\n{POSIX_SCOPE}",
            process::shell_quote(bin),
            process::shell_quote(fingerprint),
            process::shell_quote(&path),
            process::shell_quote(digest), process::shell_quote(default_digest), process::shell_quote(os), process::shell_quote(arch)
        )
    }
}

fn scope_command(os: &str, arch: &str, acct_path: Option<&str>) -> String {
    let script = scope_script(os, arch, acct_path, None);
    if windows_shell(Some(os)) {
        encoded_windows(&script, os)
    } else {
        process::posix_remote_script(&script)
    }
}

fn parse_scope(output: &ExecOutput, os: &str, acct_path: Option<&str>) -> Option<DestinationScope> {
    if !output.success() || output.stdout.len() > MAX_REPLY_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let mut reports = text
        .lines()
        .filter(|line| line.starts_with(IDENTITY_MARKER));
    let line = reports.next()?;
    if reports.next().is_some() {
        return None;
    }
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() != 5 || fields[0] != IDENTITY_MARKER || !valid_hex(fields[1]) {
        return None;
    }
    let default_path = String::from_utf8(STANDARD.decode(fields[2]).ok()?).ok()?;
    if !valid_bin(&default_path, os) {
        return None;
    }
    let acct_sha256 = match acct_path {
        Some(path) if valid_bin(path, os) && valid_hex(fields[3]) => Some(fields[3].to_owned()),
        None if fields[3] == "-" => None,
        _ => return None,
    };
    let default_acct_sha256 = match fields[4] {
        "-" => None,
        hash if valid_hex(hash) => Some(hash.to_owned()),
        _ => return None,
    };
    if acct_path.is_some_and(|path| same_bin(path, &default_path, os))
        && acct_sha256 != default_acct_sha256
    {
        return None;
    }
    Some(DestinationScope {
        fingerprint: fields[1].into(),
        default_path,
        acct_path: acct_path.map(str::to_owned),
        acct_sha256,
        default_acct_sha256,
    })
}

fn os_matches_hint(os: &str, hint: Option<&str>) -> bool {
    match hint.filter(|hint| !hint.is_empty()) {
        None => matches!(os, "windows" | "linux" | "wsl"),
        Some("windows") => os == "windows",
        Some("linux") => matches!(os, "linux" | "wsl"),
        Some("wsl") => os == "wsl",
        Some(WSL_WINDOWS) => os == WSL_WINDOWS,
        _ => false,
    }
}

/// Read-only SSH probe, bound to the operator's existing trusted host key.
pub fn probe_bootstrap<T: Transport + ?Sized>(
    transport: &T,
    node: &ManagedNode,
) -> Result<BootstrapPreflight, BootstrapFailure> {
    let stage = BootstrapStage::Preflight;
    if !matches!(&node.target, NodeTarget::Ssh { .. }) || !node.enabled {
        return Err(failure(
            stage,
            BootstrapFailureKind::UnsupportedTarget,
            "Bootstrap requires an enabled, trusted SSH endpoint",
        ));
    }
    node.target
        .validate()
        .map_err(|e| transport_failure(stage, e))?;
    let probe = probe_node(transport, node, None);
    let invalid = || {
        failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "Could not verify the selected SSH device, operating system or executable",
        )
    };
    if !probe.ok
        || probe.candidate.target != node.target
        || probe.candidate.id != node.id
        || probe.candidate.name != node.name
    {
        return Err(invalid());
    }
    let os = probe
        .os
        .as_deref()
        .filter(|os| os_matches_hint(os, node.os_hint.as_deref()))
        .ok_or_else(invalid)?;
    let arch = probe
        .arch
        .as_deref()
        .filter(|arch| matches!(*arch, "x86_64" | "aarch64"))
        .ok_or_else(invalid)?;
    let acct_path = probe.acct_bin_hint.as_deref().filter(|p| valid_bin(p, os));
    if probe.acct_available != acct_path.is_some() {
        return Err(invalid());
    }
    if let Some(path) = node.acct_bin.as_deref().filter(|p| !p.trim().is_empty()) {
        if !valid_bin(path, os) || acct_path.is_some_and(|p| !same_bin(path, p, os)) {
            return Err(invalid());
        }
    }
    let reply = transport
        .exec_peer_scope_probe(
            &node.target,
            &scope_command(os, arch, acct_path),
            PROBE_TIMEOUT,
        )
        .map_err(|e| transport_failure(stage, e))?;
    let scope = parse_scope(&reply.output, os, acct_path).ok_or_else(invalid)?;
    if reply.host_keys.is_empty() {
        return Err(invalid());
    }
    Ok(BootstrapPreflight {
        node: node.clone(),
        os: os.into(),
        arch: arch.into(),
        scope,
        host_keys: reply.host_keys,
    })
}

fn verify_preflight<T: Transport + ?Sized>(
    transport: &T,
    expected: &BootstrapPreflight,
    stage: BootstrapStage,
) -> Result<(), BootstrapFailure> {
    let current = probe_bootstrap(transport, &expected.node).map_err(|mut e| {
        e.stage = stage;
        e
    })?;
    if current != *expected {
        return Err(failure(stage, BootstrapFailureKind::TargetChanged,
            "The checked SSH device or selected executable changed; check it again before continuing"));
    }
    Ok(())
}

fn parse_reply<D: DeserializeOwned>(
    output: ExecOutput,
    stage: BootstrapStage,
) -> Result<D, BootstrapFailure> {
    let bad = |kind, message| BootstrapFailure {
        stage,
        kind,
        message,
        exit_code: output.exit_code,
    };
    if !output.success() {
        return Err(bad(
            BootstrapFailureKind::CommandFailed,
            "Agent command did not report success",
        ));
    }
    if output.stdout.len() > MAX_REPLY_BYTES {
        return Err(bad(
            BootstrapFailureKind::InvalidResponse,
            "Unexpected agent response size",
        ));
    }
    let envelope: Envelope<D> = serde_json::from_slice(&output.stdout).map_err(|_| {
        bad(
            BootstrapFailureKind::InvalidResponse,
            "Agent returned no valid JSON receipt",
        )
    })?;
    if envelope.schema_version != SCHEMA_VERSION
        || envelope.command != "agent"
        || !envelope.ok
        || envelope.error.is_some()
    {
        return Err(bad(
            BootstrapFailureKind::InvalidResponse,
            "Agent receipt did not match the command",
        ));
    }
    envelope.data.ok_or_else(|| {
        bad(
            BootstrapFailureKind::InvalidResponse,
            "Agent receipt was missing",
        )
    })
}

fn agent_exec<T: Transport + ?Sized>(
    transport: &T,
    p: &BootstrapPreflight,
    args: &[&str],
    stage: BootstrapStage,
) -> Result<ExecOutput, BootstrapFailure> {
    let node = exact_node(p);
    let path = node.acct_bin_path().ok_or_else(|| {
        failure(
            stage,
            BootstrapFailureKind::InstallRequired,
            "The checked executable is not installed",
        )
    })?;
    transport
        .exec_on(
            &node,
            &ExecRequest::new(args.iter().copied())
                .with_acct_bin(Some(path))
                .with_timeout(Some(COMMAND_TIMEOUT)),
        )
        .map_err(|e| transport_failure(stage, e))
}

fn checked_version<T: Transport + ?Sized>(
    transport: &T,
    p: &BootstrapPreflight,
) -> Result<String, BootstrapFailure> {
    let stage = BootstrapStage::AgentInit;
    let output = agent_exec(transport, p, &["--version"], stage)?;
    let text = std::str::from_utf8(&output.stdout).ok().map(str::trim);
    if let Some(version) = text
        .and_then(|text| text.strip_prefix("acct "))
        .filter(|v| {
            v.len() <= 64
                && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        })
        .filter(|_| output.success())
    {
        return Ok(format!("acct {version}"));
    }
    Err(failure(stage, BootstrapFailureKind::InvalidResponse, "The selected executable did not report a valid acct version; installation must be explicitly requested"))
}

/// Compatibility check only: no Agent identity or enrollment state is created.
/// A verified older CLI that recognizes neither the command nor the required option
/// is incompatible. Any unexpected failure stops rather than silently installing.
pub fn supports_peer<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
) -> Result<bool, BootstrapFailure> {
    verify_preflight(transport, preflight, BootstrapStage::Preflight)?;
    if preflight.scope.acct_path.is_none() {
        return Ok(false);
    }
    let mut exact = preflight.clone();
    exact.node = exact_node(&exact);
    verify_preflight(transport, &exact, BootstrapStage::Preflight)?;
    checked_version(transport, &exact)?;
    for (sub, option) in [
        ("init", None),
        ("identity", None),
        ("binding", None),
        ("check-binding", None),
        ("join", Some("--stdin")),
        ("run", Some("--once")),
    ] {
        let output = agent_exec(
            transport,
            &exact,
            &["agent", sub, "--help"],
            BootstrapStage::Preflight,
        )?;
        if !peer_help(&output, sub, option)? {
            return Ok(false);
        }
        if matches!(sub, "run" | "check-binding") {
            for flag in BINDING_FLAGS {
                if !peer_help(&output, sub, Some(flag))? {
                    return Ok(false);
                }
            }
        }
    }
    verify_preflight(transport, &exact, BootstrapStage::Preflight)?;
    Ok(true)
}

fn peer_help(
    output: &ExecOutput,
    sub: &str,
    option: Option<&str>,
) -> Result<bool, BootstrapFailure> {
    let bad = || {
        failure(
            BootstrapStage::Preflight,
            BootstrapFailureKind::InvalidResponse,
            "Could not establish Agent command compatibility; installation was not attempted",
        )
    };
    if output.stdout.len() > MAX_REPLY_BYTES || output.stderr.len() > MAX_REPLY_BYTES {
        return Err(bad());
    }
    let stdout = std::str::from_utf8(&output.stdout).map_err(|_| bad())?;
    let stderr = std::str::from_utf8(&output.stderr).map_err(|_| bad())?;
    if output.exit_code == Some(2) {
        // clap's explicit unrecognized subcommand is an established capability absence,
        // not a generic SSH, permission or executable error.
        let unsupported = stderr.lines().any(|line| {
            let line = line.trim();
            line == "error: unrecognized subcommand 'agent'"
                || line == format!("error: unrecognized subcommand '{sub}'")
        });
        if unsupported {
            return Ok(false);
        }
    }
    if !output.success() {
        return Err(bad());
    }
    let usage = stdout.lines().any(|line| {
        if let Some(usage) = line.trim().strip_prefix("Usage:") {
            let tokens = usage.split_ascii_whitespace().collect::<Vec<_>>();
            tokens.windows(2).any(|pair| pair == ["agent", sub])
        } else {
            false
        }
    });
    if !usage {
        return Err(bad());
    }
    // Older implementations may have the command but omit confidential stdin or one-shot.
    Ok(option.is_none_or(|arg| {
        stdout
            .lines()
            .any(|line| line.split_ascii_whitespace().any(|part| part == arg))
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentIdentity {
    device_id: String,
}

/// Recover the exact already-created Agent for status/stop or a new explicit
/// startup action. This is read-only and cannot create, reinstall or join an Agent.
pub fn bind_existing_agent<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    expected_device_id: &str,
) -> Result<PreparedBootstrap, BootstrapFailure> {
    let stage = BootstrapStage::Preflight;
    if !valid_hex(expected_device_id) || preflight.scope.acct_path.is_none() {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "The existing Agent identity and executable must be selected explicitly",
        ));
    }
    verify_preflight(transport, preflight, stage)?;
    let mut exact = preflight.clone();
    exact.node = exact_node(&exact);
    verify_preflight(transport, &exact, stage)?;
    let acct_version = checked_version(transport, &exact)?;
    let identity: AgentIdentity = parse_reply(
        guarded_exec(transport, &exact, &["--json", "agent", "identity"], stage)?,
        stage,
    )?;
    if identity.device_id != expected_device_id {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The existing Agent did not match the selected Host device identity",
        ));
    }
    verify_preflight(transport, &exact, stage)?;
    Ok(PreparedBootstrap {
        target: exact,
        acct_version,
        installed: false,
        archive_sha256: None,
        device_id: identity.device_id,
    })
}

/// Reopen a formerly enrolled target only for inspecting/stopping its exact
/// dedicated startup. A missing local Agent configuration is not an invitation
/// to create a new one; the returned handle cannot enroll or start anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReopenedPersistentTarget {
    prepared: PreparedBootstrap,
}

pub fn reopen_persistent_target<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    expected_device_id: &str,
) -> Result<ReopenedPersistentTarget, BootstrapFailure> {
    let stage = BootstrapStage::Preflight;
    if !valid_hex(expected_device_id) || preflight.scope.acct_path.is_none() {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "The formerly enrolled device identity and executable must be selected explicitly",
        ));
    }
    verify_preflight(transport, preflight, stage)?;
    let mut exact = preflight.clone();
    exact.node = exact_node(&exact);
    verify_preflight(transport, &exact, stage)?;
    let acct_version = checked_version(transport, &exact)?;
    let output = guarded_exec(transport, &exact, &["--json", "agent", "identity"], stage)?;
    if output.success() {
        let identity: AgentIdentity = parse_reply(output, stage)?;
        if identity.device_id != expected_device_id {
            return Err(failure(
                stage,
                BootstrapFailureKind::TargetChanged,
                "The existing Agent has a different identity; its startup was not changed",
            ));
        }
    } else {
        // Only a trusted, recognized missing-identity response allows inspection/stop
        // of the formerly enrolled task. Unknown errors and transport failures stop.
        let missing = output.exit_code == Some(2)
            && output.stdout.len() <= MAX_REPLY_BYTES
            && serde_json::from_slice::<Envelope<AgentIdentity>>(&output.stdout)
                .ok()
                .is_some_and(|e| {
                    e.command == "agent"
                        && e.schema_version == SCHEMA_VERSION
                        && !e.ok
                        && e.data.is_none()
                        && e.error.is_some_and(|err| {
                            err.code == "INVALID_CONFIG"
                                && err.message == "peer identity or key state is missing or invalid"
                        })
                });
        if !missing {
            return Err(failure(
                stage,
                BootstrapFailureKind::InvalidResponse,
                "Could not establish the former Agent startup identity safely",
            ));
        }
    }
    verify_preflight(transport, &exact, stage)?;
    Ok(ReopenedPersistentTarget {
        prepared: PreparedBootstrap {
            target: exact,
            acct_version,
            installed: false,
            archive_sha256: None,
            device_id: expected_device_id.to_owned(),
        },
    })
}

/// Stage one: recheck the validated endpoint, optionally install, then initialize the
/// actual Agent identity. The Host can now mint a device-bound invitation.
pub fn prepare_bootstrap<T, P>(
    transport: &T,
    preflight: &BootstrapPreflight,
    install: BootstrapInstall,
    progress: P,
) -> Result<PreparedBootstrap, BootstrapFailure>
where
    T: Transport + ?Sized,
    P: FnMut(BootstrapProgress),
{
    prepare_with(
        transport,
        preflight,
        install,
        |t, req| install_peer_acct(t, req, preflight),
        progress,
    )
}

fn prepare_with<T, I, P>(
    transport: &T,
    preflight: &BootstrapPreflight,
    install: BootstrapInstall,
    installer: I,
    mut progress: P,
) -> Result<PreparedBootstrap, BootstrapFailure>
where
    T: Transport + ?Sized,
    I: FnOnce(&T, InstallAcctRequest) -> Result<InstallAcctResult, TransportError>,
    P: FnMut(BootstrapProgress),
{
    let target = prepare_target_with(transport, preflight, install, installer, &mut progress)?;
    let PreparedEnrollmentTarget {
        target: exact,
        installed,
        archive_sha256,
    } = target;
    let acct_version = checked_version(transport, &exact)?;
    progress(BootstrapProgress::InitializingAgent);
    let identity: AgentIdentity = parse_reply(
        guarded_exec(
            transport,
            &exact,
            &["--json", "agent", "init"],
            BootstrapStage::AgentInit,
        )?,
        BootstrapStage::AgentInit,
    )?;
    if !valid_hex(&identity.device_id) {
        return Err(failure(
            BootstrapStage::AgentInit,
            BootstrapFailureKind::InvalidResponse,
            "The agent did not report a valid device identity",
        ));
    }
    verify_preflight(transport, &exact, BootstrapStage::AgentInit)?;
    progress(BootstrapProgress::AgentIdentityReady);
    Ok(PreparedBootstrap {
        target: exact,
        acct_version,
        installed,
        archive_sha256,
        device_id: identity.device_id,
    })
}

fn prepare_target_with<T, I, P>(
    transport: &T,
    preflight: &BootstrapPreflight,
    install: BootstrapInstall,
    installer: I,
    mut progress: P,
) -> Result<PreparedEnrollmentTarget, BootstrapFailure>
where
    T: Transport + ?Sized,
    I: FnOnce(&T, InstallAcctRequest) -> Result<InstallAcctResult, TransportError>,
    P: FnMut(BootstrapProgress),
{
    verify_preflight(transport, preflight, BootstrapStage::Preflight)?;
    progress(BootstrapProgress::PreflightVerified);
    let mut installed = false;
    let mut archive_sha256 = None;
    let mut exact = preflight.clone();
    match install {
        BootstrapInstall::UseExisting => {
            if exact.scope.acct_path.is_none() {
                return Err(failure(
                    BootstrapStage::Install,
                    BootstrapFailureKind::InstallRequired,
                    "acct is missing; approve installing the release first",
                ));
            }
            progress(BootstrapProgress::UsingExisting);
            // Freeze the resolved path even when initial discovery used PATH.
            exact.node = exact_node(&exact);
        }
        BootstrapInstall::InstallDefault { repo, tag } => {
            let stage = BootstrapStage::Install;
            if let Some(path) = preflight
                .node
                .acct_bin
                .as_deref()
                .filter(|p| !p.trim().is_empty())
            {
                if !same_bin(path, &preflight.scope.default_path, &preflight.os) {
                    return Err(failure(stage, BootstrapFailureKind::ExplicitPathConflict,
                        "The selected executable is not the default install path; approve that path explicitly"));
                }
            }
            let candidate = DiscoveryCandidate {
                id: preflight.node.id.clone(),
                name: preflight.node.name.clone(),
                target: preflight.node.target.clone(),
            };
            let request = InstallAcctRequest {
                candidate: candidate.clone(),
                os: Some(preflight.os.clone()),
                arch: Some(preflight.arch.clone()),
                repo,
                tag,
            };
            progress(BootstrapProgress::Installing);
            let result = installer(transport, request).map_err(|err| {
                if matches!(err, TransportError::CommandFailed { exit_code: Some(125), .. }) {
                    failure(stage, BootstrapFailureKind::TargetChanged, "The SSH installation session did not confirm the checked target; no payload was sent in that session")
                } else {
                    failure(stage, BootstrapFailureKind::InstallFailed, "The release installation did not confirm success; check the target before retrying")
                }
            })?;
            let valid_result = result.probe.ok
                && result.probe.acct_available
                && result.probe.candidate == candidate
                && result.probe.os.as_deref() == Some(preflight.os.as_str())
                && result.probe.arch.as_deref() == Some(preflight.arch.as_str())
                && valid_bin(&result.installed_path, &preflight.os)
                && same_bin(
                    &result.installed_path,
                    &preflight.scope.default_path,
                    &preflight.os,
                )
                && result
                    .probe
                    .acct_bin_hint
                    .as_deref()
                    .is_some_and(|p| same_bin(p, &result.installed_path, &preflight.os))
                && valid_hex(&result.sha256);
            if !valid_result {
                return Err(failure(
                    stage,
                    BootstrapFailureKind::InstallFailed,
                    "The installed release did not match the approved target or executable path",
                ));
            }
            let mut node = preflight.node.clone();
            node.os_hint = Some(preflight.os.clone());
            node.acct_bin = Some(result.installed_path);
            exact = probe_bootstrap(transport, &node)?;
            if exact.os != preflight.os
                || exact.arch != preflight.arch
                || exact.scope.fingerprint != preflight.scope.fingerprint
                || exact.host_keys != preflight.host_keys
                || !same_bin(
                    &exact.scope.default_path,
                    &preflight.scope.default_path,
                    &preflight.os,
                )
                || exact
                    .scope
                    .acct_path
                    .as_deref()
                    .is_none_or(|p| !same_bin(p, &preflight.scope.default_path, &preflight.os))
            {
                return Err(failure(
                    stage,
                    BootstrapFailureKind::TargetChanged,
                    "The SSH user identity or installed executable changed during installation",
                ));
            }
            installed = true;
            archive_sha256 = Some(result.sha256);
            progress(BootstrapProgress::Installed);
        }
    }
    verify_preflight(transport, &exact, BootstrapStage::AgentInit)?;
    Ok(PreparedEnrollmentTarget {
        target: exact,
        installed,
        archive_sha256,
    })
}

// CreateNoWindow can lose inherited console handles. Forward all three streams
// explicitly. Invitation bytes are never converted to shell syntax or text.
fn windows_stdin_command(bin: &str, args: &[&str], os: &str, guard: &str) -> String {
    let args = args
        .iter()
        .map(|arg| process::windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = {}
$info.Arguments = {}
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$child = [Diagnostics.Process]::Start($info)
$stdout = $child.StandardOutput.BaseStream.CopyToAsync([Console]::OpenStandardOutput())
$stderr = $child.StandardError.BaseStream.CopyToAsync([Console]::OpenStandardError())
try {{
    $inputBytes = [Console]::OpenStandardInput().CopyToAsync($child.StandardInput.BaseStream)
    $inputBytes.Wait()
    $child.StandardInput.Close()
}} catch {{
    try {{ $child.StandardInput.Close() }} catch {{}}
    if (-not $child.HasExited) {{ $child.Kill() }}
    $child.WaitForExit()
    exit 1
}}
$child.WaitForExit()
$stdout.Wait()
$stderr.Wait()
exit $child.ExitCode"#,
        process::powershell_single_quote(bin),
        process::powershell_single_quote(&args)
    );
    encoded_windows(&format!("{guard}\n{script}"), os)
}

fn guarded_command(
    target: &BootstrapPreflight,
    args: &[&str],
) -> Result<PeerStdinCommand, BootstrapFailure> {
    let bin = target.scope.acct_path.as_deref().ok_or_else(|| {
        failure(
            BootstrapStage::Preflight,
            BootstrapFailureKind::InstallRequired,
            "The checked executable is not installed",
        )
    })?;
    target
        .staged_command(|guard| {
            if windows_shell(Some(&target.os)) {
                windows_stdin_command(bin, args, &target.os, guard)
            } else {
                let args = args
                    .iter()
                    .map(|a| process::shell_quote(a))
                    .collect::<Vec<_>>()
                    .join(" ");
                process::posix_remote_script(&format!(
                    "{guard}\nexec {} {args}",
                    process::shell_quote(bin)
                ))
            }
        })
        .map_err(|e| transport_failure(BootstrapStage::Preflight, e))
}

fn guarded_exec<T: Transport + ?Sized>(
    transport: &T,
    target: &BootstrapPreflight,
    args: &[&str],
    stage: BootstrapStage,
) -> Result<ExecOutput, BootstrapFailure> {
    let command = guarded_command(target, args).map_err(|mut e| {
        e.stage = stage;
        e
    })?;
    let out = transport
        .exec_peer_with_stdin(&target.node.target, &command, &[], COMMAND_TIMEOUT)
        .map_err(|e| transport_failure(stage, e))?;
    if out.exit_code == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The SSH scope or executable changed in the command's own connection",
        ));
    }
    Ok(out)
}

/// An actual, strongly bound read of the selected Agent obtained over the
/// existing authenticated SSH route. The original proof cannot be reconstructed
/// from UI text or a remembered hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedAgentEnrollment {
    target: BootstrapPreflight,
    data: ScopedAgentEnrollmentInspection,
    host: HostInfo,
}
impl ReviewedAgentEnrollment {
    pub fn scope_id(&self) -> &str {
        &self.data.scope_id
    }
    pub fn inspection(&self) -> &AgentEnrollmentInspection {
        &self.data.inspection
    }
    pub fn host(&self) -> &HostInfo {
        &self.host
    }
}

/// A durable saved local enrollment, not proof of online connectivity or a
/// new invitation. It contains no certificate material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumedAgentEnrollment {
    pub scope_id: String,
    pub binding: AgentBinding,
    pub generation: String,
    pub host: HostInfo,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeReply {
    scope_id: String,
    binding: AgentBinding,
    generation: String,
}

/// New enrollment operations must establish strong CLI instance/principal
/// evidence in addition to the same-session SSH guard. Old labels alone are
/// insufficient; never silently fall back to agent identity or join.
fn strong_agent_reply<D: DeserializeOwned>(
    output: ExecOutput,
    target: &BootstrapPreflight,
    stage: BootstrapStage,
) -> Result<(HostInfo, D), BootstrapFailure> {
    let bad = || {
        BootstrapFailure {stage,kind:BootstrapFailureKind::InvalidResponse,
        message:"The selected Agent did not return a valid strong enrollment receipt; inspect the original device or update the selected CLI explicitly",exit_code:output.exit_code}
    };
    if !output.success() || output.stdout.len() > MAX_REPLY_BYTES {
        return Err(bad());
    }
    let envelope: Envelope<D> = serde_json::from_slice(&output.stdout).map_err(|_| bad())?;
    let expected_os = if windows_shell(Some(&target.os)) {
        "windows"
    } else {
        "linux"
    };
    let host = envelope.host;
    if envelope.schema_version != SCHEMA_VERSION
        || !envelope.ok
        || envelope.command != "agent"
        || envelope.error.is_some()
        || !crate::evidence::valid_timestamp(&envelope.generated_at)
        || host.relation(&host) != HostRelation::Confirmed
        || host.os != expected_os
        || host.arch != target.arch
        || host.hostname.is_empty()
        || host.hostname.len() > 256
        || host.hostname.chars().any(char::is_control)
        || host.evidence.as_ref().is_none_or(|e| {
            e.acct_version.len() > 80
                || !e
                    .acct_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        })
    {
        return Err(bad());
    }
    Ok((host, envelope.data.ok_or_else(bad)?))
}

pub fn inspect_agent_bound<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    expected_scope: Option<&str>,
) -> Result<ReviewedAgentEnrollment, BootstrapFailure> {
    let stage = BootstrapStage::Preflight;
    if expected_scope.is_some_and(|scope| !valid_hex(scope)) || preflight.scope.acct_path.is_none()
    {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "Select the exact installed CLI and original Agent store before enrollment inspection",
        ));
    }
    verify_preflight(transport, preflight, stage)?;
    let mut target = preflight.clone();
    target.node = exact_node(&target);
    verify_preflight(transport, &target, stage)?;
    let (host, data) = strong_agent_reply::<ScopedAgentEnrollmentInspection>(
        guarded_exec(
            transport,
            &target,
            &["--json", "agent", "inspection"],
            stage,
        )?,
        &target,
        stage,
    )?;
    if !data.valid() {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidResponse,
            "The selected CLI did not return a valid exact enrollment inspection",
        ));
    }
    if expected_scope.is_some_and(|scope| scope != data.scope_id) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The selected Agent store scope changed; no enrollment action was sent",
        ));
    }
    Ok(ReviewedAgentEnrollment { target, data, host })
}

fn fresh_exact_review<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
) -> Result<ReviewedAgentEnrollment, BootstrapFailure> {
    let stage = BootstrapStage::Preflight;
    let mut expected = preflight.clone();
    expected.node = exact_node(&expected);
    if expected != reviewed.target {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The reviewed SSH route or executable changed; review the original Agent",
        ));
    }
    let fresh = inspect_agent_bound(transport, preflight, Some(reviewed.scope_id()))?;
    if reviewed.host.relation(&fresh.host) != HostRelation::Confirmed || reviewed.data != fresh.data
    {
        return Err(failure(stage,BootstrapFailureKind::TargetChanged,"The reviewed Agent identity, principal, or enrollment generation changed; no enrollment action was sent"));
    }
    Ok(fresh)
}

/// Caller first durably records and reviews this exact read. Missing scope,
/// old CLI or changed identity cannot cause the legacy init command to run.
pub fn initialize_agent_exact<T: Transport + ?Sized, P: FnMut(BootstrapProgress)>(
    transport: &T,
    prepared: &PreparedEnrollmentTarget,
    reviewed: &ReviewedAgentEnrollment,
    mut progress: P,
) -> Result<PreparedBootstrap, BootstrapFailure> {
    let stage = BootstrapStage::AgentInit;
    let fresh = fresh_exact_review(transport, &prepared.target, reviewed)?;
    let device_id = match &fresh.data.inspection {
        AgentEnrollmentInspection::Ready { device_id, .. } => device_id.clone(),
        AgentEnrollmentInspection::Uninitialized => {
            progress(BootstrapProgress::InitializingAgent);
            let uncertain = || {
                failure(stage,BootstrapFailureKind::JoinUnconfirmed,"Exact Agent initialization is not confirmed; inspect the original scope before any further action")
            };
            let output = guarded_exec(
                transport,
                &fresh.target,
                &[
                    "--json",
                    "agent",
                    "init-exact",
                    "--expect-scope",
                    fresh.scope_id(),
                ],
                stage,
            )?;
            let (host, data) =
                strong_agent_reply::<ScopedAgentEnrollmentInspection>(output, &fresh.target, stage)
                    .map_err(|_| uncertain())?;
            if host.relation(&fresh.host) != HostRelation::Confirmed
                || data.scope_id != fresh.scope_id()
                || !data.valid()
            {
                return Err(uncertain());
            }
            match data.inspection {
                AgentEnrollmentInspection::Ready { device_id, .. } => device_id,
                _ => return Err(uncertain()),
            }
        }
        _ => {
            return Err(failure(
                stage,
                BootstrapFailureKind::TargetChanged,
                "The Agent is not uninitialized or ready; recover its existing enrollment instead",
            ))
        }
    };
    progress(BootstrapProgress::AgentIdentityReady);
    let version = &fresh
        .host
        .evidence
        .as_ref()
        .expect("strong actual CLI evidence")
        .acct_version;
    Ok(PreparedBootstrap {
        target: fresh.target,
        acct_version: format!("acct {version}"),
        installed: prepared.installed,
        archive_sha256: prepared.archive_sha256.clone(),
        device_id,
    })
}

fn time_failure(early: bool) -> BootstrapFailure {
    if early {
        failure(BootstrapStage::Join, BootstrapFailureKind::ReceiptNotYetValid,
            "Local clock is earlier than the signed receipt. Check both clocks, then explicitly review the original receipt.")
    } else {
        failure(BootstrapStage::Join, BootstrapFailureKind::ReceiptExpired,
            "The signed receipt expired. Obtain a fresh receipt from the original Host; do not issue a new invitation.")
    }
}

fn proof_failure(error: acct_peer::Error) -> BootstrapFailure {
    match error {
        acct_peer::Error::ReceiptNotYetValid => time_failure(true),
        acct_peer::Error::ReceiptExpired => time_failure(false),
        _ => failure(
            BootstrapStage::Join,
            BootstrapFailureKind::InvalidInvitation,
            "Original signed peer receipt is invalid",
        ),
    }
}

fn remote_time_failure(output: &ExecOutput, host: &HostInfo) -> Option<BootstrapFailure> {
    if output.exit_code != Some(acct_protocol::ExitCode::PreflightBlocked as i32)
        || output.stdout.len() > MAX_REPLY_BYTES
    {
        return None;
    }
    let e: Envelope<serde_json::Value> = serde_json::from_slice(&output.stdout).ok()?;
    if e.ok
        || e.schema_version != SCHEMA_VERSION
        || e.command != "agent"
        || e.data.is_some()
        || !crate::evidence::valid_timestamp(&e.generated_at)
        || host.relation(&e.host) != HostRelation::Confirmed
    {
        return None;
    }
    let error = e.error?;
    if error.code != acct_protocol::error_codes::PREFLIGHT_BLOCKED {
        return None;
    }
    let details = error.details?;
    if details == serde_json::json!({"peer_receipt_time":"not_yet_valid"}) {
        Some(time_failure(true))
    } else if details == serde_json::json!({"peer_receipt_time":"expired"}) {
        Some(time_failure(false))
    } else {
        None
    }
}

pub fn resume_agent_enrollment_bound<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
    receipt: &PublicEnrollmentReceipt,
) -> Result<ResumedAgentEnrollment, BootstrapFailure> {
    // Bound size before decoding certificates. This validates actual public
    // certificate fingerprints and signature; it requires no private key.
    if receipt
        .host_ca_der
        .len()
        .saturating_add(receipt.client_cert_der.len())
        > acct_peer::MAX_FRAME
    {
        return Err(failure(
            BootstrapStage::Join,
            BootstrapFailureKind::InvalidInvitation,
            "The original public enrollment receipt is invalid or too large",
        ));
    }
    receipt.validate().map_err(proof_failure)?;
    resume_validated_agent_enrollment(transport, preflight, reviewed, receipt)
}

// The caller already authenticated the public certificate chain. This is the
// one-write SSH transaction boundary; tests can exercise it without generating
// private peer keys or opening a real network listener.
fn resume_validated_agent_enrollment<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
    receipt: &PublicEnrollmentReceipt,
) -> Result<ResumedAgentEnrollment, BootstrapFailure> {
    let stage = BootstrapStage::Join;
    // Validate every non-secret selection before even inspecting the target.
    // The exact Agent also checks the actual certificate/key and durable
    // original generation under its private Store lock.
    let AgentEnrollmentInspection::Joining { pending } = &reviewed.data.inspection else {
        return Err(failure(stage,BootstrapFailureKind::InvalidInvitation,"Only an exact reviewed pending enrollment can recover its original receipt; inspect the original Host and Agent"));
    };
    let binding = &receipt.binding;
    if !valid_hex(&binding.client_fingerprint)
        || pending.device_id != binding.device_id
        || pending.host.host_id != binding.host_id
        || pending.host.endpoint != binding.endpoint
        || pending.host.host_fingerprint != binding.host_fingerprint
        || pending.generation != receipt.generation
        || receipt.host_ca_der.is_empty()
        || receipt.client_cert_der.is_empty()
    {
        return Err(failure(stage,BootstrapFailureKind::InvalidInvitation,"Public enrollment receipt does not match the original pending Agent and Host generation"));
    }
    let bytes = serde_json::to_vec(receipt).map_err(|_| {
        failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "Invalid public enrollment receipt",
        )
    })?;
    if bytes.is_empty() || bytes.len() > acct_peer::MAX_FRAME {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "Public enrollment receipt exceeds the Agent input limit",
        ));
    }
    let fresh = fresh_exact_review(transport, preflight, reviewed)?;
    let command = guarded_command(
        &fresh.target,
        &[
            "--json",
            "agent",
            "enrollment-resume",
            "--stdin",
            "--expect-scope",
            fresh.scope_id(),
        ],
    )
    .map_err(|mut err| {
        err.stage = stage;
        err
    })?;
    let uncertain = |exit_code| {
        BootstrapFailure {stage,kind:BootstrapFailureKind::JoinUnconfirmed,
        message:"Original enrollment recovery was not confirmed. Inspect both original sides before doing anything else; do not repeat or issue another invitation",exit_code}
    };
    let output=transport.exec_peer_with_stdin(&fresh.target.node.target,&command,&bytes,COMMAND_TIMEOUT).map_err(|err|{
        if matches!(err,TransportError::CommandFailed {exit_code:Some(125),..}) {
            failure(stage,BootstrapFailureKind::TargetChanged,"The SSH command did not confirm the reviewed identity; no receipt was forwarded")
        } else {uncertain(None)}
    })?;
    if let Some(error) = remote_time_failure(&output, &fresh.host) {
        return Err(error);
    }
    let exit = output.exit_code;
    if exit == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The SSH scope or executable changed before forwarding the public receipt",
        ));
    }
    let (host, reply) = strong_agent_reply::<ResumeReply>(output, &fresh.target, stage)
        .map_err(|_| uncertain(exit))?;
    if fresh.host.relation(&host) != HostRelation::Confirmed
        || reply.scope_id != fresh.scope_id()
        || reply.binding != receipt.binding
        || reply.generation != receipt.generation
    {
        return Err(uncertain(exit));
    }
    Ok(ResumedAgentEnrollment {
        scope_id: reply.scope_id,
        binding: reply.binding,
        generation: reply.generation,
        host,
    })
}

/// Historical correlation only: does this exact readback identify the already
/// completed rotation? Never authorize a new mutation from an expired proof.
pub fn rotation_matches(receipt: &PeerIdentityRotationReceipt, proof: &AbandonmentReceipt) -> bool {
    receipt.valid()
        && receipt.original_pending == proof.claims.pending
        && receipt.disposition == proof.claims.disposition
        && proof.proof_id().is_ok_and(|id| id == receipt.proof_id)
}

/// Only a signature-validated original Host proof can authorize the explicit
/// peer-only reset; no invitation is issued by this action.
pub fn rotate_agent_enrollment_bound<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
    proof: &AbandonmentReceipt,
) -> Result<ScopedAgentEnrollmentInspection, BootstrapFailure> {
    proof.validate().map_err(proof_failure)?;
    rotate_validated_agent_enrollment(transport, preflight, reviewed, proof)
}

fn rotate_validated_agent_enrollment<T: Transport + ?Sized>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
    proof: &AbandonmentReceipt,
) -> Result<ScopedAgentEnrollmentInspection, BootstrapFailure> {
    let stage = BootstrapStage::Join;
    let pending = &proof.claims.pending;
    let ready_cancelled=match reviewed.inspection() {
        AgentEnrollmentInspection::Joining{pending:original} if original==pending=>false,
        AgentEnrollmentInspection::Ready{device_id,..} if device_id==&pending.device_id && proof.claims.disposition==AbandonmentDisposition::Cancelled=>true,
        _=>return Err(failure(stage,BootstrapFailureKind::InvalidInvitation,"The signed proof does not match the reviewed Agent pending generation or still-Ready cancelled old device")),
    };
    let bytes = serde_json::to_vec(proof).map_err(|_| {
        failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "Invalid signed abandonment proof",
        )
    })?;
    if !pending.valid() || bytes.len() > acct_peer::MAX_FRAME || proof.proof_id().is_err() {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "Signed abandonment proof is malformed or exceeds the input limit",
        ));
    }
    let fresh = fresh_exact_review(transport, preflight, reviewed)?;
    let endpoint = pending.host.endpoint.to_string();
    let mut args = vec![
        "--json",
        "agent",
        "rotate-exact",
        "--stdin",
        "--expect-scope",
        fresh.scope_id(),
        "--expect-device-id",
        &pending.device_id,
        "--expect-generation",
        &pending.generation,
        "--expect-host-id",
        &pending.host.host_id,
        "--expect-endpoint",
        &endpoint,
        "--expect-host-pin",
        &pending.host.host_fingerprint,
    ];
    if ready_cancelled {
        args.push("--ready-cancelled")
    }
    let command = guarded_command(&fresh.target, &args).map_err(|mut e| {
        e.stage = stage;
        e
    })?;
    let uncertain = |exit_code| {
        BootstrapFailure{stage,kind:BootstrapFailureKind::JoinUnconfirmed,
        message:"Peer identity rotation outcome is uncertain. Inspect the exact original Agent store and compare saved rotation lineage; do not repeat rotation or issue another invitation",exit_code}
    };
    let output = transport
        .exec_peer_with_stdin(&fresh.target.node.target, &command, &bytes, COMMAND_TIMEOUT)
        .map_err(|err| {
            if matches!(
                err,
                TransportError::CommandFailed {
                    exit_code: Some(125),
                    ..
                }
            ) {
                failure(
                    stage,
                    BootstrapFailureKind::TargetChanged,
                    "The reviewed SSH guard failed; signed proof was not forwarded",
                )
            } else {
                uncertain(None)
            }
        })?;
    if let Some(error) = remote_time_failure(&output, &fresh.host) {
        return Err(error);
    }
    let exit = output.exit_code;
    if exit == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The selected SSH scope or executable changed before proof forwarding",
        ));
    }
    let (host, data) =
        strong_agent_reply::<ScopedAgentEnrollmentInspection>(output, &fresh.target, stage)
            .map_err(|_| uncertain(exit))?;
    if fresh.host.relation(&host) != HostRelation::Confirmed
        || data.scope_id != fresh.scope_id()
        || !data.valid()
        || !matches!(&data.inspection,AgentEnrollmentInspection::Ready{device_id,rotation:Some(lineage)} if device_id==&lineage.new_device_id && rotation_matches(lineage,proof))
    {
        return Err(uncertain(exit));
    }
    Ok(data)
}

/// Separate explicit operation after reviewing that the original Host still
/// accepts this exact certificate. A fresh inspection and the five exact
/// binding flags protect the one heartbeat, but do not register startup.
pub fn heartbeat_agent_enrollment_bound<
    T: Transport + ?Sized,
    V: FnOnce(&HeartbeatReceipt) -> bool,
>(
    transport: &T,
    preflight: &BootstrapPreflight,
    reviewed: &ReviewedAgentEnrollment,
    verify_heartbeat: V,
) -> Result<HeartbeatReceipt, BootstrapFailure> {
    let stage = BootstrapStage::Heartbeat;
    let AgentEnrollmentInspection::Joined { binding, .. } = &reviewed.data.inspection else {
        return Err(failure(stage,BootstrapFailureKind::InvalidPreflight,"Inspect the saved enrollment and confirm the original Host certificate before requesting a heartbeat"));
    };
    let fresh = fresh_exact_review(transport, preflight, reviewed)?;
    let host = BootstrapHost {
        host_id: binding.host_id.clone(),
        endpoint: binding.endpoint,
        fingerprint: binding.host_fingerprint.clone(),
    };
    let joined = JoinReceipt {
        host_id: binding.host_id.clone(),
        device_id: binding.device_id.clone(),
        client_fingerprint: binding.client_fingerprint.clone(),
    };
    let flags = binding_args(&host, &joined);
    let args = [
        "--json",
        "agent",
        "heartbeat-exact",
        "--expect-scope",
        fresh.scope_id(),
    ]
    .into_iter()
    .chain(flags.iter().map(String::as_str))
    .collect::<Vec<_>>();
    let uncertain = || {
        failure(stage,BootstrapFailureKind::HeartbeatUnconfirmed,"The original Host did not confirm the exact one-shot heartbeat; inspect both sides, without automatic retry")
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ScopedHeartbeat {
        scope_id: String,
        receipt: HeartbeatReceipt,
    }
    let (actual, scoped) = strong_agent_reply::<ScopedHeartbeat>(
        guarded_exec(transport, &fresh.target, &args, stage)?,
        &fresh.target,
        stage,
    )
    .map_err(|_| uncertain())?;
    if scoped.scope_id != fresh.scope_id() {
        return Err(uncertain());
    }
    let reply = scoped.receipt;
    if fresh.host.relation(&actual) != HostRelation::Confirmed
        || reply.host_id != binding.host_id
        || reply.device_id != binding.device_id
        || reply.client_fingerprint != binding.client_fingerprint
        || reply.received_at == 0
        || reply.revision == 0
        || !verify_heartbeat(&reply)
    {
        return Err(uncertain());
    }
    Ok(reply)
}

fn valid_invitation(request: &BootstrapRequest<'_>) -> bool {
    if request.invitation.is_empty() || request.invitation.len() > MAX_INVITATION_BYTES {
        return false;
    }
    let Ok(invite) = serde_json::from_slice::<Invitation>(request.invitation) else {
        return false;
    };
    // Invitation zeroizes its secret on drop; original bytes are borrowed for a single stdin transfer.
    invite.version == 1
        && invite.device_id == request.prepared.device_id
        && invite.host_id == request.host.host_id
        && valid_hex(&invite.host_id)
        && invite.endpoint == request.host.endpoint
        && invite.host_fingerprint == request.host.fingerprint
        && valid_hex(&invite.host_fingerprint)
        && valid_hex(&invite.secret)
        && !invite.host_ca_der.is_empty()
        && std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .is_some_and(|now| {
                invite.expires_at > now.as_secs()
                    && invite.expires_at
                        <= now.as_secs().saturating_add(acct_peer::MAX_INVITE_SECONDS)
            })
}

/// Stage two: consume exactly one bound invitation through stdin, request one
/// heartbeat, then let the local Host confirm it. Never creates persistent startup.
pub fn join_bootstrap<T, V, P>(
    transport: &T,
    request: BootstrapRequest<'_>,
    verify_heartbeat: V,
    mut progress: P,
) -> Result<BootstrapReceipt, BootstrapFailure>
where
    T: Transport + ?Sized,
    V: FnOnce(&HeartbeatReceipt) -> bool,
    P: FnMut(BootstrapProgress),
{
    let stage = BootstrapStage::Join;
    if !valid_invitation(&request) {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "The invitation does not match the checked Agent and Host",
        ));
    }
    let prepared = request.prepared;
    let target = &prepared.target;
    verify_preflight(transport, target, stage)?;
    progress(BootstrapProgress::Joining);
    let command =
        guarded_command(target, &["--json", "agent", "join", "--stdin"]).map_err(|mut e| {
            e.stage = stage;
            e
        })?;
    let result = transport.exec_peer_with_stdin(
        &target.node.target,
        &command,
        request.invitation,
        COMMAND_TIMEOUT,
    );
    // Enrollment can consume the invitation before the reply arrives. No automatic retry.
    let uncertain = |exit_code| BootstrapFailure {
        stage,
        kind: BootstrapFailureKind::JoinUnconfirmed,
        message:
            "No trusted enrollment receipt; inspect the Host device list before any new invitation",
        exit_code,
    };
    let output = result.map_err(|err| {
        if matches!(
            err,
            TransportError::CommandFailed {
                exit_code: Some(125),
                ..
            }
        ) {
            failure(
                stage,
                BootstrapFailureKind::TargetChanged,
                "The scoped SSH session did not confirm readiness; invitation was not sent",
            )
        } else {
            uncertain(None)
        }
    })?;
    let exit = output.exit_code;
    if exit == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The SSH scope or executable changed before forwarding the invitation",
        ));
    }
    let joined: JoinReceipt = parse_reply(output, stage).map_err(|_| uncertain(exit))?;
    if joined.host_id != request.host.host_id
        || joined.device_id != prepared.device_id
        || !valid_hex(&joined.client_fingerprint)
        || serde_json::from_slice::<Invitation>(request.invitation)
            .ok()
            .is_none_or(|invite| joined.client_fingerprint == invite.secret)
    {
        return Err(uncertain(exit));
    }
    progress(BootstrapProgress::Joined);
    let mut receipt = BootstrapReceipt {
        installed: prepared.installed,
        joined,
        heartbeat: None,
        agent_once_exit: None,
        online_verified_once: false,
        heartbeat_failure: None,
    };
    let stage = BootstrapStage::Heartbeat;
    let heartbeat_result = (|| {
        verify_preflight(transport, target, stage)?;
        progress(BootstrapProgress::CheckingHeartbeat);
        let binding = binding_args(request.host, &receipt.joined);
        let args = ["--json", "agent", "run", "--once"]
            .into_iter()
            .chain(binding.iter().map(String::as_str))
            .collect::<Vec<_>>();
        let output = guarded_exec(transport, target, &args, stage)?;
        receipt.agent_once_exit = output.exit_code;
        let heartbeat: HeartbeatReceipt = parse_reply(output, stage)?;
        if heartbeat.host_id != receipt.joined.host_id
            || heartbeat.device_id != receipt.joined.device_id
            || heartbeat.client_fingerprint != receipt.joined.client_fingerprint
            || heartbeat.received_at == 0
            || heartbeat.revision == 0
            || !verify_heartbeat(&heartbeat)
        {
            return Err(failure(
                stage,
                BootstrapFailureKind::HeartbeatUnconfirmed,
                "The Host did not confirm the Agent's matching heartbeat",
            ));
        }
        Ok(heartbeat)
    })();
    match heartbeat_result {
        Ok(heartbeat) => {
            receipt.heartbeat = Some(heartbeat);
            receipt.online_verified_once = true;
            progress(BootstrapProgress::HeartbeatVerifiedOnce);
        }
        Err(err) => {
            receipt.heartbeat_failure = Some(err);
            progress(BootstrapProgress::PairedAwaitingStart);
        }
    }
    Ok(receipt)
}

/// The D2 path never uses the legacy init/join/run commands as a fallback.
pub fn join_bootstrap_exact<T, V, P>(
    transport: &T,
    request: BootstrapRequest<'_>,
    reviewed: &ReviewedAgentEnrollment,
    verify_heartbeat: V,
    mut progress: P,
) -> Result<BootstrapReceipt, BootstrapFailure>
where
    T: Transport + ?Sized,
    V: FnOnce(&HeartbeatReceipt) -> bool,
    P: FnMut(BootstrapProgress),
{
    let stage = BootstrapStage::Join;
    if !valid_invitation(&request)
        || !matches!(&reviewed.data.inspection,AgentEnrollmentInspection::Ready{device_id,..} if device_id==request.prepared.device_id())
    {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "The exact reviewed ready Agent and invitation do not match",
        ));
    }
    let invitation: Invitation = serde_json::from_slice(request.invitation).map_err(|_| {
        failure(
            stage,
            BootstrapFailureKind::InvalidInvitation,
            "Invalid original invitation",
        )
    })?;
    let generation = invitation.enrollment_generation();
    let fresh = fresh_exact_review(transport, &request.prepared.target, reviewed)?;
    let command = guarded_command(
        &fresh.target,
        &[
            "--json",
            "agent",
            "join-exact",
            "--stdin",
            "--expect-scope",
            fresh.scope_id(),
            "--expect-device-id",
            request.prepared.device_id(),
        ],
    )
    .map_err(|mut e| {
        e.stage = stage;
        e
    })?;
    progress(BootstrapProgress::Joining);
    let uncertain = |exit_code| {
        BootstrapFailure{stage,kind:BootstrapFailureKind::JoinUnconfirmed,
        message:"No exact enrollment receipt; inspect both original sides before any new invitation. Do not repeat this join",exit_code}
    };
    let output = transport
        .exec_peer_with_stdin(
            &fresh.target.node.target,
            &command,
            request.invitation,
            COMMAND_TIMEOUT,
        )
        .map_err(|err| {
            if matches!(
                err,
                TransportError::CommandFailed {
                    exit_code: Some(125),
                    ..
                }
            ) {
                failure(
                    stage,
                    BootstrapFailureKind::TargetChanged,
                    "The SSH connection failed its guard; no invitation forwarded",
                )
            } else {
                uncertain(None)
            }
        })?;
    let exit = output.exit_code;
    if exit == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The selected SSH scope or CLI changed before invitation forwarding",
        ));
    }
    let (host, data) =
        strong_agent_reply::<ScopedAgentEnrollmentInspection>(output, &fresh.target, stage)
            .map_err(|_| uncertain(exit))?;
    if fresh.host.relation(&host) != HostRelation::Confirmed
        || data.scope_id != fresh.scope_id()
        || !data.valid()
    {
        return Err(uncertain(exit));
    }
    let AgentEnrollmentInspection::Joined {
        binding,
        generation: Some(observed),
        ..
    } = &data.inspection
    else {
        return Err(uncertain(exit));
    };
    if observed != &generation
        || binding.device_id != invitation.device_id
        || binding.host_id != invitation.host_id
        || binding.endpoint != invitation.endpoint
        || binding.host_fingerprint != invitation.host_fingerprint
        || binding.client_fingerprint == invitation.secret
    {
        return Err(uncertain(exit));
    }
    let joined = JoinReceipt {
        host_id: binding.host_id.clone(),
        device_id: binding.device_id.clone(),
        client_fingerprint: binding.client_fingerprint.clone(),
    };
    let review = ReviewedAgentEnrollment {
        target: fresh.target,
        host,
        data,
    };
    let mut result = BootstrapReceipt {
        installed: request.prepared.installed,
        joined,
        heartbeat: None,
        agent_once_exit: None,
        online_verified_once: false,
        heartbeat_failure: None,
    };
    progress(BootstrapProgress::Joined);
    progress(BootstrapProgress::CheckingHeartbeat);
    match heartbeat_agent_enrollment_bound(
        transport,
        &request.prepared.target,
        &review,
        verify_heartbeat,
    ) {
        Ok(receipt) => {
            result.heartbeat = Some(receipt);
            result.agent_once_exit = Some(0);
            result.online_verified_once = true;
            progress(BootstrapProgress::HeartbeatVerifiedOnce);
        }
        Err(err) => {
            result.agent_once_exit = err.exit_code;
            result.heartbeat_failure = Some(err);
            progress(BootstrapProgress::PairedAwaitingStart);
        }
    }
    Ok(result)
}

/// A caller must explicitly request this additional user-level lifecycle action.
/// A successful one-shot join does not implicitly register a task or unit.
pub struct PersistentAgentRequest<'a> {
    pub prepared: &'a PreparedBootstrap,
    pub host: &'a BootstrapHost,
    pub joined: &'a JoinReceipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentBackend {
    WindowsInteractiveTask,
    SystemdUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistentStatus {
    pub backend: PersistentBackend,
    pub available: bool,
    pub registered: bool,
    pub enabled: bool,
    pub running: bool,
    pub awaiting_login: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistentStartReceipt {
    pub status: PersistentStatus,
    pub persistent_confirmed: bool,
    pub heartbeat_revision: Option<u64>,
    pub failure: Option<BootstrapFailure>,
}

#[derive(Clone, Copy)]
enum PersistentAction {
    Status,
    Start,
    Stop,
}

impl PersistentAction {
    fn stage(self) -> BootstrapStage {
        match self {
            Self::Status => BootstrapStage::PersistentStatus,
            Self::Start => BootstrapStage::PersistentStart,
            Self::Stop => BootstrapStage::PersistentStop,
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }
}

const BINDING_FLAGS: [&str; 5] = [
    "--expect-device-id",
    "--expect-host-id",
    "--expect-endpoint",
    "--expect-host-pin",
    "--expect-client-fingerprint",
];

fn binding_args(host: &BootstrapHost, joined: &JoinReceipt) -> Vec<String> {
    BINDING_FLAGS
        .into_iter()
        .zip([
            joined.device_id.clone(),
            joined.host_id.clone(),
            host.endpoint.to_string(),
            host.fingerprint.clone(),
            joined.client_fingerprint.clone(),
        ])
        .flat_map(|(flag, value)| [flag.to_owned(), value])
        .collect()
}

fn persistent_binding(request: &PersistentAgentRequest<'_>) -> bool {
    request.joined.host_id == request.host.host_id
        && request.joined.device_id == request.prepared.device_id
        && valid_hex(&request.joined.host_id)
        && valid_hex(&request.joined.device_id)
        && valid_hex(&request.joined.client_fingerprint)
        && valid_hex(&request.host.fingerprint)
}

fn persistent_marker(request: &PersistentAgentRequest<'_>) -> String {
    // Ownership includes the specific SSH user/device scope and the bound Host's
    // identity, endpoint and enrolled certificate. The binary's exact path is
    // checked separately; a version upgrade at the same path is not a new pairing.
    format!(
        "LoginFerry-Peer-Agent-v1 host={} endpoint={} pin={} device={} client={} scope={}",
        request.host.host_id,
        request.host.endpoint,
        request.host.fingerprint,
        request.joined.device_id,
        request.joined.client_fingerprint,
        request.prepared.target.scope.fingerprint
    )
}

const POSIX_PERSISTENT: &str = r#"
# Only the exact, dedicated current-user unit may be managed. Do not enable linger.
if ! command -v systemctl >/dev/null 2>&1 ||
   ! systemctl --user show -p Version --value >/dev/null 2>&1; then
    printf 'ACCT_PEER_PERSISTENT 0 0 0 0 0\n'
    exit 0
fi
conf="${XDG_CONFIG_HOME:-}"
if [ -z "$conf" ]; then conf="$HOME/.config"; fi
case "$conf" in /*) ;; *) exit 126;; esac
dir="$conf/systemd/user"
file="$dir/$unit"
owner=$(id -u)
# Refuse to shadow a loaded unit from another directory.
loadstate=$(systemctl --user show "$unit" -p LoadState --value 2>/dev/null) || [ "$loadstate" = not-found ] || exit 126
case "$loadstate" in
    not-found) ;;
    loaded)
        loaded=$(systemctl --user show "$unit" -p FragmentPath --value 2>/dev/null) || exit 126
        [ "$loaded" = "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] || exit 126 ;;
    *) exit 126 ;;
esac
registered=0
if [ -e "$file" ] || [ -L "$file" ]; then
    [ -f "$file" ] && [ ! -L "$file" ] && [ "$(stat -c %u "$file")" = "$owner" ] || exit 126
    if ! printf '%s' "$content" | cmp -s - "$file"; then exit 126; fi
    registered=1
fi
if [ "$action" = start ] && [ "$registered" = 0 ]; then
    [ "$loadstate" = not-found ] || exit 126
    active=$(systemctl --user show "$unit" -p ActiveState --value 2>/dev/null) || [ "$active" = inactive ] || exit 126
    [ "$active" = inactive ] || exit 126
    jobs=$(systemctl --user list-jobs --no-legend --no-pager "$unit" 2>/dev/null) || exit 126
    [ -z "$jobs" ] || exit 126
    umask 077
    mkdir -p -- "$dir"
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = "$owner" ] || exit 126
    tmp=$(mktemp "$dir/.loginferry-agent-XXXXXX")
    trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
    printf '%s' "$content" > "$tmp"
    # Hard-link to an absent path; never clobber an existing task/unit.
    ln -- "$tmp" "$file" || exit 126
    rm -f -- "$tmp"
    trap - EXIT HUP INT TERM
    registered=1
    systemctl --user daemon-reload >/dev/null 2>&1 || exit 126
fi
if [ "$registered" = 1 ]; then
    loaded=$(systemctl --user show "$unit" -p FragmentPath --value 2>/dev/null) || exit 126
    dropins=$(systemctl --user show "$unit" -p DropInPaths --value 2>/dev/null) || exit 126
    [ "$loaded" = "$file" ] && [ -z "$dropins" ] || exit 126
    [ "$(systemctl --user show "$unit" -p NeedDaemonReload --value)" = no ] || exit 126
    for property in ExecStartPre ExecStartPost ExecCondition ExecStop ExecStopPost ExecReload User Group SupplementaryGroups OnFailure OnSuccess Environment EnvironmentFiles PassEnvironment UnsetEnvironment WorkingDirectory RootDirectory RootImage BindPaths BindReadOnlyPaths PAMName; do
        value=$(systemctl --user show "$unit" -p "$property" --value 2>/dev/null) || exit 126
        [ -z "$value" ] || exit 126
    done
    [ "$(systemctl --user show "$unit" -p Type --value)" = simple ] || exit 126
    [ "$(systemctl --user show "$unit" -p DynamicUser --value)" = no ] || exit 126
    exec_start=$(systemctl --user show "$unit" -p ExecStart --value 2>/dev/null) || exit 126
    # systemctl exposes loaded executable+argv, not just its disk fragment.
    # Only a single record with exact literal executable/argv and no ignore-error prefix passes.
    case "$exec_start" in
        "{ path=$expected_bin ; argv[]=$expected_argv ; ignore_errors=no ; "*" }") ;;
        *) exit 126;;
    esac
    case "$exec_start" in *"}"*"{"*) exit 126;; esac
    if [ "$action" = stop ]; then
        # Only loaded relations that explicitly propagate stops to other units;
        # ordinary ordering/WantedBy dependencies are not stop couplings.
        for property in RequiredBy RequisiteOf BoundBy ConsistsOf PropagatesStopTo; do
            value=$(systemctl --user show "$unit" -p "$property" --value 2>/dev/null) || exit 126
            [ -z "$value" ] || exit 126
        done
    fi
    case "$action" in
      start) systemctl --user enable --now "$unit" >/dev/null 2>&1 || true ;;
      stop) systemctl --user disable --now "$unit" >/dev/null 2>&1 || true ;;
      status) ;;
      *) exit 126;;
    esac
fi
enabled=0
running=0
if [ "$registered" = 1 ]; then
    [ "$(systemctl --user is-enabled "$unit" 2>/dev/null)" = enabled ] && enabled=1 || true
    active=$(systemctl --user show "$unit" -p ActiveState --value 2>/dev/null) || exit 127
    case "$active" in
      active) running=1 ;;
      inactive|failed) ;;
      activating|deactivating|reloading) [ "$action" != stop ] || exit 127 ;;
      *) exit 127;;
    esac
fi
printf 'ACCT_PEER_PERSISTENT 1 %s %s %s 0\n' "$registered" "$enabled" "$running"
"#;

const WINDOWS_PERSISTENT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    [Console]::WriteLine('ACCT_PEER_PERSISTENT 0 0 0 0 0')
    exit 0
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$userName = $identity.Name
function OwnUser($value) {
    try {
        if ($value -eq $sid) { return $true }
        $nt = New-Object Security.Principal.NTAccount ([string]$value)
        return ($nt.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid)
    } catch { return $false }
}
function ReadTask {
    try {
        return Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -match 'CmdletizationQuery_NotFound') { return $null }
        throw 'Could not query the dedicated Agent task'
    }
}
function OwnTask($task) {
    $acts = @($task.Actions)
    $triggers = @($task.Triggers)
    return ($task.TaskName -ceq $taskName -and $task.TaskPath -eq '\' -and
        $task.Description -ceq $marker -and
        $acts.Count -eq 1 -and $acts[0].Execute -ieq $bin -and $acts[0].Arguments -ceq $agentArgs -and
        -not $acts[0].WorkingDirectory -and
        (OwnUser $task.Principal.UserId) -and $task.Principal.LogonType.ToString() -in @('Interactive','InteractiveToken') -and
        $task.Principal.RunLevel.ToString() -in @('Limited','LeastPrivilege') -and
        $task.Settings.MultipleInstances.ToString() -eq 'IgnoreNew' -and
        $triggers.Count -eq 1 -and $triggers[0].Enabled -and $triggers[0].CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' -and (OwnUser $triggers[0].UserId))
}
function TaskRuns {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $current = ReadTask
    if (-not $current -or -not (OwnTask $current)) { exit 126 }
    $ownedTask = $scheduler.GetFolder('\').GetTask($taskName)
    return $ownedTask.GetInstances(0).Count
}
$task = ReadTask
if ($task -and -not (OwnTask $task)) { exit 126 }
if (-not $task -and $action -eq 'start') {
    $taskAction = New-ScheduledTaskAction -Execute $bin -Argument $agentArgs
    $principal = New-ScheduledTaskPrincipal -UserId $userName -LogonType Interactive -RunLevel Limited
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $userName
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    # No Force, no password, no SYSTEM and no unrelated scheduled task.
    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Description $marker -Action $taskAction -Principal $principal -Trigger $trigger -Settings $settings -ErrorAction Stop | Out-Null
    $task = ReadTask
    if (-not $task -or -not (OwnTask $task)) { exit 126 }
}
$awaitingLogin = 0
if ($task -and $action -eq 'start') {
    try {
        if ($task.State.ToString() -eq 'Disabled') {
            $task = ReadTask
            if (-not $task -or -not (OwnTask $task)) { exit 126 }
            Enable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
        }
        if ((TaskRuns) -eq 0) {
            $task = ReadTask
            if (-not $task -or -not (OwnTask $task)) { exit 126 }
            Start-ScheduledTask -InputObject $task -ErrorAction Stop
        }
    } catch {
        # SCHED_E_USER_NOT_LOGGED_ON. Unknown errors are not evidence of logout.
        if ($_.Exception.HResult -eq -2147216608 -or $_.Exception.Message -match '0x80041320') {
            $awaitingLogin = 1
        }
    }
}
if ($task -and $action -eq 'stop') {
    # Disable first to avoid relaunch. Keep the registration; never unregister a task.
    try {
        $task = ReadTask
        if (-not $task -or -not (OwnTask $task)) { exit 126 }
        Disable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
        if ((TaskRuns) -gt 0) {
            $task = ReadTask
            if (-not $task -or -not (OwnTask $task)) { exit 126 }
            Stop-ScheduledTask -InputObject $task -ErrorAction Stop
        }
    } catch { }
}
$task = ReadTask
$r = 0; $e = 0; $l = 0
if ($task) {
    if (-not (OwnTask $task)) { exit 126 }
    $r = 1
    if ($task.State.ToString() -ne 'Disabled') { $e = 1 }
    else { $awaitingLogin = 0 }
    try { $instances = TaskRuns } catch { exit 127 }
    if ($instances -gt 0) { $l = 1; $awaitingLogin = 0 }
    if ($action -eq 'stop' -and ($task.State.ToString() -eq 'Queued' -or $instances -gt 0)) { exit 127 }
}
[Console]::WriteLine("ACCT_PEER_PERSISTENT 1 $r $e $l $awaitingLogin")
"#;

fn systemd_exec_path(path: &str) -> String {
    // Escape unit specifiers and variable expansion in addition to quoted
    // argument syntax. The executable path itself was already validated.
    format!(
        "\"{}\"",
        path.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    )
}

fn persistent_command(
    request: &PersistentAgentRequest<'_>,
    action: PersistentAction,
    guard: &str,
) -> String {
    let target = &request.prepared.target;
    let os = &target.os;
    let bin = request.prepared.acct_path();
    let marker = persistent_marker(request);
    let name = format!("LoginFerry-Agent-{}", request.joined.device_id);
    let binding = binding_args(request.host, request.joined);
    if windows_shell(Some(os)) {
        let args = binding
            .iter()
            .map(|a| process::windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let check_args = binding
            .iter()
            .map(|a| process::powershell_single_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        let check = if matches!(action, PersistentAction::Start) {
            format!("& $bin agent check-binding {check_args} > $null 2> $null\nif ($LASTEXITCODE -ne 0) {{ exit 126 }}")
        } else {
            String::new()
        };
        let script = format!(
            "{guard}\n$taskName = {}\n$agentArgs = {}\n$marker = {}\n$action = {}\n{check}\n{WINDOWS_PERSISTENT}",
            process::powershell_single_quote(&name),
            process::powershell_single_quote(&format!("agent run {args}")),
            process::powershell_single_quote(&marker),
            process::powershell_single_quote(action.text())
        );
        encoded_windows(&script, os)
    } else {
        let service = format!("{name}.service");
        let unit_args = binding
            .iter()
            .map(|a| systemd_exec_path(a))
            .collect::<Vec<_>>()
            .join(" ");
        let check_args = binding
            .iter()
            .map(|a| process::shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        let check = if matches!(action, PersistentAction::Start) {
            format!(
                "{} agent check-binding {check_args} >/dev/null 2>&1 || exit 126",
                process::shell_quote(bin)
            )
        } else {
            String::new()
        };
        let content = format!("# {marker}\n[Unit]\nDescription=LoginFerry Peer Agent {}\n[Service]\nType=simple\nExecStart={} agent run {unit_args}\nRestart=on-failure\nRestartSec=5s\n[Install]\nWantedBy=default.target\n", request.joined.device_id, systemd_exec_path(bin));
        let expected_argv = format!("{bin} agent run {}", binding.join(" "));
        let script = format!(
            "{guard}\n{check}\nunit={}\ncontent={}\naction={}\nexpected_argv={}\nexpected_bin={}\n{POSIX_PERSISTENT}",
            process::shell_quote(&service), process::shell_quote(&content), process::shell_quote(action.text()), process::shell_quote(&expected_argv), process::shell_quote(bin)
        );
        process::posix_remote_script(&script)
    }
}

fn parse_persistent(
    output: &ExecOutput,
    backend: PersistentBackend,
    stage: BootstrapStage,
) -> Result<PersistentStatus, BootstrapFailure> {
    let invalid = || {
        failure(
            stage,
            BootstrapFailureKind::InvalidResponse,
            "Could not confirm the dedicated Agent startup state",
        )
    };
    if output.exit_code == Some(125) {
        return Err(failure(
            stage,
            BootstrapFailureKind::TargetChanged,
            "The checked SSH scope or executable changed",
        ));
    }
    if output.exit_code == Some(126) {
        return Err(failure(
            stage,
            BootstrapFailureKind::PersistentConflict,
            "The existing task or unit does not match this Agent; no override was attempted",
        ));
    }
    if !output.success() || output.stdout.len() > MAX_REPLY_BYTES {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid())?;
    let mut lines = text
        .lines()
        .filter(|l| l.starts_with("ACCT_PEER_PERSISTENT"));
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    if lines.next().is_some() || fields.len() != 6 || fields[0] != "ACCT_PEER_PERSISTENT" {
        return Err(invalid());
    }
    let bit = |i| match fields[i] {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid()),
    };
    let status = PersistentStatus {
        backend,
        available: bit(1)?,
        registered: bit(2)?,
        enabled: bit(3)?,
        running: bit(4)?,
        awaiting_login: bit(5)?,
    };
    if (!status.available && status.registered)
        || (!status.registered && (status.enabled || status.running || status.awaiting_login))
        || (status.awaiting_login
            && (!status.enabled
                || status.running
                || backend != PersistentBackend::WindowsInteractiveTask))
    {
        return Err(invalid());
    }
    Ok(status)
}

fn persistence<T: Transport + ?Sized>(
    transport: &T,
    request: &PersistentAgentRequest<'_>,
    action: PersistentAction,
) -> Result<PersistentStatus, BootstrapFailure> {
    let stage = action.stage();
    if !persistent_binding(request) {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "The selected Agent enrollment does not match the Host",
        ));
    }
    verify_preflight(transport, &request.prepared.target, stage)?;
    let backend = if windows_shell(Some(&request.prepared.target.os)) {
        PersistentBackend::WindowsInteractiveTask
    } else {
        PersistentBackend::SystemdUser
    };
    let command = request
        .prepared
        .target
        .staged_command(|guard| persistent_command(request, action, guard))
        .map_err(|e| transport_failure(stage, e))?;
    let output = transport
        .exec_peer_with_stdin(
            &request.prepared.target.node.target,
            &command,
            &[],
            COMMAND_TIMEOUT,
        )
        .map_err(|e| transport_failure(stage, e))?;
    parse_persistent(&output, backend, stage)
}

pub fn persistent_status<T: Transport + ?Sized>(
    transport: &T,
    request: &PersistentAgentRequest<'_>,
) -> Result<PersistentStatus, BootstrapFailure> {
    persistence(transport, request, PersistentAction::Status)
}

/// Stop and disable ONLY the matching product-owned user task or service. Nothing
/// is unregistered; enrollment, provider authorization and other plans are untouched.
pub fn stop_persistent<T: Transport + ?Sized>(
    transport: &T,
    request: &PersistentAgentRequest<'_>,
) -> Result<PersistentStatus, BootstrapFailure> {
    let status = persistence(transport, request, PersistentAction::Stop)?;
    if !status.available || status.registered && (status.enabled || status.running) {
        return Err(failure(
            BootstrapStage::PersistentStop,
            BootstrapFailureKind::PersistentUnconfirmed,
            "The dedicated Agent startup has not confirmed that it stopped and was disabled",
        ));
    }
    Ok(status)
}

pub fn persistent_status_reopened<T: Transport + ?Sized>(
    transport: &T,
    target: &ReopenedPersistentTarget,
    host: &BootstrapHost,
    joined: &JoinReceipt,
) -> Result<PersistentStatus, BootstrapFailure> {
    persistent_status(
        transport,
        &PersistentAgentRequest {
            prepared: &target.prepared,
            host,
            joined,
        },
    )
}

pub fn stop_persistent_reopened<T: Transport + ?Sized>(
    transport: &T,
    target: &ReopenedPersistentTarget,
    host: &BootstrapHost,
    joined: &JoinReceipt,
) -> Result<PersistentStatus, BootstrapFailure> {
    stop_persistent(
        transport,
        &PersistentAgentRequest {
            prepared: &target.prepared,
            host,
            joined,
        },
    )
}

fn host_observation(
    request: &PersistentAgentRequest<'_>,
    overview: HostOverview,
) -> Option<(u64, Option<u64>, bool)> {
    if !overview.running
        || overview.host_id != request.host.host_id
        || overview.endpoint != request.host.endpoint
    {
        return None;
    }
    let mut peers = overview
        .devices
        .iter()
        .filter(|d| d.id == request.joined.device_id);
    let peer = peers.next()?;
    if peers.next().is_some()
        || peer.revoked
        || peer.client_fingerprint != request.joined.client_fingerprint
    {
        return None;
    }
    Some((peer.revision, peer.last_seen, peer.online))
}

/// Explicit startup approval only. The Host must independently confirm two fresh,
/// strictly increasing heartbeats *after* the task/unit starts. Otherwise report
/// registration/running state without pretending a persistent connection was proven.
pub fn start_persistent<T, V>(
    transport: &T,
    request: &PersistentAgentRequest<'_>,
    host_overview: V,
) -> Result<PersistentStartReceipt, BootstrapFailure>
where
    T: Transport + ?Sized,
    V: FnMut() -> Option<HostOverview>,
{
    start_with(
        transport,
        request,
        host_overview,
        65,
        std::time::Duration::from_secs(1),
    )
}

fn start_with<T, V>(
    transport: &T,
    request: &PersistentAgentRequest<'_>,
    mut host_overview: V,
    polls: usize,
    interval: std::time::Duration,
) -> Result<PersistentStartReceipt, BootstrapFailure>
where
    T: Transport + ?Sized,
    V: FnMut() -> Option<HostOverview>,
{
    let stage = BootstrapStage::PersistentStart;
    if !persistent_binding(request) {
        return Err(failure(
            stage,
            BootstrapFailureKind::InvalidPreflight,
            "The selected Agent enrollment does not match the Host",
        ));
    }
    let (mut revision, mut seen, _) = host_overview()
        .and_then(|o| host_observation(request, o))
        .ok_or_else(|| {
            failure(
                stage,
                BootstrapFailureKind::PersistentUnconfirmed,
                "The Host could not confirm this Agent's enrollment; startup was not changed",
            )
        })?;
    let status = persistence(transport, request, PersistentAction::Start)?;
    let mut receipt = PersistentStartReceipt {
        status,
        persistent_confirmed: false,
        heartbeat_revision: None,
        failure: None,
    };
    if !receipt.status.available || !receipt.status.registered || !receipt.status.enabled {
        receipt.failure = Some(failure(
            stage,
            BootstrapFailureKind::PersistentUnavailable,
            "User-level startup was not confirmed; the Agent remains paired",
        ));
        return Ok(receipt);
    }
    if receipt.status.awaiting_login {
        receipt.failure = Some(failure(stage, BootstrapFailureKind::PersistentUnconfirmed,
            "The Agent is registered for user login; a running interactive session was not confirmed"));
        return Ok(receipt);
    }
    // Establish a second baseline after the SSH start command completes; a
    // heartbeat during registration cannot count as a post-start observation.
    let mut have_post_start_baseline = false;
    if let Some((after_revision, after_seen, _)) =
        host_overview().and_then(|o| host_observation(request, o))
    {
        revision = revision.max(after_revision);
        seen = seen.max(after_seen);
        have_post_start_baseline = true;
    }
    let mut observed = 0;
    for _ in 0..polls {
        std::thread::sleep(interval);
        let Some((next, last_seen, online)) =
            host_overview().and_then(|o| host_observation(request, o))
        else {
            continue;
        };
        if !have_post_start_baseline {
            revision = revision.max(next);
            seen = seen.max(last_seen);
            have_post_start_baseline = true;
            continue;
        }
        if online
            && next > revision
            && last_seen.is_some_and(|last| seen.is_none_or(|old| last > old))
        {
            observed += 1;
            revision = next;
            seen = last_seen;
            if observed >= 2 {
                break;
            }
        }
    }
    // Read back the actual owned startup state, not a stale initial status.
    match persistent_status(transport, request) {
        Ok(latest) => receipt.status = latest,
        Err(err) => {
            receipt.failure = Some(err);
            return Ok(receipt);
        }
    }
    if observed >= 2
        && receipt.status.running
        && receipt.status.enabled
        && receipt.status.registered
    {
        receipt.persistent_confirmed = true;
        receipt.heartbeat_revision = Some(revision);
    } else {
        receipt.failure = Some(failure(stage, BootstrapFailureKind::PersistentUnconfirmed,
            "The Host has not confirmed two fresh Agent heartbeats while its dedicated startup is running"));
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{output, request_args, MockTransport};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BIN: &str = "/home/fixture/.local/bin/acct";
    fn hex(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }
    fn node() -> ManagedNode {
        let mut n = ManagedNode::new(
            "fixture",
            "Fixture",
            NodeTarget::Ssh {
                host: "fixture".into(),
                user: Some("fixture".into()),
            },
        );
        n.os_hint = Some("linux".into());
        n.acct_bin = Some(BIN.into());
        n
    }
    fn probe_answer(index: usize, bin: &str, fingerprint: &str) -> ExecOutput {
        if index.is_multiple_of(2) {
            output(0, &format!("ACCT_PROBE os=linux\nACCT_PROBE arch=x86_64\nACCT_PROBE acctPath={bin}\nACCT_PROBE harnesses=codex\n"))
        } else {
            output(
                0,
                &format!(
                    "ACCT_PEER_PREFLIGHT {fingerprint} {} {} {}\n",
                    STANDARD.encode(BIN),
                    hex('b'),
                    hex('b')
                ),
            )
        }
    }
    fn mock(
        exec: impl Fn(&NodeTarget, &ExecRequest) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
        stdin: impl Fn(&NodeTarget, &str, &[u8]) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> MockTransport {
        let index = AtomicUsize::new(0);
        MockTransport::new(exec)
            .with_script_handler(move |_, _| {
                Ok(probe_answer(
                    index.fetch_add(1, Ordering::SeqCst),
                    BIN,
                    &hex('a'),
                ))
            })
            .with_stdin_script_handler(stdin)
    }
    fn agent_reply(data: serde_json::Value) -> ExecOutput {
        output(0, &json!({"schema_version":1,"ok":true,"command":"agent","host":{"hostname":"fixture","os":"linux","arch":"x86_64"},"generated_at":"2026-12-28","data":data,"warnings":[],"error":null}).to_string())
    }
    fn version(_: &NodeTarget, req: &ExecRequest) -> Result<ExecOutput, TransportError> {
        assert_eq!(request_args(req), ["--version"]);
        Ok(output(0, "acct 0.4.0\n"))
    }
    fn host() -> BootstrapHost {
        BootstrapHost {
            host_id: hex('c'),
            endpoint: "127.0.0.1:32123".parse().unwrap(),
            fingerprint: hex('d'),
        }
    }
    fn invitation(prepared: &PreparedBootstrap, host: &BootstrapHost) -> Vec<u8> {
        let expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        serde_json::to_vec(&Invitation {
            version: 1,
            host_id: host.host_id.clone(),
            endpoint: host.endpoint,
            host_ca_der: "fixture".into(),
            host_fingerprint: host.fingerprint.clone(),
            device_id: prepared.device_id.clone(),
            expires_at,
            secret: hex('e'),
        })
        .unwrap()
    }

    fn receipt_fixture() -> PublicEnrollmentReceipt {
        let host = host();
        PublicEnrollmentReceipt {
            binding: AgentBinding {
                device_id: hex('a'),
                host_id: host.host_id,
                endpoint: host.endpoint,
                host_fingerprint: host.fingerprint,
                client_fingerprint: hex('b'),
            },
            generation: hex('e'),
            host_ca_der: "synthetic-public-ca".into(),
            client_cert_der: "synthetic-public-client".into(),
            host_server_cert_der: "synthetic-server".into(),
            exported_at: 1,
            signature: "synthetic-proof".into(),
        }
    }
    fn pending_fixture() -> ScopedAgentEnrollmentInspection {
        let r = receipt_fixture();
        ScopedAgentEnrollmentInspection {
            scope_id: hex('f'),
            inspection: AgentEnrollmentInspection::Joining {
                pending: acct_peer::PendingEnrollment {
                    device_id: r.binding.device_id,
                    host: acct_peer::HostBinding {
                        host_id: r.binding.host_id,
                        endpoint: r.binding.endpoint,
                        host_fingerprint: r.binding.host_fingerprint,
                    },
                    generation: r.generation,
                },
            },
        }
    }
    fn strong_fixture(data: impl Serialize, principal: char) -> ExecOutput {
        output(0,&json!({"schema_version":1,"ok":true,"command":"agent","host":{"hostname":"fixture","os":"linux","arch":"x86_64","evidence":{"acct_version":"0.4.0","instance_context":hex('a'),"principal_context":hex(principal)}},"generated_at":"2026-12-28T01:05:00Z","data":data,"warnings":[],"error":null}).to_string())
    }

    fn abandonment_fixture() -> AbandonmentReceipt {
        let AgentEnrollmentInspection::Joining { pending } = pending_fixture().inspection else {
            unreachable!()
        };
        AbandonmentReceipt {
            claims: acct_peer::AbandonmentClaims {
                pending,
                disposition: AbandonmentDisposition::Cancelled,
                issued_at: 1,
                expires_at: 2,
            },
            host_ca_der: "synthetic-ca".into(),
            host_server_cert_der: "synthetic-server".into(),
            signature: "synthetic-signature".into(),
        }
    }
    fn rotation_fixture(proof: &AbandonmentReceipt) -> PeerIdentityRotationReceipt {
        PeerIdentityRotationReceipt {
            original_pending: proof.claims.pending.clone(),
            new_device_id: hex('9'),
            disposition: proof.claims.disposition.clone(),
            proof_id: proof.proof_id().unwrap(),
            rotated_at: 1,
        }
    }
    /// D2 cases inspect the actual generated POSIX fixture command, not the
    /// octal printf envelope. No script is executed. Refuse any other wrapper,
    /// malformed encoding, or command not guarded by the peer-ready handshake.
    fn d2_mock(
        handler: impl Fn(&NodeTarget, &str, &[u8]) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> MockTransport {
        mock(version, move |node, wire, input| {
            let octal = wire
                .strip_prefix(r#"exec /bin/sh -c "$(printf '"#)
                .and_then(|s| s.strip_suffix(r#"')""#))
                .expect("expected the POSIX transport's octal printf envelope");
            let (chunks, remainder) = octal.as_bytes().as_chunks::<4>();
            assert!(remainder.is_empty());
            let text: Vec<u8> = chunks
                .iter()
                .map(|part| {
                    assert_eq!(part[0], b'\\');
                    assert!(part[1..].iter().all(|ch| matches!(ch, b'0'..=b'7')));
                    u8::from_str_radix(std::str::from_utf8(&part[1..]).unwrap(), 8).unwrap()
                })
                .collect();
            let source = std::str::from_utf8(&text).unwrap();
            assert_eq!(wire, process::posix_remote_script(source));
            assert!(source.contains("ACCT_PEER_READY "));
            assert!(source.contains("[ \"$peer_ack\" = "));
            assert!(source.lines().last().unwrap().starts_with(&format!(
                "exec {} '--json' 'agent' ",
                process::shell_quote(BIN)
            )));
            handler(node, source, input)
        })
    }

    #[test]
    fn d2_remote_clock_reason_requires_the_reviewed_principal_and_typed_error() {
        let good = strong_fixture(pending_fixture(), 'a');
        let env: Envelope<serde_json::Value> = serde_json::from_slice(&good.stdout).unwrap();
        for (reason, kind) in [
            ("not_yet_valid", BootstrapFailureKind::ReceiptNotYetValid),
            ("expired", BootstrapFailureKind::ReceiptExpired),
        ] {
            let mut body = serde_json::to_value(&env).unwrap();
            body["ok"] = json!(false);
            body["data"] = json!(null);
            body["error"] = json!({"code":acct_protocol::error_codes::PREFLIGHT_BLOCKED,"message":"never display raw remote text","details":{"peer_receipt_time":reason}});
            assert_eq!(
                remote_time_failure(&output(3, &body.to_string()), &env.host)
                    .unwrap()
                    .kind,
                kind
            );
            body["host"]["evidence"]["principal_context"] = json!(hex('b'));
            assert!(remote_time_failure(&output(3, &body.to_string()), &env.host).is_none());
        }
    }

    #[test]
    fn d2_signed_rotation_never_dispatches_invalid_stale_or_wrong_original_target() {
        let t = d2_mock(|_, script, bytes| {
            assert!(bytes.is_empty());
            assert!(script.contains("inspection"));
            Ok(strong_fixture(pending_fixture(), 'a'))
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        let reviewed = inspect_agent_bound(&t, &p, None).unwrap();
        let proof = abandonment_fixture();
        // Actual public entry rejects invalid signature and stale lifetime before dispatch.
        assert!(rotate_agent_enrollment_bound(&t, &p, &reviewed, &proof).is_err());
        for changed in 0..2 {
            let mut invalid = proof.clone();
            if changed == 0 {
                invalid.claims.pending.generation = hex('0')
            } else {
                invalid.claims.pending.host.host_fingerprint = hex('0')
            }
            assert!(rotate_validated_agent_enrollment(&t, &p, &reviewed, &invalid).is_err());
        }
        assert_eq!(t.stdin_scripts().len(), 1);
    }

    #[test]
    fn d2_signed_rotation_scope_drift_or_missing_receipt_never_repeats_mutation() {
        for case in 0..4 {
            let reads = AtomicUsize::new(0);
            let t = d2_mock(move |_, script, input| {
                if input.is_empty() {
                    assert!(script.contains("inspection"));
                    let n = reads.fetch_add(1, Ordering::SeqCst);
                    let mut d = pending_fixture();
                    if case == 0 && n > 0 {
                        d.scope_id = hex('0')
                    }
                    return Ok(strong_fixture(d, 'a'));
                }
                assert!(
                    script.contains("rotate-exact")
                        && script.contains("--expect-scope")
                        && script.contains("--expect-generation")
                );
                assert!(
                    !script.contains("--ready-cancelled")
                        && !script.contains("synthetic-signature")
                );
                let received: AbandonmentReceipt = serde_json::from_slice(input).unwrap();
                assert!(received == abandonment_fixture());
                if case == 1 {
                    return Err(TransportError::Timeout(45));
                }
                let mut lineage = rotation_fixture(&received);
                if case == 2 {
                    lineage.proof_id = hex('0')
                }
                Ok(strong_fixture(
                    ScopedAgentEnrollmentInspection {
                        scope_id: hex('f'),
                        inspection: AgentEnrollmentInspection::Ready {
                            device_id: lineage.new_device_id.clone(),
                            rotation: Some(lineage),
                        },
                    },
                    'a',
                ))
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            let reviewed = inspect_agent_bound(&t, &p, None).unwrap();
            let result =
                rotate_validated_agent_enrollment(&t, &p, &reviewed, &abandonment_fixture());
            assert_eq!(result.is_ok(), case == 3);
            assert_eq!(t.stdin_scripts().len(), if case == 0 { 2 } else { 3 });
        }
        // Historical correlation is intentionally independent of current expiry.
        let proof = abandonment_fixture();
        let mut lineage = rotation_fixture(&proof);
        assert!(rotation_matches(&lineage, &proof));
        lineage.proof_id = hex('0');
        assert!(!rotation_matches(&lineage, &proof));
    }

    #[test]
    fn d2_still_ready_old_id_requires_cancelled_proof_and_explicit_ready_mode() {
        let t = d2_mock(|_, script, input| {
            if input.is_empty() {
                assert!(script.contains("inspection"));
                return Ok(strong_fixture(
                    ScopedAgentEnrollmentInspection {
                        scope_id: hex('f'),
                        inspection: AgentEnrollmentInspection::Ready {
                            device_id: hex('a'),
                            rotation: None,
                        },
                    },
                    'a',
                ));
            }
            assert!(script.contains("rotate-exact") && script.contains("--ready-cancelled"));
            let received: AbandonmentReceipt = serde_json::from_slice(input).unwrap();
            let lineage = rotation_fixture(&received);
            Ok(strong_fixture(
                ScopedAgentEnrollmentInspection {
                    scope_id: hex('f'),
                    inspection: AgentEnrollmentInspection::Ready {
                        device_id: lineage.new_device_id.clone(),
                        rotation: Some(lineage),
                    },
                },
                'a',
            ))
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        let reviewed = inspect_agent_bound(&t, &p, None).unwrap();
        let mut wrong = abandonment_fixture();
        wrong.claims.disposition = AbandonmentDisposition::Revoked {
            client_fingerprint: hex('a'),
            legacy_generation: false,
        };
        assert!(rotate_validated_agent_enrollment(&t, &p, &reviewed, &wrong).is_err());
        assert_eq!(t.stdin_scripts().len(), 1);
        assert!(
            rotate_validated_agent_enrollment(&t, &p, &reviewed, &abandonment_fixture()).is_ok()
        );
        assert_eq!(t.stdin_scripts().len(), 3);
    }

    #[test]
    fn d2_init_exact_never_initializes_another_resolved_store_or_falls_back() {
        for case in 0..3 {
            let calls = AtomicUsize::new(0);
            let t = d2_mock(move |_, script, input| {
                assert!(input.is_empty());
                if script.contains("inspection") {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n > 0 && case == 1 {
                        return Ok(output(2, ""));
                    }
                    return Ok(strong_fixture(
                        ScopedAgentEnrollmentInspection {
                            scope_id: if n > 0 && case == 0 {
                                hex('0')
                            } else {
                                hex('f')
                            },
                            inspection: AgentEnrollmentInspection::Uninitialized,
                        },
                        'a',
                    ));
                }
                assert_eq!(case, 2);
                assert!(script.contains("init-exact") && script.contains("--expect-scope"));
                Ok(strong_fixture(
                    ScopedAgentEnrollmentInspection {
                        scope_id: hex('f'),
                        inspection: AgentEnrollmentInspection::Ready {
                            device_id: hex('e'),
                            rotation: None,
                        },
                    },
                    'a',
                ))
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            let target =
                prepare_enrollment_target(&t, &p, BootstrapInstall::UseExisting, |_| {}).unwrap();
            assert!(t.stdin_scripts().is_empty());
            assert_eq!(
                p.enrollment_route_binding(),
                target.preflight().enrollment_route_binding()
            );
            assert_eq!(
                p.enrollment_executable_binding(),
                target.preflight().enrollment_executable_binding()
            );
            let review = inspect_agent_bound(&t, target.preflight(), None).unwrap();
            let result = initialize_agent_exact(&t, &target, &review, |_| {});
            assert_eq!(result.is_ok(), case == 2);
            assert_eq!(t.stdin_scripts().len(), if case == 2 { 3 } else { 2 });
        }
    }

    #[test]
    fn d2_exact_join_checks_same_route_and_store_before_single_invitation_forward() {
        for drift in [true, false] {
            let reads = AtomicUsize::new(0);
            let t = d2_mock(move |_, script, input| {
                if script.contains("inspection") {
                    assert!(input.is_empty());
                    let n = reads.fetch_add(1, Ordering::SeqCst);
                    return Ok(strong_fixture(
                        ScopedAgentEnrollmentInspection {
                            scope_id: if drift && n > 0 { hex('0') } else { hex('f') },
                            inspection: AgentEnrollmentInspection::Ready {
                                device_id: hex('a'),
                                rotation: None,
                            },
                        },
                        'a',
                    ));
                }
                assert!(!drift);
                assert!(
                    script.contains("join-exact")
                        && script.contains("--expect-device-id")
                        && script.contains("--expect-scope")
                );
                let parsed: Invitation = serde_json::from_slice(input).unwrap();
                assert_eq!(parsed.device_id, hex('a'));
                // Lost outcome is deliberately uncertain. No new join, no
                // automatic retry, and no heartbeat from an unconfirmed join.
                Err(TransportError::Timeout(45))
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            let target =
                prepare_enrollment_target(&t, &p, BootstrapInstall::UseExisting, |_| {}).unwrap();
            let review = inspect_agent_bound(&t, target.preflight(), None).unwrap();
            let prepared = PreparedBootstrap {
                target: target.preflight().clone(),
                acct_version: "acct 0.4.0".into(),
                installed: false,
                archive_sha256: None,
                device_id: hex('a'),
            };
            let host = host();
            let bytes = invitation(&prepared, &host);
            let result = join_bootstrap_exact(
                &t,
                BootstrapRequest {
                    prepared: &prepared,
                    host: &host,
                    invitation: &bytes,
                },
                &review,
                |_| panic!("no heartbeat"),
                |_| {},
            );
            assert!(result.is_err());
            assert_eq!(t.stdin_scripts().len(), if drift { 2 } else { 3 });
        }
    }

    #[test]
    fn d2_inspection_rejects_legacy_bad_scope_and_weak_host_without_writes() {
        for case in 0..3 {
            let t = d2_mock(move |_, script, input| {
                assert!(input.is_empty());
                assert!(script.contains("inspection"));
                Ok(match case {
                    0 => output(2, ""),
                    1 => agent_reply(serde_json::to_value(pending_fixture()).unwrap()),
                    _ => strong_fixture(pending_fixture(), 'a'),
                })
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            assert!(inspect_agent_bound(&t, &p, Some(&hex('0'))).is_err());
            assert_eq!(t.stdin_scripts().len(), 1);
        }
    }

    #[test]
    fn d2_resume_requires_reviewed_host_scope_and_generation_then_sends_once_no_heartbeat() {
        let t = d2_mock(|_, script, input| {
            if input.is_empty() {
                assert!(script.contains("inspection"));
                return Ok(strong_fixture(pending_fixture(), 'a'));
            }
            assert!(script.contains("enrollment-resume"));
            assert!(script.contains("--expect-scope"));
            let received: PublicEnrollmentReceipt = serde_json::from_slice(input).unwrap();
            let fixture = receipt_fixture();
            assert!(received == fixture);
            assert!(!script.contains("synthetic-public-client"));
            Ok(strong_fixture(
                json!({"scope_id":hex('f'),"binding":fixture.binding,"generation":fixture.generation}),
                'a',
            ))
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        let review = inspect_agent_bound(&t, &p, None).unwrap();
        let mut r = receipt_fixture();
        r.generation = hex('0');
        assert!(resume_validated_agent_enrollment(&t, &p, &review, &r).is_err());
        // The production wrapper rejects invalid certificate proof before dispatch.
        assert!(resume_agent_enrollment_bound(&t, &p, &review, &receipt_fixture()).is_err());
        assert_eq!(t.stdin_scripts().len(), 1);
        let confirmed =
            resume_validated_agent_enrollment(&t, &p, &review, &receipt_fixture()).unwrap();
        assert_eq!(confirmed.scope_id, hex('f'));
        assert_eq!(confirmed.binding, receipt_fixture().binding);
        assert_eq!(confirmed.generation, hex('e'));
        assert_eq!(t.stdin_scripts().len(), 3); // inspect, re-inspect, resume only
    }

    #[test]
    fn d2_heartbeat_only_after_explicit_joined_review_and_host_acceptance() {
        for accept in [true, false] {
            let t = d2_mock(|_, script, input| {
                assert!(input.is_empty());
                let fixture = receipt_fixture();
                if script.contains("inspection") {
                    return Ok(strong_fixture(
                        ScopedAgentEnrollmentInspection {
                            scope_id: hex('f'),
                            inspection: AgentEnrollmentInspection::Joined {
                                binding: fixture.binding,
                                generation: Some(fixture.generation),
                                host_verification_pending: false,
                            },
                        },
                        'a',
                    ));
                }
                assert!(script.contains("heartbeat-exact") && script.contains("--expect-scope"));
                for flag in BINDING_FLAGS {
                    assert!(script.contains(flag))
                }
                Ok(strong_fixture(
                    json!({"scope_id":hex('f'),"receipt":HeartbeatReceipt {
                        host_id: fixture.binding.host_id,
                        device_id: fixture.binding.device_id,
                        client_fingerprint: fixture.binding.client_fingerprint,
                        received_at: 1,
                        revision: 2,
                    }}),
                    'a',
                ))
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            let reviewed = inspect_agent_bound(&t, &p, None).unwrap();
            assert_eq!(t.stdin_scripts().len(), 1);
            let result = heartbeat_agent_enrollment_bound(&t, &p, &reviewed, |_| accept);
            assert_eq!(result.is_ok(), accept);
            assert_eq!(t.stdin_scripts().len(), 3);
        }
    }

    #[test]
    fn d2_resume_drift_and_uncertain_reply_do_not_fallback_or_retry() {
        for case in 0..6 {
            let reads = AtomicUsize::new(0);
            let writes = std::sync::Arc::new(AtomicUsize::new(0));
            let counted = writes.clone();
            let t = d2_mock(move |_, script, input| {
                if input.is_empty() {
                    assert!(script.contains("inspection"));
                    let attempt = reads.fetch_add(1, Ordering::SeqCst);
                    let mut d = pending_fixture();
                    if attempt > 0 && case == 0 {
                        d.scope_id = hex('0')
                    }
                    if attempt > 0 && case == 1 {
                        if let AgentEnrollmentInspection::Joining { pending } = &mut d.inspection {
                            pending.generation = hex('0')
                        }
                    }
                    return Ok(strong_fixture(
                        d,
                        if attempt > 0 && case == 2 { '0' } else { 'a' },
                    ));
                }
                counted.fetch_add(1, Ordering::SeqCst);
                assert!(script.contains("enrollment-resume"));
                if case == 3 {
                    return Err(TransportError::Timeout(45));
                }
                let r = receipt_fixture();
                Ok(strong_fixture(
                    json!({"scope_id":if case==4 {hex('0')} else {hex('f')},"binding":r.binding,
                    "generation":if case==5 {hex('0')} else {r.generation}}),
                    'a',
                ))
            });
            let p = probe_bootstrap(&t, &node()).unwrap();
            let review = inspect_agent_bound(&t, &p, None).unwrap();
            assert!(
                resume_validated_agent_enrollment(&t, &p, &review, &receipt_fixture()).is_err()
            );
            assert_eq!(writes.load(Ordering::SeqCst), usize::from(case >= 3));
        }
    }

    #[test]
    fn older_cli_is_incompatible_not_an_install_fallback() {
        let t = mock(
            |_, req| {
                let a = request_args(req);
                if a == ["--version"] {
                    Ok(output(0, "acct 0.3.0\n"))
                } else {
                    assert_eq!(a, ["agent", "init", "--help"]);
                    Ok(ExecOutput {
                        exit_code: Some(2),
                        stdout: Vec::new(),
                        stderr: b"error: unrecognized subcommand 'agent'\n".to_vec(),
                    })
                }
            },
            |_, _, _| panic!("compatibility check must be read-only"),
        );
        let p = probe_bootstrap(&t, &node()).unwrap();
        assert!(!supports_peer(&t, &p).unwrap());
        assert!(t.stdin_scripts().is_empty());
        assert!(peer_help(&output(0, "not agent help"), "init", None).is_err());
        assert!(!peer_help(&output(0, "Usage: acct agent run\n"), "run", Some("--once")).unwrap());
        assert!(peer_help(&output(2, ""), "init", None).is_err());
    }

    #[test]
    fn valid_help_requires_exact_commands_and_capabilities() {
        let t = mock(
            |_, req| {
                let a = request_args(req);
                if a == ["--version"] {
                    return Ok(output(0, "acct 0.4.0\n"));
                }
                assert_eq!(a[0], "agent");
                assert_eq!(a[2], "--help");
                let opt = match a[1].as_str() {
                    "join" => "  --stdin\n",
                    "run" | "check-binding" => "  --once\n  --expect-device-id <ID>\n  --expect-host-id <ID>\n  --expect-endpoint <ADDR>\n  --expect-host-pin <PIN>\n  --expect-client-fingerprint <PIN>\n",
                    "init" | "identity" | "binding" => "",
                    _ => panic!("unknown subcommand"),
                };
                Ok(output(
                    0,
                    &format!("Usage: acct agent {} [OPTIONS]\n{opt}", a[1]),
                ))
            },
            |_, _, _| panic!("cannot write"),
        );
        let p = probe_bootstrap(&t, &node()).unwrap();
        assert!(supports_peer(&t, &p).unwrap());
    }

    #[test]
    fn invite_only_travels_on_stdin_and_receipt_binds_host() {
        let stages = AtomicUsize::new(0);
        let t = mock(version, move |_, script, input| {
            let i = stages.fetch_add(1, Ordering::SeqCst);
            // POSIX command is octal encoded. Even the dummy secret must not be in its text.
            assert!(!script.contains(&hex('e')));
            if i == 0 {
                assert!(input.is_empty());
                Ok(agent_reply(json!({"device_id":hex('f')})))
            } else if i == 1 {
                let invite: Invitation = serde_json::from_slice(input).unwrap();
                assert_eq!(invite.device_id, hex('f'));
                Ok(agent_reply(
                    json!({"host_id":hex('c'),"device_id":hex('f'),"client_fingerprint":hex('9')}),
                ))
            } else {
                assert!(input.is_empty());
                Ok(agent_reply(
                    json!({"host_id":hex('c'),"device_id":hex('f'),"client_fingerprint":hex('9'),"received_at":100,"revision":1}),
                ))
            }
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        let prepared = prepare_with(
            &t,
            &p,
            BootstrapInstall::UseExisting,
            |_, _| panic!("no install"),
            |_| {},
        )
        .unwrap();
        let host = host();
        let bytes = invitation(&prepared, &host);
        let receipt = join_bootstrap(
            &t,
            BootstrapRequest {
                prepared: &prepared,
                host: &host,
                invitation: &bytes,
            },
            |h| h.device_id == hex('f') && h.revision == 1,
            |_| {},
        )
        .unwrap();
        assert!(receipt.online_verified_once);
        assert_eq!(receipt.agent_once_exit, Some(0));
        let scripts = t.stdin_scripts();
        assert_eq!(scripts.len(), 3);
        assert!(scripts[0].2.is_empty() && scripts[2].2.is_empty());
        assert_eq!(scripts[1].2, bytes);
    }

    #[test]
    fn invalid_invite_never_calls_join_and_unconfirmed_heartbeat_is_partial() {
        let stages = AtomicUsize::new(0);
        let t = mock(version, move |_, _, input| {
            let i = stages.fetch_add(1, Ordering::SeqCst);
            if i == 0 {
                Ok(agent_reply(json!({"device_id":hex('f')})))
            } else if i == 1 {
                assert!(!input.is_empty());
                Ok(agent_reply(
                    json!({"host_id":hex('c'),"device_id":hex('f'),"client_fingerprint":hex('9')}),
                ))
            } else {
                assert!(input.is_empty());
                Ok(agent_reply(
                    json!({"host_id":hex('c'),"device_id":hex('f'),"client_fingerprint":hex('9'),"received_at":100,"revision":1}),
                ))
            }
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        let prepared = prepare_with(
            &t,
            &p,
            BootstrapInstall::UseExisting,
            |_, _| panic!("no install"),
            |_| {},
        )
        .unwrap();
        let h = host();
        let mut wrong = h.clone();
        wrong.host_id = hex('a');
        let bytes = invitation(&prepared, &wrong);
        let err = join_bootstrap(
            &t,
            BootstrapRequest {
                prepared: &prepared,
                host: &h,
                invitation: &bytes,
            },
            |_| panic!("not joined"),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.kind, BootstrapFailureKind::InvalidInvitation);
        assert_eq!(t.stdin_scripts().len(), 1);
        let bytes = invitation(&prepared, &h);
        let receipt = join_bootstrap(
            &t,
            BootstrapRequest {
                prepared: &prepared,
                host: &h,
                invitation: &bytes,
            },
            |_| false,
            |_| {},
        )
        .unwrap();
        assert!(!receipt.online_verified_once);
        assert!(receipt.heartbeat_failure.is_some());
        assert_eq!(receipt.joined.device_id, prepared.device_id);
    }

    #[test]
    fn target_drift_and_explicit_paths_block_install_before_writes() {
        let index = AtomicUsize::new(0);
        let t = MockTransport::new(|_, _| panic!("no exec"))
            .with_script_handler(move |_, _| {
                let n = index.fetch_add(1, Ordering::SeqCst);
                Ok(probe_answer(n, BIN, &hex(if n < 2 { 'a' } else { 'c' })))
            })
            .with_stdin_script_handler(|_, _, _| panic!("no writes"));
        let p = probe_bootstrap(&t, &node()).unwrap();
        let e = prepare_with(
            &t,
            &p,
            BootstrapInstall::InstallDefault {
                repo: None,
                tag: None,
            },
            |_, _| panic!("must not install"),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(e.kind, BootstrapFailureKind::TargetChanged);
        let custom = "/opt/fixture/acct";
        let index = AtomicUsize::new(0);
        let t = MockTransport::new(|_, _| panic!("no exec")).with_script_handler(move |_, _| {
            Ok(probe_answer(
                index.fetch_add(1, Ordering::SeqCst),
                custom,
                &hex('a'),
            ))
        });
        let mut n = node();
        n.acct_bin = Some(custom.into());
        let p = probe_bootstrap(&t, &n).unwrap();
        let e = prepare_with(
            &t,
            &p,
            BootstrapInstall::InstallDefault {
                repo: None,
                tag: None,
            },
            |_, _| panic!("must not install"),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(e.kind, BootstrapFailureKind::ExplicitPathConflict);
    }

    #[test]
    fn response_error_never_echoes_stderr() {
        let secret = "SYNTHETIC_SECRET_SHOULD_NOT_APPEAR";
        let err = parse_reply::<AgentIdentity>(
            ExecOutput {
                exit_code: Some(1),
                stdout: secret.as_bytes().to_vec(),
                stderr: secret.as_bytes().to_vec(),
            },
            BootstrapStage::Join,
        )
        .unwrap_err();
        assert!(!format!("{err:?}").contains(secret));
    }

    #[cfg(windows)]
    #[test]
    fn scoped_install_session_checks_default_presence_digest_and_user_path_before_writing() {
        // Local disposable LOCALAPPDATA fixtures only. The scope script hashes
        // machine/user metadata without returning raw identifiers. No SSH or
        // actual installer/task/service is executed.
        let home = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            _ => return,
        };
        let run_ps = |encoded: &str, local: &std::path::Path| {
            let mut cmd = process::hidden_command("powershell.exe");
            cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded])
                .env("LOCALAPPDATA", local);
            cmd
        };
        let scan = scope_script("windows", arch, None, None);
        let report =
            process::run(run_ps(&process::powershell_encode(&scan), home.path()), 20).unwrap();
        let scope = parse_scope(&report, "windows", None).unwrap();
        assert!(scope.default_acct_sha256.is_none());
        let target = BootstrapPreflight {
            node: node(),
            os: "windows".into(),
            arch: arch.into(),
            scope,
            host_keys: vec!["fixture".into()],
        };
        let body = r#"$raw=[Console]::OpenStandardInput(); $memory=[IO.MemoryStream]::new(); $raw.CopyTo($memory)
$bytes=$memory.ToArray(); [IO.File]::WriteAllBytes((Join-Path $env:LOCALAPPDATA 'synthetic-upload'), $bytes)"#;
        let command = target.install_command(body).unwrap();
        let scoped_child = |local: &std::path::Path| {
            use std::os::windows::process::CommandExt;
            let mut cmd = process::hidden_command("cmd.exe");
            cmd.args(["/d", "/s", "/c"])
                .raw_arg(format!("\"{}\"", command.script()))
                .env("LOCALAPPDATA", local);
            cmd
        };
        let payload = b"\0fixture only\xff\r\n";
        assert!(process::run_after_ready(
            scoped_child(other.path()),
            command.ready(),
            &[],
            None,
            payload,
            20
        )
        .is_err());
        assert!(!other.path().join("synthetic-upload").exists());
        let default = home.path().join("AccountSwitcher/bin/acct.exe");
        std::fs::create_dir_all(default.parent().unwrap()).unwrap();
        std::fs::write(&default, b"newly appeared fixture").unwrap();
        assert!(process::run_after_ready(
            scoped_child(home.path()),
            command.ready(),
            &[],
            None,
            payload,
            20
        )
        .is_err());
        assert!(!home.path().join("synthetic-upload").exists());
        std::fs::remove_file(&default).unwrap();
        let result = process::run_after_ready(
            scoped_child(home.path()),
            command.ready(),
            &[],
            None,
            payload,
            20,
        )
        .unwrap();
        assert!(result.success());
        assert_eq!(
            std::fs::read(home.path().join("synthetic-upload")).unwrap(),
            payload
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_child_gets_exact_binary_stdin() {
        let ps = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let args = [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())",
        ];
        let command = windows_stdin_command(ps.to_str().unwrap(), &args, "windows", "");
        let payload = [0u8, 255, 128, 10, 13, 7, 65];
        let encoded = command.rsplit(' ').next().unwrap();
        let mut process = process::hidden_command(&ps);
        process.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]);
        let out = process::run_with_stdin(process, &payload, 20).unwrap();
        assert!(out.success(), "{:?}", out.exit_code);
        assert_eq!(out.stdout, payload);
    }
    fn persistent_fixture() -> (PreparedBootstrap, BootstrapHost, JoinReceipt) {
        let n = node();
        let prepared = PreparedBootstrap {
            target: BootstrapPreflight {
                node: n,
                os: "linux".into(),
                arch: "x86_64".into(),
                scope: DestinationScope {
                    fingerprint: hex('a'),
                    default_path: BIN.into(),
                    acct_path: Some(BIN.into()),
                    acct_sha256: Some(hex('b')),
                    default_acct_sha256: Some(hex('b')),
                },
                host_keys: vec![
                    "ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                ],
            },
            acct_version: "acct 0.4.0".into(),
            installed: true,
            archive_sha256: Some(hex('8')),
            device_id: hex('f'),
        };
        let host = host();
        let joined = JoinReceipt {
            host_id: host.host_id.clone(),
            device_id: prepared.device_id.clone(),
            client_fingerprint: hex('9'),
        };
        (prepared, host, joined)
    }
    fn overview(
        host: &BootstrapHost,
        joined: &JoinReceipt,
        revision: u64,
        last_seen: u64,
    ) -> HostOverview {
        HostOverview {
            host_id: host.host_id.clone(),
            name: "Fixture Host".into(),
            endpoint: host.endpoint,
            running: true,
            devices: vec![acct_peer::PeerDevice {
                id: joined.device_id.clone(),
                name: "Agent".into(),
                last_seen: Some(last_seen),
                online: true,
                snapshot: None,
                revoked: false,
                client_fingerprint: joined.client_fingerprint.clone(),
                revision,
            }],
        }
    }

    #[test]
    fn persistent_start_requires_two_new_host_heartbeats_and_owned_state() {
        let (p, h, j) = persistent_fixture();
        let request = PersistentAgentRequest {
            prepared: &p,
            host: &h,
            joined: &j,
        };
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, input| {
                assert!(input.is_empty());
                Ok(output(0, "ACCT_PEER_PERSISTENT 1 1 1 1 0\n"))
            },
        );
        let revision = AtomicUsize::new(1);
        let receipt = start_with(
            &t,
            &request,
            || {
                let r = revision.fetch_add(1, Ordering::SeqCst) as u64;
                Some(overview(&h, &j, r, r * 20))
            },
            3,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert!(receipt.persistent_confirmed);
        assert_eq!(receipt.heartbeat_revision, Some(4));
        assert_eq!(t.stdin_scripts().len(), 2); // start then owned status
    }

    #[test]
    fn repeated_heartbeat_or_wrong_host_does_not_confirm_start() {
        let (p, h, j) = persistent_fixture();
        let request = PersistentAgentRequest {
            prepared: &p,
            host: &h,
            joined: &j,
        };
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, _| Ok(output(0, "ACCT_PEER_PERSISTENT 1 1 1 1 0\n")),
        );
        let count = AtomicUsize::new(0);
        let receipt = start_with(
            &t,
            &request,
            || {
                let i = count.fetch_add(1, Ordering::SeqCst);
                Some(overview(
                    &h,
                    &j,
                    if i == 0 { 1 } else { 2 },
                    if i == 0 { 20 } else { 40 },
                ))
            },
            3,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert!(!receipt.persistent_confirmed);
        assert!(receipt.failure.is_some());
        let calls = t.stdin_scripts().len();
        let error = start_with(&t, &request, || None, 1, std::time::Duration::ZERO).unwrap_err();
        assert_eq!(error.kind, BootstrapFailureKind::PersistentUnconfirmed);
        assert_eq!(t.stdin_scripts().len(), calls);
    }

    #[test]
    fn unavailable_backend_and_awaiting_login_keep_pairing_without_online_claim() {
        let (p, h, j) = persistent_fixture();
        let request = PersistentAgentRequest {
            prepared: &p,
            host: &h,
            joined: &j,
        };
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, _| Ok(output(0, "ACCT_PEER_PERSISTENT 0 0 0 0 0\n")),
        );
        let receipt = start_with(
            &t,
            &request,
            || Some(overview(&h, &j, 1, 20)),
            1,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert!(
            !receipt.status.available && !receipt.persistent_confirmed && receipt.failure.is_some()
        );
        assert!(stop_persistent(&t, &request).is_err());
        assert!(
            parse_persistent(
                &output(0, "ACCT_PEER_PERSISTENT 1 1 1 0 1\n"),
                PersistentBackend::WindowsInteractiveTask,
                BootstrapStage::PersistentStart
            )
            .unwrap()
            .awaiting_login
        );
        assert!(parse_persistent(
            &output(0, "ACCT_PEER_PERSISTENT 1 1 1 0 1\n"),
            PersistentBackend::SystemdUser,
            BootstrapStage::PersistentStart
        )
        .is_err());
    }

    #[test]
    fn existing_and_reopened_agent_require_exact_identity_or_known_missing_state() {
        let t = mock(version, |_, _, input| {
            assert!(input.is_empty());
            Ok(agent_reply(json!({"device_id":hex('f')})))
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        assert_eq!(
            bind_existing_agent(&t, &p, &hex('f')).unwrap().device_id(),
            hex('f')
        );
        assert!(reopen_persistent_target(&t, &p, &hex('f')).is_ok());
        assert_eq!(
            reopen_persistent_target(&t, &p, &hex('a'))
                .unwrap_err()
                .kind,
            BootstrapFailureKind::TargetChanged
        );
        let t = mock(version, |_, _, input| {
            assert!(input.is_empty());
            Ok(output(2, &json!({"schema_version":1,"ok":false,"command":"agent","host":{"hostname":"fixture","os":"linux","arch":"x86_64"},"generated_at":"2026-12-28","data":null,"warnings":[],"error":{"code":"INVALID_CONFIG","message":"peer identity or key state is missing or invalid"}}).to_string()))
        });
        let p = probe_bootstrap(&t, &node()).unwrap();
        assert!(bind_existing_agent(&t, &p, &hex('f')).is_err());
        assert!(reopen_persistent_target(&t, &p, &hex('f')).is_ok());
        let t = mock(version, |_, _, _| Ok(output(2, "unknown error")));
        let p = probe_bootstrap(&t, &node()).unwrap();
        assert!(reopen_persistent_target(&t, &p, &hex('f')).is_err());
    }

    #[test]
    fn posix_persistent_refuses_loaded_missing_fragment_active_or_queued_unit_before_writes() {
        #[cfg(unix)]
        let sh = std::path::PathBuf::from("/bin/sh");
        #[cfg(windows)]
        let sh = {
            let Some(base) = std::env::var_os("ProgramFiles") else {
                return;
            };
            let path = std::path::PathBuf::from(base).join("Git/usr/bin/sh.exe");
            // Optional local Git shell; never WSL and never actual systemd.
            if !path.is_file() {
                return;
            }
            path
        };
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let home = temp.path().to_str().unwrap().to_owned();
        #[cfg(windows)]
        let home = {
            let path = temp.path().to_str().unwrap().replace('\\', "/");
            format!("/{}{}", path[..1].to_ascii_lowercase(), &path[2..])
        };
        for case in ["loaded-missing", "active-missing", "queued-missing"] {
            // Shell function substitutes every systemctl invocation. Any write
            // or unexpected command is a fixture failure, no systemd involved.
            let script = format!(
                r#"set -eu
HOME={}; XDG_CONFIG_HOME="$HOME/.config"
unit=LoginFerry-Agent-fixture.service; action=start; content=synthetic
fixture={}
id() {{ printf '1000\n'; }}
systemctl() {{
  case "$*" in
    '--user show -p Version --value') printf '255\n';;
    "--user show $unit -p LoadState --value") if [ "$fixture" = loaded-missing ]; then printf 'loaded\n'; else printf 'not-found\n'; fi;;
    "--user show $unit -p FragmentPath --value") printf '%s\n' "$XDG_CONFIG_HOME/systemd/user/$unit";;
    "--user show $unit -p ActiveState --value") if [ "$fixture" = active-missing ]; then printf 'active\n'; else printf 'inactive\n'; fi;;
    "--user list-jobs --no-legend --no-pager $unit") printf '123 fixture start waiting\n';;
    *) printf 'unexpected systemctl invocation\n' >&2; exit 91;;
  esac
}}
{POSIX_PERSISTENT}
"#,
                process::shell_quote(&home),
                process::shell_quote(case)
            );
            let mut command = process::hidden_command(&sh);
            command.args(["-c", &script]);
            let result = process::run(command, 20).unwrap();
            assert_eq!(
                result.exit_code,
                Some(126),
                "fixture {case}: {}",
                result.stderr_text()
            );
            assert!(!temp.path().join(".config").exists());
        }
        let unit_path = temp
            .path()
            .join(".config/systemd/user/LoginFerry-Agent-fixture.service");
        std::fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        std::fs::write(&unit_path, b"synthetic").unwrap();
        // The exact existing fixture is loaded and otherwise valid. Refuse
        // each stop-propagating relation before disable/stop can run.
        for relation in [
            "RequiredBy",
            "RequisiteOf",
            "BoundBy",
            "ConsistsOf",
            "PropagatesStopTo",
            "none",
        ] {
            let script = format!(
                r#"set -eu
HOME={}; XDG_CONFIG_HOME="$HOME/.config"
unit=LoginFerry-Agent-fixture.service; action=stop; content=synthetic
expected_bin=/home/fixture/acct; expected_argv='/home/fixture/acct agent run'; fixture={}
id() {{ printf '1000\n'; }}
stat() {{ printf '1000\n'; }}
cmp() {{ IFS= read -r _ || true; return 0; }}
systemctl() {{
  case "$*" in
    '--user show -p Version --value') printf '255\n';;
    "--user show $unit -p LoadState --value") printf 'loaded\n';;
    "--user show $unit -p FragmentPath --value") printf '%s\n' "$XDG_CONFIG_HOME/systemd/user/$unit";;
    "--user show $unit -p NeedDaemonReload --value"|"--user show $unit -p DynamicUser --value") printf 'no\n';;
    "--user show $unit -p Type --value") printf 'simple\n';;
    "--user show $unit -p ExecStart --value") printf '{{ path=%s ; argv[]=%s ; ignore_errors=no ; fixture }}\n' "$expected_bin" "$expected_argv";;
    "--user show $unit -p ActiveState --value") printf 'inactive\n';;
    "--user show $unit -p $fixture --value") printf 'other.service\n';;
    "--user show $unit -p "*" --value") ;;
    "--user disable --now $unit") if [ "$fixture" = none ]; then return 0; else exit 91; fi;;
    "--user is-enabled $unit") printf 'disabled\n';;
    *) printf 'unexpected systemctl invocation\n' >&2; exit 91;;
  esac
}}
{POSIX_PERSISTENT}
"#,
                process::shell_quote(&home),
                process::shell_quote(relation)
            );
            let mut command = process::hidden_command(&sh);
            command.args(["-c", &script]);
            let result = process::run(command, 20).unwrap();
            assert_eq!(
                result.exit_code,
                Some(if relation == "none" { 0 } else { 126 }),
                "fixture {relation}: {}",
                result.stderr_text()
            );
            if relation == "none" {
                assert_eq!(
                    result.stdout_text().trim(),
                    "ACCT_PEER_PERSISTENT 1 1 0 0 0"
                );
            }
            assert_eq!(std::fs::read(&unit_path).unwrap(), b"synthetic");
        }
    }

    #[test]
    fn stop_requires_the_owned_disabled_and_stopped_state() {
        let (p, h, j) = persistent_fixture();
        let request = PersistentAgentRequest {
            prepared: &p,
            host: &h,
            joined: &j,
        };
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, input| {
                assert!(input.is_empty());
                Ok(output(0, "ACCT_PEER_PERSISTENT 1 1 0 0 0\n"))
            },
        );
        let status = stop_persistent(&t, &request).unwrap();
        assert!(status.registered && !status.enabled && !status.running);
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, _| Ok(output(126, "")),
        );
        assert_eq!(
            stop_persistent(&t, &request).unwrap_err().kind,
            BootstrapFailureKind::PersistentConflict
        );
        let t = mock(
            |_, _| panic!("not generic exec"),
            |_, _, _| Ok(output(0, "ACCT_PEER_PERSISTENT 1 1 0 1 0\n")),
        );
        assert_eq!(
            stop_persistent(&t, &request).unwrap_err().kind,
            BootstrapFailureKind::PersistentUnconfirmed
        );
    }

    #[cfg(windows)]
    fn windows_source(command: &str) -> String {
        use std::io::Read;
        if let Some((_, data)) = command.split_once("FromBase64String('") {
            let (data, _) = data.split_once("')").unwrap();
            let bytes = STANDARD.decode(data).unwrap();
            let mut decoder = flate2::read::GzDecoder::new(bytes.as_slice());
            let mut source = String::new();
            decoder.read_to_string(&mut source).unwrap();
            source
        } else {
            let bytes = STANDARD
                .decode(command.rsplit(' ').next().unwrap())
                .unwrap();
            String::from_utf16(
                &bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        }
    }

    #[cfg(windows)]
    #[test]
    fn compact_windows_loader_runs_through_default_cmd_shell_with_exact_input() {
        use std::os::windows::process::CommandExt;
        let marker = "ACCT_PEER_READY compact-fixture";
        let payload = b"\0compact synthetic-only\xff\r\n";
        let script = format!(
            r#"# {}
[Console]::WriteLine('{}')
$raw=[Console]::OpenStandardInput()
foreach ($expected in [Text.Encoding]::ASCII.GetBytes('{}')) {{ if ($raw.ReadByte() -ne $expected) {{ exit 125 }} }}
$raw.CopyTo([Console]::OpenStandardOutput())
"#,
            "compact padding ".repeat(550),
            marker,
            marker
        );
        let command = encoded_windows(&script, "windows");
        assert!(command.contains("FromBase64String"));
        assert!(command.len() < 7800);
        assert_eq!(windows_source(&command), script);
        let mut cmd = process::hidden_command("cmd.exe");
        cmd.args(["/d", "/s", "/c"])
            .raw_arg(format!("\"{command}\""));
        let output = process::run_after_ready(cmd, marker, &[], None, payload, 25).unwrap();
        assert!(output.success());
        assert_eq!(output.stdout, payload);
    }

    #[cfg(windows)]
    #[test]
    fn windows_persistent_command_is_parseable_without_executing_it() {
        let (mut p, h, j) = persistent_fixture();
        p.target.os = "windows".into();
        p.target.node.os_hint = Some("windows".into());
        let path = r"C:\Users\Fixture\AppData\Local\AccountSwitcher\bin\acct.exe";
        p.target.scope.acct_path = Some(path.into());
        p.target.scope.default_path = path.into();
        p.target.node.acct_bin = Some(path.into());
        let request = PersistentAgentRequest {
            prepared: &p,
            host: &h,
            joined: &j,
        };
        let ps = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        for action in [
            PersistentAction::Start,
            PersistentAction::Stop,
            PersistentAction::Status,
        ] {
            let command = p
                .target
                .staged_command(|guard| persistent_command(&request, action, guard))
                .unwrap();
            let command = command.script();
            assert!(command.encode_utf16().count() < 7800);
            let text = windows_source(command);
            assert!(text.contains("LogonType Interactive -RunLevel Limited"));
            assert!(text.contains("Register-ScheduledTask -TaskName $taskName"));
            assert!(!text.contains("Register-ScheduledTask -Force"));
            assert!(text.contains("Description -ceq $marker"));
            assert!(text.contains("Disable-ScheduledTask"));
            assert!(text.contains("GetInstances(0).Count"));
            let mut parser = process::hidden_command(&ps);
            parser.args(["-NoProfile","-NonInteractive","-Command",
                "$s=[Console]::In.ReadToEnd(); $t=$null; $e=$null; [System.Management.Automation.Language.Parser]::ParseInput($s,[ref]$t,[ref]$e)|Out-Null; if($e.Count){exit 1}; exit 0"]);
            // The child only parses the generated script, never executes it.
            let result = process::run_with_stdin(parser, text.as_bytes(), 20).unwrap();
            assert!(
                result.success(),
                "PowerShell parser rejected generated script"
            );
        }
    }
}
