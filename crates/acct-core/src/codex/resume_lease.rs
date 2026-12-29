//! Durable private ownership of an explicitly submitted desktop follow-up.
//! No credential bytes or conversation content are written here. Old submitted
//! receipts remain permanent independently of the lease's lifecycle.
use super::service::Service;
use crate::{
    native_lock::{marker_version, object_fingerprint, NativeLockSet, NativeResource},
    paths::Paths,
    vault::{atomic_write, check_file, encode_json, read_bytes, OperationLock},
    CoreError,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use acct_protocol::DesktopResumeLeaseState as LeaseState;
pub use acct_protocol::{
    DesktopResumeLeaseFailure as Failure, DesktopResumeLeaseInspection as LeaseInspection,
    DesktopResumeLeasePhase as LeasePhase,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LeaseContext {
    machine: [u8; 32],
    principal: [u8; 32],
    boot: [u8; 32],
    namespace: Option<[u8; 32]>,
    uptime_ms: Option<u64>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextRelation {
    Same,
    PreviousBoot,
    #[cfg(windows)]
    UnconfirmedBoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessIdentity {
    pub pid: u32,
    pub generation: String,
    pub image: String,
    pub principal: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    pub version: u32,
    pub id: String,
    pub phase: LeasePhase,
    pub failure: Option<Failure>,
    pub created_at: u64,
    pub target: String,
    pub thread: String,
    pub turn: String,
    pub confirmation: String,
    pub home: [u8; 32],
    pub data: [u8; 32],
    pub cwd: [u8; 32],
    pub auth: [u8; 32],
    pub program: [u8; 32],
    #[serde(default)]
    pub grant_release_eligible: Option<bool>,
    pub context: LeaseContext,
    pub supervisor: Option<ProcessIdentity>,
    pub child: Option<ProcessIdentity>,
    pub confirmed: bool,
    #[serde(default)]
    pub prefix: Option<(u64, [u8; 32])>,
    #[serde(default)]
    pub journal_generation: Option<[u8; 32]>,
    #[serde(default)]
    pub grant_generation: Option<[u8; 32]>,
    #[serde(default)]
    pub fence_generation: Option<[u8; 32]>,
    #[serde(default)]
    pub auth_generation: Option<[u8; 32]>,
    #[serde(default)]
    pub rollout_object: Option<[u8; 32]>,
    #[serde(default)]
    pub observed_turn: Option<String>,
    #[serde(default)]
    pub native_succeeded: bool,
    #[serde(default)]
    pub tree_ended: bool,
    #[serde(default)]
    pub original_grant_released: Option<bool>,
}

pub(super) fn blocked() -> CoreError {
    CoreError::RecoveryRequired("A desktop follow-up may still be running. Inspect the original desktop resume lease; never resubmit the uncertain turn.".into())
}

pub(super) fn now() -> Result<u64, CoreError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| blocked())?
        .as_secs())
}
pub(super) fn random_id() -> Result<String, CoreError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| blocked())?;
    Ok(bytes.iter().map(|v| format!("{v:02x}")).collect())
}
fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn context() -> Result<LeaseContext, CoreError> {
    // Keep machine, effective principal, OS boot and PID namespace distinct.
    // Legacy host evidence intentionally mixes Linux boot with machine identity,
    // so cannot authorize same-machine previous-boot recovery.
    let mut machine = Sha256::new();
    machine.update(b"LoginFerry.resume-machine.v2\0");
    #[cfg(target_os = "linux")]
    {
        // An arbitrary regular-file bind/overlay is not positive kernel boot
        // evidence. Confirm the boot-id source resides on real procfs.
        let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
        let boot_path = c"/proc/sys/kernel/random/boot_id";
        // SAFETY: fixed nul-terminated path and writable statfs buffer.
        if unsafe { libc::statfs(boot_path.as_ptr(), info.as_mut_ptr()) } != 0
            || unsafe { info.assume_init() }.f_type != 0x9fa0
        {
            return Err(blocked());
        }
        let raw = fs::read("/etc/machine-id")?;
        let value = std::str::from_utf8(&raw).map_err(|_| blocked())?.trim();
        if value.len() != 32
            || !value.bytes().all(|b| b.is_ascii_hexdigit())
            || value.bytes().all(|b| b == b'0')
        {
            return Err(blocked());
        }
        machine.update(value.to_ascii_lowercase().as_bytes());
    }
    #[cfg(windows)]
    machine.update(crate::app::batch_switch::machine()?);
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(blocked());
    #[allow(unreachable_code)]
    {
        let machine: [u8; 32] = machine.finalize().into();
        let mut principal = Sha256::new();
        principal.update(b"LoginFerry.resume-principal.v2\0");
        principal.update(machine);
        principal.update(crate::app::batch_switch::principal()?);
        #[cfg(target_os = "linux")]
        let namespace = {
            use std::os::unix::fs::MetadataExt;
            let info = fs::metadata("/proc/self/ns/pid")?;
            let mut hash = Sha256::new();
            hash.update(b"LoginFerry.resume-pid-namespace.v2\0");
            hash.update(info.dev().to_be_bytes());
            hash.update(info.ino().to_be_bytes());
            Some(hash.finalize().into())
        };
        #[cfg(not(target_os = "linux"))]
        let namespace = None;
        #[cfg(windows)]
        let uptime_ms =
            Some(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() });
        #[cfg(not(windows))]
        let uptime_ms = None;
        Ok(LeaseContext {
            machine,
            principal: principal.finalize().into(),
            boot: crate::app::intent_context::boot_generation()?,
            namespace,
            uptime_ms,
        })
    }
}
fn relation(recorded: &LeaseContext, current: &LeaseContext) -> Result<ContextRelation, CoreError> {
    if recorded.machine != current.machine || recorded.principal != current.principal {
        return Err(blocked());
    }
    #[cfg(windows)]
    {
        let old = recorded.uptime_ms.ok_or_else(blocked)?;
        let now = current.uptime_ms.ok_or_else(blocked)?;
        if recorded.namespace != current.namespace {
            return Err(blocked());
        }
        // LastBootUpTime is an authoritative OS timestamp, but clock adjustment
        // alone is not proof the old process died. Only changed boot metadata
        // AND a demonstrated monotonic uptime reset authorize reboot-only review.
        if recorded.boot != current.boot && now < old {
            return Ok(ContextRelation::PreviousBoot);
        }
        if recorded.boot != current.boot || now < old {
            return Ok(ContextRelation::UnconfirmedBoot);
        }
        Ok(ContextRelation::Same)
    }
    #[cfg(not(windows))]
    {
        if recorded.uptime_ms.is_some() || current.uptime_ms.is_some() {
            return Err(blocked());
        }
        if recorded.boot != current.boot {
            return Ok(ContextRelation::PreviousBoot);
        }
        if recorded.namespace != current.namespace {
            return Err(blocked());
        }
        Ok(ContextRelation::Same)
    }
}

pub(super) fn path(service: &Service) -> Result<PathBuf, CoreError> {
    let key = NativeResource::directory(&service.home)?.key()?;
    Ok(service
        .data
        .join("desktop-resume")
        .join(format!("lease-{key}.json")))
}
fn secondary(service: &Service) -> Result<NativeResource, CoreError> {
    let home = NativeResource::directory(&service.home)?.key()?;
    let root = crate::native_lock::root_for(service.native_fixture_home()?)?;
    NativeResource::file(&root.join(format!("resume-home-{home}")))
}
pub(super) fn resources(service: &Service) -> Result<[NativeResource; 2], CoreError> {
    Ok([
        NativeResource::directory(&service.home)?,
        secondary(service)?,
    ])
}
pub(super) fn acquire(service: &Service) -> Result<NativeLockSet, CoreError> {
    NativeLockSet::acquire(
        &service.data,
        service.native_fixture_home()?,
        &resources(service)?,
    )
}
fn observe(service: &Service) -> Result<NativeLockSet, CoreError> {
    NativeLockSet::observe(
        &service.data,
        service.native_fixture_home()?,
        &resources(service)?,
    )
}
pub(super) fn load(service: &Service) -> Result<Option<Lease>, CoreError> {
    let path = path(service)?;
    check_file(&path)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    if fs::metadata(&path)?.len() > 16384 {
        return Err(blocked());
    }
    let bytes = read_bytes(&path, false)?.ok_or_else(blocked)?;
    let lease: Lease = serde_json::from_slice(&bytes).map_err(|_| blocked())?;
    if lease.version != 2
        || !valid_id(&lease.id)
        || !valid_id(&lease.confirmation)
        || lease.target.len() > 256
        || lease.thread.len() != 36
        || lease.turn.len() > 128
    {
        return Err(blocked());
    }
    Ok(Some(lease))
}
pub(super) fn save(service: &Service, lease: &Lease) -> Result<(), CoreError> {
    atomic_write(&path(service)?, &encode_json(lease)?)
}
pub(super) fn terminal(phase: LeasePhase) -> bool {
    matches!(
        phase,
        LeasePhase::Ended | LeasePhase::Released | LeasePhase::AbortedBeforeNative
    )
}

/// Only a caller still holding both original exclusive locks and knowing it has
/// not entered native spawn may use this. A queued unarmed worker cannot claim
/// AbortedBeforeNative. No grant fence or submitted receipt is touched.
pub(super) fn abort_before_native(
    service: &Service,
    native: &NativeLockSet,
    lease: &mut Lease,
    fence: [u8; 32],
    reason: Failure,
) -> Result<(), CoreError> {
    if !matches!(
        lease.phase,
        LeasePhase::Prepared | LeasePhase::DispatchPending | LeasePhase::Armed
    ) {
        return Err(blocked());
    }
    verify_original(service, native, lease, fence)?;
    lease.phase = LeasePhase::AbortedBeforeNative;
    lease.failure = Some(reason);
    lease.confirmed = false;
    save(service, lease)?;
    verify_original(service, native, lease, fence)?;
    native.clear_pending()
}
pub(super) fn not_started() -> CoreError {
    CoreError::CommandFailed("The selected follow-up did not start a native process. Its one-shot receipt was preserved; inspect the desktop resume lease before choosing another action.".into())
}
fn validate_recovery_context(
    service: &Service,
    lease: &Lease,
    current: &LeaseContext,
) -> Result<ContextRelation, CoreError> {
    if lease.home != object_fingerprint(&service.home)?
        || lease.data != object_fingerprint(&service.data)?
    {
        return Err(blocked());
    }
    relation(&lease.context, current)
}
pub(super) fn validate_context(service: &Service, lease: &Lease) -> Result<(), CoreError> {
    if validate_recovery_context(service, lease, &context()?)? != ContextRelation::Same {
        return Err(blocked());
    }
    Ok(())
}

pub(super) fn require_complete(native: &NativeLockSet) -> Result<[u8; 32], CoreError> {
    native.require_recovery_scope()?;
    native.review_scope_generation()?.ok_or_else(blocked)
}
/// The retained locks prove only managed exclusion. Recheck original physical
/// directories and exact marker generation before trusting any native readback.
pub(super) fn verify_original(
    service: &Service,
    native: &NativeLockSet,
    lease: &Lease,
    fence: [u8; 32],
) -> Result<(), CoreError> {
    validate_context(service, lease)?;
    if lease.fence_generation.is_some_and(|g| g != fence)
        || require_complete(native)? != fence
        || load(service)?.as_ref() != Some(lease)
    {
        return Err(blocked());
    }
    service.journal().require_clear()?;
    validate_context(service, lease)
}
/// A typed tracked spawn error proves no native code ran. Publish that fact
/// first; a crash before cancelling the grant cannot authorize its reuse.
pub(super) fn record_definite_not_started(
    service: &Service,
    native: &NativeLockSet,
    lease: &mut Lease,
    fence: [u8; 32],
    reason: Failure,
) -> Result<(), CoreError> {
    if lease.phase != LeasePhase::LaunchPending || lease.child.is_some() {
        return Err(blocked());
    }
    verify_original(service, native, lease, fence)?;
    lease.phase = LeasePhase::AbortedBeforeNative;
    lease.failure = Some(reason);
    lease.confirmed = false;
    save(service, lease)?;
    verify_original(service, native, lease, fence)
}
/// Called only after taking the ordinary original home lock. The second
/// marker can survive a partial fence publication/cleanup even when the home
/// marker is absent. Limit recovery protection to this exact data/home pair.
pub(super) fn guard_home_use(service: &Service) -> Result<(), CoreError> {
    if load(service)?.is_some_and(|lease| !terminal(lease.phase)) {
        return Err(blocked());
    }
    let resource = secondary(service)?;
    match crate::native_lock::inspect_scope(
        &service.data,
        service.native_fixture_home()?,
        &[resource],
    ) {
        crate::native_lock::NativeFenceObservation::Clear => Ok(()),
        _ => Err(blocked()),
    }
}
pub(super) fn check_new(service: &Service, native: &NativeLockSet) -> Result<(), CoreError> {
    native.require_clear()?;
    if load(service)?.is_some_and(|v| !terminal(v.phase)) {
        return Err(blocked());
    }
    Ok(())
}

/// Hold the direct native executable while checking and dispatching it.
pub(super) struct PinnedExecutable {
    path: PathBuf,
    file: fs::File,
    pub version: [u8; 32],
}
impl PinnedExecutable {
    pub(super) fn open(program: &Path) -> Result<Self, CoreError> {
        let path = program.canonicalize()?;
        let before = marker_version(&path)?.ok_or_else(blocked)?;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = options.open(&path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > 512 * 1024 * 1024 {
            return Err(blocked());
        }
        let mut head = [0u8; 4];
        file.read_exact(&mut head)?;
        #[cfg(target_os = "linux")]
        if &head != b"\x7fELF" {
            return Err(CoreError::blocked(
                "Desktop follow-up requires a native ELF executable",
            ));
        }
        #[cfg(windows)]
        if !path
            .extension()
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
            || !head.starts_with(b"MZ")
        {
            return Err(CoreError::blocked(
                "Desktop follow-up requires a native Windows executable",
            ));
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err(CoreError::blocked(
            "A durable desktop follow-up process boundary is unavailable on this platform",
        ));
        #[allow(unreachable_code)]
        {
            let mut digest = Sha256::new();
            digest.update(b"LoginFerry.resume-program.v1\0");
            digest.update(path.as_os_str().as_encoded_bytes());
            digest.update(before);
            digest.update(head);
            let mut buf = [0u8; 65536];
            let mut count = 4u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                count += n as u64;
                if count > 512 * 1024 * 1024 {
                    return Err(blocked());
                }
                digest.update(&buf[..n]);
            }
            if marker_version(&path)? != Some(before) || program.canonicalize()? != path {
                return Err(blocked());
            }
            Ok(Self {
                path,
                file,
                version: digest.finalize().into(),
            })
        }
    }
    pub(super) fn command(&self) -> Result<std::process::Command, CoreError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsRawFd, unix::process::CommandExt};
            // execve resolves this retained descriptor in the child before
            // close-on-exec. No pathname replacement or shell interpreter can
            // redirect the already-verified direct ELF. Preserve argv[0].
            let mut command =
                std::process::Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
            command.arg0(&self.path);
            Ok(command)
        }
        #[cfg(windows)]
        {
            let _retained = &self.file;
            Ok(crate::process::command_for(self.path.as_os_str()))
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Err(blocked())
        }
    }
}

pub(super) struct VerifiedProgram {
    execution: std::process::Command,
    native: PinnedExecutable,
    pub version: [u8; 32],
    pub grant_release_eligible: bool,
}
impl VerifiedProgram {
    pub(super) fn open(program: &Path) -> Result<Self, CoreError> {
        let (native, command, provenance) = match crate::maintenance_cli::resolve_npm_codex_command(
            program,
        ) {
            Ok(execution) => (
                PinnedExecutable::open(execution.program())?,
                execution.command()?,
                Some(execution.evidence()?),
            ),
            Err(_) => {
                let resolved = program.canonicalize()?;
                let name = if cfg!(windows) { "codex.exe" } else { "codex" };
                // Never bypass a failed package/shim verification or redirect a script
                // into an unrelated binary. A standalone native command is deliberately
                // a limited path: its receipt is not trusted to reuse an OAuth grant.
                if !program
                    .file_name()
                    .is_some_and(|v| v.eq_ignore_ascii_case(name))
                    || !resolved
                        .file_name()
                        .is_some_and(|v| v.eq_ignore_ascii_case(name))
                    || resolved
                        .components()
                        .any(|v| v.as_os_str().eq_ignore_ascii_case("node_modules"))
                {
                    return Err(CoreError::blocked("The selected Codex command is not a verified native launcher. Use the intended standalone native Codex executable, or repair the official @openai/codex npm shim and its matching platform package on PATH; never replay an already submitted turn."));
                }
                (PinnedExecutable::open(&resolved).map_err(|_|CoreError::blocked("The selected standalone command is not a direct native Codex executable. Repair the official launcher or use a direct native binary; no script fallback."))?, std::process::Command::new(&resolved), None)
            }
        };
        let mut hash = Sha256::new();
        hash.update(b"LoginFerry.resume-program.release.v3\0");
        hash.update(native.version);
        if let Some(value) = provenance {
            hash.update([1]);
            hash.update(value);
        } else {
            hash.update([0]);
        }
        // Bind the actual selected launch arguments and explicit environment
        // (including removals) in the generation; never serialize their raw
        // values in the lease or expose them to inspection.
        if Path::new(command.get_program()).canonicalize()? != native.path {
            return Err(blocked());
        }
        fn part(hash: &mut Sha256, value: &std::ffi::OsStr) {
            let raw = value.as_encoded_bytes();
            hash.update((raw.len() as u64).to_be_bytes());
            hash.update(raw);
        }
        hash.update(b"args");
        for arg in command.get_args() {
            part(&mut hash, arg);
        }
        hash.update(b"env");
        for (key, value) in command.get_envs() {
            part(&mut hash, key);
            match value {
                Some(v) => {
                    hash.update([1]);
                    part(&mut hash, v);
                }
                None => hash.update([0]),
            }
        }
        hash.update(b"cwd");
        if let Some(cwd) = command.get_current_dir() {
            part(&mut hash, cwd.as_os_str());
        }

        Ok(Self {
            execution: command,
            native,
            version: hash.finalize().into(),
            grant_release_eligible: provenance.is_some(),
        })
    }
    pub(super) fn command(&self) -> Result<std::process::Command, CoreError> {
        let resolved = &self.execution;
        if std::path::Path::new(resolved.get_program()).canonicalize()? != self.native.path {
            return Err(blocked());
        }
        // Do not launch the .cmd or JS. Preserve the common resolver's exact
        // native arguments/environment while executing the retained ELF or PE.
        let mut command = self.native.command()?;
        command.args(resolved.get_args());
        for (key, value) in resolved.get_envs() {
            if let Some(value) = value {
                command.env(key, value);
            } else {
                command.env_remove(key);
            }
        }
        if let Some(cwd) = resolved.get_current_dir() {
            command.current_dir(cwd);
        }
        Ok(command)
    }
    pub(super) fn recheck(&self) -> Result<(), CoreError> {
        let selected = super::quota::resolve_codex(None)?;
        if Self::open(&selected)?.version != self.version {
            return Err(blocked());
        }
        Ok(())
    }
}

fn binding(
    service: &Service,
    native: &NativeLockSet,
    lease: &Lease,
    current: &LeaseContext,
) -> Result<String, CoreError> {
    native.require_recovery_scope()?;
    let generation = native.review_scope_generation()?;
    if generation
        .zip(lease.fence_generation)
        .is_some_and(|(actual, issued)| actual != issued)
    {
        return Err(blocked());
    }
    if generation.is_none() && requires_attestation(lease.phase) {
        return Err(blocked());
    }
    let version = marker_version(&path(service)?)?.ok_or_else(blocked)?;
    let mut h = Sha256::new();
    h.update(b"LoginFerry.resume-release.v2\0");
    // The review must survive ordinary uptime progression but must become
    // stale if the boot/namespace or strength of the reboot proof changes.
    h.update(encode_json(&(
        current.machine,
        current.principal,
        current.boot,
        current.namespace,
    ))?);
    h.update([match relation(&lease.context, current)? {
        ContextRelation::Same => 1,
        ContextRelation::PreviousBoot => 2,
        #[cfg(windows)]
        ContextRelation::UnconfirmedBoot => 3,
    }]);
    if let Some(generation) = generation {
        h.update([1]);
        h.update(generation);
    } else {
        // A pre-native or durably ended record can safely acknowledge a partial
        // marker publication/cleanup. Never do this for possibly dispatched work.
        h.update([0]);
        let root = crate::native_lock::root_for(service.native_fixture_home()?)?;
        for resource in resources(service)? {
            let key = resource.key()?;
            h.update(key.as_bytes());
            match marker_version(&root.join(format!("{key}.pending.json")))? {
                Some(version) => {
                    h.update([1]);
                    h.update(version);
                }
                None => h.update([0]),
            }
        }
    }
    h.update(version);
    h.update(lease.id.as_bytes());
    Ok(format!("{:x}", h.finalize()))
}
fn requires_attestation(phase: LeasePhase) -> bool {
    matches!(phase, LeasePhase::LaunchPending | LeasePhase::Running)
}
fn active(lease: &Lease) -> bool {
    lease
        .supervisor
        .as_ref()
        .is_some_and(crate::process::resume_identity_active)
        || lease
            .child
            .as_ref()
            .is_some_and(crate::process::resume_identity_active)
        || (requires_attestation(lease.phase)
            && lease
                .child
                .as_ref()
                .is_some_and(|c| crate::process::resume_group_active(c.pid)))
}
fn public_target(lease: &Lease) -> Option<acct_protocol::DesktopResumeLeaseTarget> {
    let value = acct_protocol::DesktopResumeLeaseTarget {
        thread_id: lease.thread.clone(),
        turn_id: lease.turn.clone(),
        created_at_unix: lease.created_at,
        observed_turn_id: lease.observed_turn.clone(),
        native_succeeded: lease.native_succeeded,
        grant_release_eligible: lease.grant_release_eligible,
        tree_ended: lease.tree_ended,
        original_grant_released: lease.original_grant_released,
        recorded_supervisor_pid: lease.supervisor.as_ref().map(|v| v.pid),
        recorded_child_pid: lease.child.as_ref().map(|v| v.pid),
    };
    value.valid().then_some(value)
}
fn inspect_locked(
    service: &Service,
    native: &NativeLockSet,
    lease: &Lease,
) -> Result<LeaseInspection, CoreError> {
    let current = match context() {
        Ok(value) => value,
        Err(_) => return Ok(unknown(lease)),
    };
    let relation = match validate_recovery_context(service, lease, &current) {
        Ok(value) => value,
        Err(_) => return Ok(unknown(lease)),
    };
    // An unrelated reused PID in an authoritative later boot cannot establish
    // that the original process still exists. Same boot requires exact namespace.
    let previous_boot = relation == ContextRelation::PreviousBoot;
    let running = !previous_boot && !terminal(lease.phase) && active(lease);
    let pending = native.has_pending()?;
    let unfinished = !terminal(lease.phase);
    let review = if (pending || (unfinished && !requires_attestation(lease.phase))) && !running {
        binding(service, native, lease, &current).ok()
    } else {
        None
    };
    let can_release = review.is_some();
    Ok(LeaseInspection {
        phase: Some(lease.phase),
        failure: lease.failure,
        target: public_target(lease),
        follow_up_confirmed: Some(lease.confirmed),
        state: if running {
            LeaseState::Active
        } else if review.is_some() && previous_boot {
            LeaseState::PreviousBootReview
        } else if review.is_some() {
            LeaseState::PendingReview
        } else if pending || unfinished {
            LeaseState::Unknown
        } else {
            LeaseState::Clear
        },
        review_binding: review,
        can_release,
        requires_confirmed_stopped: !previous_boot && requires_attestation(lease.phase),
    })
}
fn unknown(lease: &Lease) -> LeaseInspection {
    LeaseInspection {
        phase: Some(lease.phase),
        failure: lease.failure,
        target: public_target(lease),
        follow_up_confirmed: Some(lease.confirmed),
        state: LeaseState::Unknown,
        review_binding: None,
        can_release: false,
        requires_confirmed_stopped: requires_attestation(lease.phase),
    }
}

fn visible(service: &Service, mut lease: Lease) -> Lease {
    // Informational only: never feeds a release binding or grants permission.
    if lease.phase == LeasePhase::Running
        && validate_context(service, &lease).is_ok()
        && super::resume::verify_resume_receipt(service, &lease).is_ok()
    {
        if let Some(turn) = super::resume::inspect_running_turn(service, &lease) {
            if load(service).ok().flatten().as_ref() == Some(&lease) {
                lease.observed_turn = Some(turn);
                lease.confirmed = true;
            }
        }
    }
    lease
}
/// Read only coordination metadata. Busy is not completion; a held native lock
/// means no release is authorized, even if the launcher previously exited.
pub fn inspect(paths: &Paths) -> Result<LeaseInspection, CoreError> {
    let service = Service::from_paths(paths)?;
    let initial = match load(&service) {
        Ok(value) => value,
        Err(_) => return Ok(no_phase(LeaseState::Unknown)),
    };
    let native = match observe(&service) {
        Ok(value) => value,
        Err(_) => {
            return Ok(match initial {
                Some(lease) => {
                    let lease = visible(&service, lease);
                    LeaseInspection {
                        phase: Some(lease.phase),
                        failure: lease.failure,
                        target: public_target(&lease),
                        follow_up_confirmed: Some(lease.confirmed),
                        state: LeaseState::BusyOrUnknown,
                        can_release: false,
                        review_binding: None,
                        requires_confirmed_stopped: requires_attestation(lease.phase),
                    }
                }
                None => no_phase(LeaseState::BusyOrUnknown),
            })
        }
    };
    // Missing record is not evidence a dual or generic home fence vanished.
    // Inspect the exact native scope with read-only locks and re-read metadata.
    match load(&service) {
        Ok(Some(lease)) => inspect_locked(&service, &native, &lease),
        Ok(None) if matches!(native.has_pending(), Ok(false)) => Ok(no_phase(LeaseState::NoRecord)),
        Ok(None) | Err(_) => Ok(no_phase(LeaseState::Unknown)),
    }
}
fn no_phase(state: LeaseState) -> LeaseInspection {
    LeaseInspection {
        phase: None,
        failure: None,
        target: None,
        follow_up_confirmed: None,
        state,
        review_binding: None,
        can_release: false,
        requires_confirmed_stopped: false,
    }
}

/// An explicit reviewed release is not a retry, kill, or task-success receipt.
/// Positive evidence of any tracked live process always forbids release.
pub fn release(paths: &Paths, expected: &str, confirmed_stopped: bool) -> Result<(), CoreError> {
    let service = Service::from_paths(paths)?;
    let _legacy = OperationLock::acquire(&service.data)?;
    let native = acquire(&service)?;
    let mut lease = load(&service)?.ok_or_else(blocked)?;
    let current = context()?;
    let previous_boot =
        validate_recovery_context(&service, &lease, &current)? == ContextRelation::PreviousBoot;
    service.journal().require_clear()?;
    if !valid_id(expected)
        || binding(&service, &native, &lease, &current)? != expected
        || (!previous_boot && !terminal(lease.phase) && active(&lease))
        || (!previous_boot && requires_attestation(lease.phase) && !confirmed_stopped)
    {
        return Err(blocked());
    }
    // Queued workers cannot claim a Released or Ended record; submit receipt
    // stays in place across release, crash, and subsequent unrelated turns.
    lease.phase = LeasePhase::Released;
    save(&service, &lease)?;
    native.clear_pending()
}

/// Metadata-only B4 diagnostic bridge, never a generic transaction-review ticket.
pub(super) fn has_record(service: &Service) -> bool {
    matches!(load(service), Ok(Some(_)))
}

pub(super) fn can_claim(lease: &Lease, id: &str, actual: &ProcessIdentity, now: u64) -> bool {
    lease.phase == LeasePhase::Armed
        && lease.id == id
        && lease.supervisor.as_ref() == Some(actual)
        && now
            .checked_sub(lease.created_at)
            .is_some_and(|age| age <= 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    fn fixture() -> (tempfile::TempDir, Paths, Service) {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let profile = tmp.path().join("profile");
        let data = tmp.path().join("data");
        fs::create_dir(&profile).unwrap();
        fs::create_dir(&data).unwrap();
        let paths = Paths::from_dirs(profile, data, None, None);
        fs::create_dir(&paths.codex_desktop_home).unwrap();
        let service = Service::from_paths(&paths).unwrap();
        (tmp, paths, service)
    }
    fn record(service: &Service, phase: LeasePhase) -> Lease {
        let context = context().unwrap();
        Lease {
            version: 2,
            id: "a".repeat(64),
            phase,
            failure: None,
            created_at: 100,
            target: "synthetic".into(),
            thread: "01234567-89ab-cdef-abcd-1234567890ab".into(),
            turn: "turn-1".into(),
            confirmation: "b".repeat(64),
            home: object_fingerprint(&service.home).unwrap(),
            data: object_fingerprint(&service.data).unwrap(),
            cwd: [0; 32],
            auth: [0; 32],
            program: [0; 32],
            grant_release_eligible: Some(true),
            context,
            supervisor: None,
            child: None,
            confirmed: false,
            prefix: None,
            journal_generation: None,
            grant_generation: None,
            fence_generation: None,
            auth_generation: None,
            rollout_object: None,
            observed_turn: None,
            native_succeeded: false,
            tree_ended: false,
            original_grant_released: None,
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn selected_official_shim_binds_native_binary_and_command_not_wrapper_exit() {
        use base64::Engine;
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let prefix = tmp.path();
        #[cfg(windows)]
        let modules = prefix.join("node_modules");
        #[cfg(target_os = "linux")]
        let modules = prefix.join("lib/node_modules");
        let package = modules.join("@openai/codex");
        let js = package.join("bin/codex.js");
        fs::create_dir_all(js.parent().unwrap()).unwrap();
        fs::write(
            &js,
            b"#!/usr/bin/env node
// inert fixture; never executed
",
        )
        .unwrap();
        let triple = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("windows", "x86_64") => "x86_64-pc-windows-msvc",
            ("windows", "aarch64") => "aarch64-pc-windows-msvc",
            ("linux", "x86_64") => "x86_64-unknown-linux-musl",
            ("linux", "aarch64") => "aarch64-unknown-linux-musl",
            _ => return,
        };
        let binary = package
            .join("vendor")
            .join(triple)
            .join("codex")
            .join(format!("codex{}", std::env::consts::EXE_SUFFIX));
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        #[cfg(windows)]
        let fake = b"MZ--synthetic-PE";
        #[cfg(target_os = "linux")]
        let fake = b"\x7fELF-synthetic";
        fs::write(&binary, fake).unwrap();
        fs::create_dir(binary.parent().unwrap().parent().unwrap().join("path")).unwrap();
        let manifest = serde_json::json!({"name":"@openai/codex","version":"0.0.1","bin":{"codex":"bin/codex.js"},"_resolved":"https://registry.npmjs.org/@openai/codex/-/codex-0.0.1.tgz","_integrity":format!("sha512-{}",base64::engine::general_purpose::STANDARD.encode([0u8;64]))});
        fs::write(package.join("package.json"), manifest.to_string()).unwrap();
        #[cfg(windows)]
        let launcher = {
            let path = prefix.join("codex.cmd");
            fs::write(&path, r###"@ECHO off
GOTO start
:find_dp0
SET dp0=%~dp0
EXIT /b
:start
SETLOCAL
CALL :find_dp0
IF EXIST "%dp0%\node.exe" (
SET "_prog=%dp0%\node.exe"
) ELSE (
SET "_prog=node"
SET PATHEXT=%PATHEXT:;.JS;=;%
)
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%" "%dp0%\node_modules\@openai\codex\bin\codex.js" %*
"###).unwrap();
            path
        };
        #[cfg(target_os = "linux")]
        let launcher = {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
            fs::create_dir(prefix.join("bin")).unwrap();
            let path = prefix.join("bin/codex");
            symlink(&js, &path).unwrap();
            path
        };
        let captured = VerifiedProgram::open(&launcher).unwrap();
        let generation = captured.version;
        assert_eq!(captured.native.path, binary.canonicalize().unwrap());
        let command = captured.command().unwrap();
        #[cfg(windows)]
        assert_eq!(
            Path::new(command.get_program()),
            binary.canonicalize().unwrap()
        );
        #[cfg(target_os = "linux")]
        assert!(Path::new(command.get_program()).starts_with("/proc/self/fd"));
        assert!(command
            .get_envs()
            .any(|(k, v)| k == "CODEX_MANAGED_BY_NPM" && v.is_some_and(|v| v == "1")));
        assert_eq!(
            VerifiedProgram::open(&launcher).unwrap().version,
            generation
        );
        fs::write(
            &js,
            b"// changed, inert fixture
",
        )
        .unwrap();
        assert_ne!(
            VerifiedProgram::open(&launcher).unwrap().version,
            generation
        );
        drop(captured);
        let foreign = prefix.join(format!("foreign{}", std::env::consts::EXE_SUFFIX));
        fs::write(&foreign, fake).unwrap();
        assert!(VerifiedProgram::open(&foreign).is_err());
        let standalone = prefix.join(format!("codex{}", std::env::consts::EXE_SUFFIX));
        fs::write(&standalone, fake).unwrap();
        let direct = VerifiedProgram::open(&standalone).unwrap();
        assert!(!direct.grant_release_eligible);
        assert_ne!(direct.version, generation);
        assert_eq!(direct.native.path, standalone.canonicalize().unwrap());
        drop(direct);
        #[cfg(windows)]
        {
            fs::write(
                &launcher,
                b"@echo off
exit /b 0
",
            )
            .unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            fs::remove_file(&launcher).unwrap();
            fs::write(
                &launcher,
                b"#!/bin/sh
exit 0
",
            )
            .unwrap();
        }
        assert!(VerifiedProgram::open(&launcher).is_err());
    }
    #[test]
    fn dual_lease_blocks_shared_generic_and_foreign_data_until_reviewed_release() {
        let (tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let original = record(&service, LeasePhase::Armed);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        let receipt = service.data.join("desktop-resume/synthetic.submitted");
        atomic_write(&receipt, b"submitted\n").unwrap();
        drop(guard);
        assert!(service.recover().is_err());
        let foreign = Service::new(&service.home, &tmp.path().join("foreign")).unwrap();
        // Use the same fixture anchor as the original actual profile.
        assert!(foreign.native_acquire(false).is_err());
        let independent_path = service.home.parent().unwrap().join("other-codex-home");
        fs::create_dir(&independent_path).unwrap();
        let independent = Service::new(&independent_path, &tmp.path().join("other-data")).unwrap();
        assert!(independent
            .native_acquire(false)
            .unwrap()
            .require_clear()
            .is_ok());
        let review = inspect(&paths).unwrap();
        assert!(review.can_release && !review.requires_confirmed_stopped);
        let stale = review.review_binding.unwrap();
        save(&service, &original).unwrap(); // same bytes, new object generation
        assert!(release(&paths, &stale, false).is_err());
        let current = inspect(&paths).unwrap().review_binding.unwrap();
        release(&paths, &current, false).unwrap();
        assert!(service
            .native_acquire(false)
            .unwrap()
            .require_clear()
            .is_ok());
        assert_eq!(fs::read(receipt).unwrap(), b"submitted\n");
    }
    #[test]
    fn launch_pending_requires_manual_stopped_and_positive_active_refuses() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::LaunchPending);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        drop(guard);
        let review = inspect(&paths).unwrap();
        assert!(review.requires_confirmed_stopped);
        let binding = review.review_binding.unwrap();
        assert!(release(&paths, &binding, false).is_err());
        original.supervisor = Some(crate::process::resume_self_identity().unwrap());
        save(&service, &original).unwrap();
        assert_eq!(inspect(&paths).unwrap().state, LeaseState::Active);
        let guard = acquire(&service).unwrap();
        let active_binding =
            super::binding(&service, &guard, &original, &context().unwrap()).unwrap();
        drop(guard);
        assert!(release(&paths, &active_binding, true).is_err());
        original.supervisor = None;
        save(&service, &original).unwrap();
        let binding = inspect(&paths).unwrap().review_binding.unwrap();
        release(&paths, &binding, true).unwrap();
    }
    #[test]
    fn definite_pre_native_abort_keeps_receipt_and_clears_only_home_lease() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::Armed);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        let receipt = service
            .data
            .join("desktop-resume/synthetic-abort.submitted");
        atomic_write(&receipt, b"submitted\n").unwrap();
        abort_before_native(
            &service,
            &guard,
            &mut original,
            require_complete(&guard).unwrap(),
            Failure::SelectionChanged,
        )
        .unwrap();
        drop(guard);
        let result = inspect(&paths).unwrap();
        assert_eq!(result.phase, Some(LeasePhase::AbortedBeforeNative));
        assert_eq!(result.failure, Some(Failure::SelectionChanged));
        assert_eq!(result.state, LeaseState::Clear);
        assert!(acct_protocol::valid_desktop_resume_lease_inspection(
            &result
        ));
        assert!(service
            .native_acquire(false)
            .unwrap()
            .require_clear()
            .is_ok());
        assert_eq!(fs::read(receipt).unwrap(), b"submitted\n");
        let actual = crate::process::resume_self_identity().unwrap();
        assert!(!can_claim(&original, &original.id, &actual, 101));
    }
    #[test]
    fn original_scope_rejects_same_bytes_in_replaced_home_and_retains_grant() {
        use crate::grant_use::{Fingerprint, GrantUse, Provider};
        let (_tmp, _paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let original = record(&service, LeasePhase::Running);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        let fence = require_complete(&guard).unwrap();
        let raw = b"synthetic identical bytes";
        fs::write(service.home.join("auth.json"), raw).unwrap();
        let fp = Fingerprint::from_refresh("fixture-grant").unwrap();
        let mut grant = GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fp,
        )
        .unwrap();
        grant.begin().unwrap();
        verify_original(&service, &guard, &original, fence).unwrap();
        fs::rename(
            &service.home,
            service.home.with_extension("original-fixture"),
        )
        .unwrap();
        fs::create_dir(&service.home).unwrap();
        fs::write(service.home.join("auth.json"), raw).unwrap();
        assert!(verify_original(&service, &guard, &original, fence).is_err());
        drop(grant);
        drop(guard);
        assert!(GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fp
        )
        .is_err());
    }
    #[test]
    fn known_not_started_durable_phase_precedes_grant_cancel_and_home_clear() {
        use crate::grant_use::{Fingerprint, GrantUse, Provider};
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::LaunchPending);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        let fence = require_complete(&guard).unwrap();
        let fp = Fingerprint::from_refresh("fixture-absent-native").unwrap();
        let mut grant = GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fp,
        )
        .unwrap();
        grant.begin().unwrap();
        record_definite_not_started(
            &service,
            &guard,
            &mut original,
            fence,
            Failure::ProgramUnavailableOrChanged,
        )
        .unwrap();
        assert_eq!(
            load(&service).unwrap().unwrap().phase,
            LeasePhase::AbortedBeforeNative
        );
        assert!(guard.has_pending().unwrap());
        grant.cancel_before_dispatch().unwrap();
        drop(guard);
        let review = inspect(&paths).unwrap();
        assert!(review.can_release && !review.requires_confirmed_stopped);
        release(&paths, &review.review_binding.unwrap(), false).unwrap();
        assert!(GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fp
        )
        .is_ok());
    }
    #[test]
    fn partial_lease_marker_without_home_marker_blocks_generic_native_access() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let original = record(&service, LeasePhase::Running);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        // Simulate partial publication/removal of the home marker only, leaving
        // the exact dual lease marker and record in the original data root.
        let root = crate::native_lock::root_for(service.native_fixture_home().unwrap()).unwrap();
        let key = NativeResource::directory(&service.home)
            .unwrap()
            .key()
            .unwrap();
        fs::remove_file(root.join(format!("{key}.pending.json"))).unwrap();
        drop(guard);
        assert!(service.native_acquire(false).is_err());
        assert!(service.native_observe(false).is_err());
        assert!(service.lifecycle_native().is_err());
        let foreign =
            Service::new(&service.home, &service.data.with_extension("foreign-data")).unwrap();
        assert!(foreign.native_acquire(false).is_err());
        assert!(foreign.recover().is_err());
        assert!(service.recover().is_err());
        assert!(!inspect(&paths).unwrap().can_release);
    }
    #[test]
    fn observed_running_turn_is_visible_without_a_release_or_success_claim() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut lease = record(&service, LeasePhase::Running);
        let prefix = b"synthetic original prefix\n";
        lease.prefix = Some((prefix.len() as u64, Sha256::digest(prefix).into()));
        let dir = service.home.join("sessions");
        fs::create_dir(&dir).unwrap();
        let path = dir.join(format!("rollout-synthetic-{}.jsonl", lease.thread));
        let mut rows = prefix.to_vec();
        for e in [
            serde_json::json!({"type":"task_started","turn_id":"synthetic-new"}),
            serde_json::json!({"type":"user_message","message":super::super::resume::FOLLOW_UP}),
        ] {
            rows.extend(
                format!("{}\n", serde_json::json!({"type":"event_msg","payload":e})).as_bytes(),
            );
        }
        fs::write(&path, &rows).unwrap();
        lease.rollout_object =
            Some(super::super::resume::rollout_object(&fs::File::open(&path).unwrap()).unwrap());
        save(&service, &lease).unwrap();
        guard.mark_pending().unwrap();
        let receipt = super::super::resume::receipt(&service, &lease.thread, &lease.turn);
        atomic_write(&receipt, format!("submitted\n{}\n", lease.id).as_bytes()).unwrap();
        let report = inspect(&paths).unwrap();
        assert!(acct_protocol::valid_desktop_resume_lease_inspection(
            &report
        ));
        assert_eq!(report.state, LeaseState::BusyOrUnknown);
        let target = report.target.unwrap();
        assert_eq!(target.observed_turn_id.as_deref(), Some("synthetic-new"));
        assert!(
            report.follow_up_confirmed == Some(true)
                && !target.native_succeeded
                && !report.can_release
        );
        rows[0] ^= 1;
        fs::write(&path, rows).unwrap();
        assert!(inspect(&paths)
            .unwrap()
            .target
            .unwrap()
            .observed_turn_id
            .is_none());
        assert!(guard.has_pending().unwrap());
    }
    #[test]
    fn real_settlement_combines_native_success_and_exact_original_objects_and_generations() {
        use crate::grant_use::{Fingerprint, GrantUse, Provider};
        use std::process::{Command, Stdio};
        const MODE: &str = "LOGIN_FERRY_RESUME_SETTLE_FIXTURE";
        fn fixture(mode: &str) -> Command {
            let mut c = Command::new(std::env::current_exe().unwrap());
            c.args(["--exact","codex::resume_lease::tests::real_settlement_combines_native_success_and_exact_original_objects_and_generations","--nocapture"]).env(MODE,mode).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            c
        }
        if let Ok(mode) = std::env::var(MODE) {
            match mode.as_str() {
                "root-pass" => {}
                "root-fails" => std::process::exit(3),
                "root-helper-fails" => {
                    let mut c = fixture("helper-fails");
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::unix::process::CommandExt;
                        c.process_group(0);
                    }
                    // Intentionally return from the synthetic root before its helper.
                    // The outer owned-tree supervisor waits/reaps the adopted child
                    // on Linux, or observes its exit in the retained Windows Job.
                    #[allow(clippy::zombie_processes)]
                    let _child = c.spawn().unwrap();
                }
                "helper-fails" => {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    std::process::exit(7);
                }
                _ => panic!("unknown fixture"),
            }
            return;
        }
        for scenario in [
            "success",
            "no_native_success",
            "unverified_program",
            "root_nonzero_after_turn_complete",
            "helper_nonzero_after_turn_complete",
            "auth_replaced",
            "journal_replaced",
            "other_grant_generation",
            "other_home_generation",
            "missing_marker",
            "different_lease",
        ] {
            let (_tmp, service) = crate::codex::tests::batch_desktop_fixture();
            let auth = crate::codex::tests::auth("alpha", 1);
            let fp = Fingerprint::from_codex_auth(&auth).unwrap();
            let mut rec = record(&service, LeasePhase::Running);
            rec.target = "Alpha".into();
            if scenario == "unverified_program" {
                rec.grant_release_eligible = Some(false);
            }
            rec.auth = Sha256::digest(&auth).into();
            let auth_path = service.home.join("auth.json");
            rec.auth_generation = marker_version(&auth_path).unwrap();
            let archive = service.data.join("backups/synthetic.dpapi");
            atomic_write(&archive, b"fixture-switch-generation").unwrap();
            rec.journal_generation = Some(service.journal().switch_generation().unwrap());
            let guard = acquire(&service).unwrap();
            guard.mark_pending().unwrap();
            let fence = require_complete(&guard).unwrap();
            rec.fence_generation = Some(fence);
            let use_grant = || {
                GrantUse::acquire(
                    &service.data,
                    service.native_fixture_home().unwrap(),
                    Provider::Codex,
                    fp,
                )
            };
            let mut grant = use_grant().unwrap();
            grant.begin().unwrap();
            rec.grant_generation = grant.generation();
            let receipt = super::super::resume::receipt(&service, &rec.thread, &rec.turn);
            atomic_write(&receipt, format!("submitted\n{}\n", rec.id).as_bytes()).unwrap();
            match scenario {
                "auth_replaced" => atomic_write(&auth_path, &auth).unwrap(),
                "journal_replaced" => atomic_write(&archive, b"fixture-switch-generation").unwrap(),
                "other_grant_generation" => rec.grant_generation = Some([7; 32]),
                "other_home_generation" => {
                    guard.mark_pending().unwrap();
                }
                "missing_marker" => {
                    let root = crate::native_lock::root_for(service.native_fixture_home().unwrap())
                        .unwrap();
                    let key = secondary(&service).unwrap().key().unwrap();
                    fs::remove_file(root.join(format!("{key}.pending.json"))).unwrap();
                }
                _ => {}
            }
            save(&service, &rec).unwrap();
            if scenario == "different_lease" {
                let mut other = rec.clone();
                other.id = "d".repeat(64);
                save(&service, &other).unwrap();
            }
            let positive = match scenario {
                "success"
                | "root_nonzero_after_turn_complete"
                | "helper_nonzero_after_turn_complete" => {
                    let mode = match scenario {
                        "success" => "root-pass",
                        "root_nonzero_after_turn_complete" => "root-fails",
                        _ => "root-helper-fails",
                    };
                    let mut process =
                        crate::process::spawn_background_evidenced(&mut fixture(mode)).unwrap();
                    let status = process.wait_resume_tree().unwrap();
                    super::super::resume::synthetic_completion_with_actual_process_status(
                        status,
                        process.positive_completion(),
                    )
                }
                _ => scenario != "no_native_success",
            };
            let actual = super::super::resume::settle_grant(
                &service, &guard, &rec, fence, &auth, grant, positive,
            );
            assert_eq!(
                actual.ok(),
                match scenario {
                    "success" => Some(true),
                    "no_native_success"
                    | "unverified_program"
                    | "auth_replaced"
                    | "root_nonzero_after_turn_complete"
                    | "helper_nonzero_after_turn_complete" => Some(false),
                    _ => None,
                },
                "{scenario}"
            );
            assert_eq!(use_grant().is_ok(), scenario == "success", "{scenario}");
            assert!(receipt.exists());
        }
    }
    #[test]
    fn stale_generation_cannot_abort_or_clear_a_different_dispatch() {
        let (_tmp, _paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut lease = record(&service, LeasePhase::DispatchPending);
        save(&service, &lease).unwrap();
        guard.mark_pending().unwrap();
        let old = require_complete(&guard).unwrap();
        guard.mark_pending().unwrap();
        assert!(abort_before_native(
            &service,
            &guard,
            &mut lease,
            old,
            Failure::SupervisorStartFailed
        )
        .is_err());
        assert!(guard.has_pending().unwrap() && load(&service).unwrap().unwrap().failure.is_none());
    }
    #[test]
    fn previous_boot_allows_only_reviewed_home_release_and_skips_reused_pid() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::Running);
        // Change only stored boot; no actual reboot or live native operation.
        original.context.boot[0] ^= 1;
        #[cfg(windows)]
        {
            original.context.uptime_ms = Some(original.context.uptime_ms.unwrap() + 60_000);
        }
        original.supervisor = Some(crate::process::resume_self_identity().unwrap());
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        use crate::grant_use::{Fingerprint, GrantUse, Provider};
        let fingerprint = Fingerprint::from_refresh("synthetic-previous-boot-refresh").unwrap();
        let mut grant = GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fingerprint,
        )
        .unwrap();
        grant.begin().unwrap();
        drop(grant);
        let receipt = service
            .data
            .join("desktop-resume/synthetic-prior-boot.submitted");
        atomic_write(&receipt, b"submitted\n").unwrap();
        let current = context().unwrap();
        assert!(validate_context(&service, &original).is_err());
        let mut different_review = current.clone();
        different_review.boot[0] ^= 2;
        let stale = super::binding(&service, &guard, &original, &different_review).unwrap();
        drop(guard);
        let review = inspect(&paths).unwrap();
        assert_eq!(review.state, LeaseState::PreviousBootReview);
        assert!(acct_protocol::valid_desktop_resume_lease_inspection(
            &review
        ));
        assert!(review.can_release && !review.requires_confirmed_stopped);
        assert!(service.recover().is_err());
        assert!(release(&paths, &stale, false).is_err());
        release(&paths, &review.review_binding.unwrap(), false).unwrap();
        assert!(service
            .native_acquire(false)
            .unwrap()
            .require_clear()
            .is_ok());
        assert_eq!(fs::read(receipt).unwrap(), b"submitted\n");
        assert!(!load(&service).unwrap().unwrap().confirmed);
        assert!(GrantUse::acquire(
            &service.data,
            service.native_fixture_home().unwrap(),
            Provider::Codex,
            fingerprint
        )
        .is_err());
    }
    #[test]
    fn missing_record_with_any_native_fence_is_unknown_not_clear() {
        let (_tmp, paths, service) = fixture();
        assert_eq!(inspect(&paths).unwrap().state, LeaseState::NoRecord);
        let guard = acquire(&service).unwrap();
        guard.mark_pending().unwrap();
        let busy = inspect(&paths).unwrap();
        assert_eq!(busy.state, LeaseState::BusyOrUnknown);
        assert!(busy.phase.is_none() && !busy.can_release);
        assert!(acct_protocol::valid_desktop_resume_lease_inspection(&busy));
        drop(guard);
        let missing = inspect(&paths).unwrap();
        assert_eq!(missing.state, LeaseState::Unknown);
        assert!(missing.phase.is_none() && !missing.can_release);
        assert!(acct_protocol::valid_desktop_resume_lease_inspection(
            &missing
        ));
        assert!(service.recover().is_err());
        assert!(release(&paths, &"a".repeat(64), true).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn shifted_windows_boot_timestamp_without_monotonic_reset_requires_stopped_review() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::Running);
        original.context.boot[0] ^= 1;
        // Earlier or equal old uptime cannot establish a monotonic reset.
        original.context.uptime_ms = Some(0);
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        drop(guard);
        let review = inspect(&paths).unwrap();
        assert_eq!(review.state, LeaseState::PendingReview);
        assert!(review.can_release && review.requires_confirmed_stopped);
        let expected = review.review_binding.unwrap();
        assert!(release(&paths, &expected, false).is_err());
        original.supervisor = Some(crate::process::resume_self_identity().unwrap());
        save(&service, &original).unwrap();
        assert_eq!(inspect(&paths).unwrap().state, LeaseState::Active);
        assert!(release(&paths, &expected, true).is_err());
    }
    #[test]
    fn same_boot_namespace_or_stable_context_drift_never_authorizes_release() {
        let (_tmp, paths, service) = fixture();
        let guard = acquire(&service).unwrap();
        let mut original = record(&service, LeasePhase::Running);
        let current = context().unwrap();
        original.context.namespace = match current.namespace {
            Some(mut value) => {
                value[0] ^= 1;
                Some(value)
            }
            None => Some([1; 32]),
        };
        save(&service, &original).unwrap();
        guard.mark_pending().unwrap();
        drop(guard);
        let result = inspect(&paths).unwrap();
        assert_eq!(result.state, LeaseState::Unknown);
        assert!(!result.can_release);
        assert!(release(&paths, &"a".repeat(64), true).is_err());
        original.context = current;
        original.context.machine[0] ^= 1;
        original.context.boot[0] ^= 1;
        save(&service, &original).unwrap();
        let result = inspect(&paths).unwrap();
        assert_eq!(result.state, LeaseState::Unknown);
        assert!(!result.can_release);
        assert!(service
            .native_acquire(false)
            .and_then(|guard| guard.require_clear())
            .is_err());
    }
    #[test]
    fn worker_claim_is_exact_single_use_generation_and_time() {
        let (_tmp, _paths, service) = fixture();
        let mut lease = record(&service, LeasePhase::Armed);
        let process = ProcessIdentity {
            pid: 123,
            generation: "old".into(),
            image: "same".into(),
            principal: "same".into(),
        };
        lease.supervisor = Some(process.clone());
        assert!(can_claim(&lease, &lease.id, &process, 101));
        assert!(!can_claim(&lease, "another", &process, 101));
        let reused = ProcessIdentity {
            generation: "new".into(),
            ..process.clone()
        };
        assert!(!can_claim(&lease, &lease.id, &reused, 101));
        assert!(!can_claim(&lease, &lease.id, &process, 161));
        lease.phase = LeasePhase::LaunchPending;
        assert!(!can_claim(&lease, &lease.id, &process, 101));
    }
}
