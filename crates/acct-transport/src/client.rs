//! Typed `acct --json` calls over any [`Transport`].
//!
//! A non-zero exit code is *not* a transport failure: `acct` reports partial failures (`5`),
//! blocked preflights (`3`) and invalid credentials (`4`) through a complete JSON envelope on
//! stdout. The envelope is returned with its exit code so callers can show per-item results
//! while still knowing the command did not fully succeed.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use acct_protocol::{
    error_codes, AccountProvider, AccountScope, AccountsData, DoctorData, Envelope, ExitCode,
    JobResumePlan, JobsListData, QuotaData, RecoverData, ScheduleWarmupData, ServiceAction,
    ServiceData, StateBackend, StatusData, SwitchData, SwitchScope, WakeupPlanData, WarmupData,
    SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{
    redact, terminal::validate_alias, ExecOutput, ExecRequest, ManagedNode, NodeTarget, Transport,
    TransportError,
};

/// Timeout for read-only calls.
pub const READ_TIMEOUT_SECS: u64 = 30;
/// Two 60-second native refresh attempts, identity lookup and vault writeback.
pub const AGY_VERIFY_TIMEOUT_SECS: u64 = 180;
/// Local interactive browser sign-in, including its callback.
pub const LOGIN_TIMEOUT_SECS: u64 = 300;
/// `quota all` may query several accounts with live RPC.
pub const QUOTA_TIMEOUT_SECS: u64 = 120;
/// Head-room kept between the `acct` quota budget and the outer process timeout.
pub const QUOTA_TIMEOUT_MARGIN_SECS: u64 = 10;
pub const WARMUP_TIMEOUT_SECS: u64 = 180;
/// Scheduler commands wait on the host task scheduler, systemd, or crontab.
pub const SCHEDULE_TIMEOUT_SECS: u64 = 90;
pub const SWITCH_TIMEOUT_SECS: u64 = 300;
pub const RECOVER_TIMEOUT_SECS: u64 = 120;
pub const SERVICE_TIMEOUT_SECS: u64 = 180;

/// Scope of a quota query, mirroring `acct quota <target>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuotaTarget {
    #[default]
    All,
    Codex,
    Agy,
    Magpie,
}

impl QuotaTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Magpie => "magpie",
        }
    }
}

/// Codex directory filter, mirroring `acct quota --scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuotaScope {
    #[default]
    All,
    Headless,
    Desktop,
}

impl QuotaScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Headless => "headless",
            Self::Desktop => "desktop",
        }
    }
}

/// A parsed `acct --json` result plus the process exit code and redacted stderr.
#[derive(Debug, Clone)]
pub struct AcctResponse<T> {
    pub envelope: Envelope<T>,
    pub exit_code: Option<i32>,
    pub stderr: String,
}

impl<T> AcctResponse<T> {
    /// True when `acct` completed successfully and carried data.
    pub fn ok(&self) -> bool {
        self.exit_code == Some(ExitCode::Success as i32)
            && self.envelope.ok
            && self.envelope.error.is_none()
            && self.envelope.data.is_some()
    }

    /// One-line description of the reported error, if any.
    pub fn error_message(&self) -> Option<String> {
        self.envelope
            .error
            .as_ref()
            .map(|error| redact::redact_text(&format!("{}: {}", error.code, error.message), &[]))
    }
}

/// Client for one managed node.
pub struct AcctClient<'a, T: Transport + ?Sized> {
    transport: &'a T,
    node: ManagedNode,
    timeout_override: Option<u64>,
    config: Option<PathBuf>,
}

impl<'a, T: Transport + ?Sized> AcctClient<'a, T> {
    pub fn for_node(transport: &'a T, node: &ManagedNode) -> Self {
        Self {
            transport,
            node: node.clone(),
            timeout_override: None,
            config: None,
        }
    }

    /// Build a client for a bare target; the node id and name follow the endpoint.
    pub fn for_target(transport: &'a T, target: NodeTarget) -> Self {
        let endpoint = target.endpoint();
        Self {
            transport,
            node: ManagedNode::new(endpoint.clone(), endpoint, target),
            timeout_override: None,
            config: None,
        }
    }

    /// Override the timeout of every call made through this client.
    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_override = Some(timeout_secs.max(1));
        self
    }

    /// Pass `--config <path>` (the Magpie annotations file) to every call.
    ///
    /// Only meaningful for a machine that can see the same file, so callers inject it for
    /// [`NodeTarget::Local`] only.
    pub fn with_config(mut self, config: Option<PathBuf>) -> Self {
        self.config = config.filter(|path| !path.as_os_str().is_empty());
        self
    }

    pub fn node(&self) -> &ManagedNode {
        &self.node
    }

    fn timeout(&self, default: u64) -> u64 {
        self.timeout_override.unwrap_or(default)
    }

    /// Run `acct --json [--config <path>] <args>` and parse the envelope, whatever the exit
    /// code.
    pub fn call<D: DeserializeOwned>(
        &self,
        args: &[OsString],
        timeout_secs: u64,
    ) -> Result<AcctResponse<D>, TransportError> {
        Self::parse_response(args, self.exec(args, timeout_secs)?)
    }

    fn request(&self, args: &[OsString], timeout_secs: u64) -> ExecRequest {
        let mut request_args = Vec::with_capacity(args.len() + 3);
        request_args.push(OsString::from("--json"));
        // Global options precede the subcommand in the CLI contract.
        if let Some(config) = &self.config {
            push_flag(&mut request_args, "--config", config.as_os_str());
        }
        request_args.extend(args.iter().cloned());
        ExecRequest {
            args: request_args,
            acct_bin: self.node.acct_bin_path(),
            timeout_secs: Some(self.timeout(timeout_secs)),
        }
    }

    fn exec(&self, args: &[OsString], timeout_secs: u64) -> Result<ExecOutput, TransportError> {
        let request = self.request(args, timeout_secs);
        self.transport
            .exec_on(&self.node, &request)
            .map_err(TransportError::redacted)
    }

    fn parse_response<D: DeserializeOwned>(
        args: &[OsString],
        output: ExecOutput,
    ) -> Result<AcctResponse<D>, TransportError> {
        let stderr = output.stderr_text();
        let protocol_error = |message: &str| {
            TransportError::protocol(
                format!(
                    "{message} (exit code {:?}, stdout {} bytes)",
                    output.exit_code,
                    output.stdout.len()
                ),
                &stderr,
            )
        };
        let mut envelope = parse_envelope(&output.stdout).ok_or_else(|| {
            protocol_error("acct returned no JSON envelope on a single stdout line")
        })?;
        let expected = args
            .first()
            .and_then(|arg| arg.to_str())
            .filter(|arg| !arg.starts_with('-'));
        if envelope.schema_version != SCHEMA_VERSION
            || expected.is_some_and(|command| command != envelope.command)
        {
            return Err(protocol_error(
                "acct returned an unexpected schema version or command",
            ));
        }
        let consistent = match output.exit_code {
            Some(0) => envelope.ok && envelope.error.is_none() && envelope.data.is_some(),
            Some(1..=4) => !envelope.ok && envelope.error.is_some(),
            // The protocol allows partial results with data even when the CLI marks the envelope
            // as successful. The exit code still distinguishes them from complete success.
            Some(5) => envelope.data.is_some() && (envelope.ok != envelope.error.is_some()),
            _ => false,
        };
        if !consistent {
            return Err(protocol_error(
                "acct exit status and JSON envelope did not agree",
            ));
        }
        let data = envelope
            .data
            .take()
            .map(|mut data| {
                redact::redact_json(&mut data);
                serde_json::from_value(data)
                    .map_err(|_| protocol_error("acct returned unexpected JSON data"))
            })
            .transpose()?;
        if let Some(error) = &mut envelope.error {
            error.code = redact::redact_text(&error.code, &[]);
            error.message = redact::redact_text(&error.message, &[]);
            if let Some(details) = &mut error.details {
                redact::redact_json(details);
            }
        }
        let sanitize = |text: String| redact::redact_text(&text, &[]);
        Ok(AcctResponse {
            envelope: Envelope {
                schema_version: envelope.schema_version,
                command: sanitize(envelope.command),
                ok: envelope.ok,
                host: acct_protocol::HostInfo {
                    hostname: sanitize(envelope.host.hostname),
                    os: sanitize(envelope.host.os),
                    arch: sanitize(envelope.host.arch),
                },
                generated_at: sanitize(envelope.generated_at),
                warnings: envelope.warnings.into_iter().map(sanitize).collect(),
                error: envelope.error,
                data,
            },
            exit_code: output.exit_code,
            stderr,
        })
    }

    pub fn status(&self) -> Result<AcctResponse<StatusData>, TransportError> {
        self.call(&args(&["status"]), READ_TIMEOUT_SECS)
    }

    /// Older remote CLIs have separate status and account-list calls.
    pub(crate) fn overview(&self) -> Result<AcctResponse<StatusData>, TransportError> {
        let request = args(&["status", "--overview"]);
        let output = self.exec(&request, READ_TIMEOUT_SECS)?;
        if unsupported_flag(&output, "status", "--overview") {
            return self.status();
        }
        Self::parse_response(&request, output)
    }

    pub fn doctor(&self) -> Result<AcctResponse<DoctorData>, TransportError> {
        self.call(&args(&["doctor"]), READ_TIMEOUT_SECS)
    }

    pub fn quota(
        &self,
        target: QuotaTarget,
        accounts: &[String],
        scope: QuotaScope,
        offline: bool,
    ) -> Result<AcctResponse<QuotaData>, TransportError> {
        let (command, budget) = self.quota_command(target, accounts, scope, offline)?;
        self.call(&command, budget)
    }

    /// A legacy fallback could start Codex and query a different account.
    pub(crate) fn desktop_quota(
        &self,
        target: QuotaTarget,
        accounts: &[String],
        scope: QuotaScope,
        offline: bool,
    ) -> Result<AcctResponse<QuotaData>, TransportError> {
        if offline || target == QuotaTarget::Magpie {
            return self.quota(target, accounts, scope, offline);
        }
        let (mut command, budget) = self.quota_command(target, accounts, scope, false)?;
        command.push(OsString::from("--direct"));
        let output = self.exec(&command, budget)?;
        if unsupported_flag(&output, "quota", "--direct") {
            return Err(TransportError::invalid_target(format!(
                "此设备上的 acct 不支持直接查额，请更新至 {} 或更高版本",
                env!("CARGO_PKG_VERSION")
            )));
        }
        Self::parse_response(&command, output)
    }

    /// Query selected Magpie gateways. `None` means the CLI rejected the flag.
    pub(crate) fn quota_gateways(
        &self,
        gateways: &[String],
    ) -> Result<Option<AcctResponse<QuotaData>>, TransportError> {
        let (mut command, budget) =
            self.quota_command(QuotaTarget::Magpie, &[], QuotaScope::All, false)?;
        for gateway in gateways {
            push_flag(&mut command, "--gateway", gateway);
        }
        let output = self.exec(&command, budget)?;
        if unsupported_flag(&output, "quota", "--gateway") {
            return Ok(None);
        }
        Self::parse_response(&command, output).map(Some)
    }

    fn quota_command(
        &self,
        target: QuotaTarget,
        accounts: &[String],
        scope: QuotaScope,
        offline: bool,
    ) -> Result<(Vec<OsString>, u64), TransportError> {
        let mut command = args(&["quota", target.as_str()]);
        for account in accounts {
            push_flag(&mut command, "--account", validate_alias(account)?);
        }
        push_flag(&mut command, "--scope", scope.as_str());
        if offline {
            command.push(OsString::from("--offline"));
        }
        // Keep each per-account RPC call bounded well inside the outer process timeout so
        // multiple sequential accounts still return a complete JSON envelope in time.
        let budget = self.timeout(QUOTA_TIMEOUT_SECS);
        let per_account = budget
            .saturating_sub(QUOTA_TIMEOUT_MARGIN_SECS)
            .clamp(1, 30);
        push_flag(&mut command, "--timeout-secs", per_account.to_string());
        Ok((command, budget))
    }

    pub fn warmup_codex(
        &self,
        aliases: &[String],
        all: bool,
    ) -> Result<AcctResponse<WarmupData>, TransportError> {
        if all != aliases.is_empty() {
            return Err(TransportError::invalid_target("select aliases or --all"));
        }
        let mut command = args(&["warmup", "codex"]);
        if all {
            command.push(OsString::from("--all"));
        }
        for alias in aliases {
            command.push(OsString::from(validate_alias(alias)?));
        }
        self.call(&command, WARMUP_TIMEOUT_SECS)
    }

    pub fn jobs_list(
        &self,
        limit: Option<usize>,
    ) -> Result<AcctResponse<JobsListData>, TransportError> {
        let mut command = args(&["jobs", "list"]);
        if let Some(limit) = limit {
            push_flag(&mut command, "--limit", limit.to_string());
        }
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn jobs_resume(
        &self,
        job_id: &str,
        offline: bool,
    ) -> Result<AcctResponse<JobResumePlan>, TransportError> {
        let mut command = args(&["jobs", "resume", validate_value("job id", job_id)?]);
        if offline {
            command.push(OsString::from("--offline"));
        }
        self.call(&command, QUOTA_TIMEOUT_SECS)
    }

    pub fn wakeup_plan(
        &self,
        offline: bool,
    ) -> Result<AcctResponse<WakeupPlanData>, TransportError> {
        let mut command = args(&["wakeup", "plan"]);
        if offline {
            command.push(OsString::from("--offline"));
        }
        self.call(&command, QUOTA_TIMEOUT_SECS)
    }

    pub fn desktop_resume_plan(
        &self,
        target: &str,
    ) -> Result<AcctResponse<acct_protocol::DesktopResumePlan>, TransportError> {
        self.require_local()?;
        self.call(
            &args(&["jobs", "desktop-plan", validate_alias(target)?]),
            READ_TIMEOUT_SECS,
        )
    }

    pub fn desktop_resume(
        &self,
        target: &str,
        candidate: &acct_protocol::DesktopResumeCandidate,
    ) -> Result<AcctResponse<acct_protocol::DesktopResumeData>, TransportError> {
        self.require_local()?;
        self.call(
            &args(&[
                "jobs",
                "desktop-resume",
                validate_alias(target)?,
                "--thread",
                validate_value("thread ID", &candidate.thread_id)?,
                "--turn",
                validate_value("turn ID", &candidate.turn_id)?,
                "--confirmation",
                validate_value("selection", &candidate.confirmation)?,
            ]),
            READ_TIMEOUT_SECS,
        )
    }

    pub fn backup_list(
        &self,
    ) -> Result<AcctResponse<acct_protocol::BackupListData>, TransportError> {
        self.require_local()?;
        self.call(&args(&["backup", "list"]), READ_TIMEOUT_SECS)
    }

    pub fn backup_create(
        &self,
        provider: AccountProvider,
        passphrase: &str,
    ) -> Result<AcctResponse<acct_protocol::BackupData>, TransportError> {
        self.backup("create", provider_name(provider), passphrase)
    }

    pub fn backup_check(
        &self,
        name: &str,
        passphrase: &str,
    ) -> Result<AcctResponse<acct_protocol::BackupData>, TransportError> {
        self.backup("check", name, passphrase)
    }

    pub fn backup_restore(
        &self,
        name: &str,
        passphrase: &str,
    ) -> Result<AcctResponse<acct_protocol::BackupData>, TransportError> {
        self.backup("restore", name, passphrase)
    }

    fn require_local(&self) -> Result<(), TransportError> {
        if self.node.target != NodeTarget::Local {
            return Err(TransportError::UnsupportedTarget);
        }
        Ok(())
    }

    fn backup(
        &self,
        action: &str,
        argument: &str,
        passphrase: &str,
    ) -> Result<AcctResponse<acct_protocol::BackupData>, TransportError> {
        self.require_local()?;
        if !(12..=1024).contains(&passphrase.len())
            || passphrase.trim().is_empty()
            || passphrase.chars().any(char::is_control)
        {
            return Err(TransportError::invalid_target("invalid backup passphrase"));
        }
        let command = args(&[
            "backup",
            action,
            validate_value("backup selection", argument)?,
            "--passphrase-stdin",
        ]);
        let request = self.request(&command, READ_TIMEOUT_SECS);
        let mut output = self
            .transport
            .exec_local_with_stdin(&request, passphrase.as_bytes())
            .map_err(TransportError::redacted)?;
        output.stderr.clear();
        Self::parse_response(&command, output)
    }

    pub fn agy_retry_status(
        &self,
    ) -> Result<AcctResponse<acct_protocol::AgyRetrySettings>, TransportError> {
        self.call(&args(&["settings", "agy-retry"]), READ_TIMEOUT_SECS)
    }

    pub fn agy_retry_set(
        &self,
        enabled: bool,
        timeout_secs: u64,
    ) -> Result<AcctResponse<acct_protocol::AgyRetrySettings>, TransportError> {
        if !(1..=86_400).contains(&timeout_secs) {
            return Err(TransportError::invalid_target("invalid AGY retry timeout"));
        }
        let mut command = args(&["settings", "agy-retry"]);
        push_flag(&mut command, "--enabled", enabled.to_string());
        push_flag(&mut command, "--timeout-secs", timeout_secs.to_string());
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn schedule_warmup_status(
        &self,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        self.call(&args(&["schedule", "warmup", "status"]), READ_TIMEOUT_SECS)
    }

    pub fn schedule_warmup_enable(
        &self,
        interval_mins: Option<u32>,
        cron: Option<&str>,
        aliases: &[String],
        all: bool,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        self.schedule_warmup_enable_with_jitter(interval_mins, cron, aliases, all, 0)
    }

    pub fn schedule_warmup_enable_with_jitter(
        &self,
        interval_mins: Option<u32>,
        cron: Option<&str>,
        aliases: &[String],
        all: bool,
        jitter_mins: u32,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        if (all && !aliases.is_empty())
            || (interval_mins.is_some() && cron.is_some())
            || jitter_mins > 1440
            || interval_mins.is_some_and(|mins| mins <= jitter_mins)
        {
            return Err(TransportError::invalid_target(
                "invalid warmup schedule options",
            ));
        }
        let mut command = args(&["schedule", "warmup", "enable"]);
        if jitter_mins > 0 {
            push_flag(&mut command, "--jitter-mins", jitter_mins.to_string());
        }
        if let Some(mins) = interval_mins {
            push_flag(&mut command, "--interval-mins", mins.to_string());
        }
        if let Some(cron) = cron {
            push_flag(
                &mut command,
                "--cron",
                validate_value("cron expression", cron)?,
            );
        }
        for alias in aliases {
            push_flag(&mut command, "--accounts", validate_alias(alias)?);
        }
        if all {
            command.push(OsString::from("--all"));
        }
        self.call(&command, SCHEDULE_TIMEOUT_SECS)
    }

    pub fn schedule_warmup_disable(
        &self,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        self.call(
            &args(&["schedule", "warmup", "disable"]),
            SCHEDULE_TIMEOUT_SECS,
        )
    }

    pub fn accounts_list(
        &self,
        provider: Option<AccountProvider>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&["accounts", "list"]);
        if let Some(provider) = provider {
            command.push(OsString::from(provider_name(provider)));
        }
        let response: AcctResponse<AccountsData> = self.call(&command, READ_TIMEOUT_SECS)?;
        if matches!(response.envelope.data, Some(AccountsData::Action(_))) {
            return Err(TransportError::protocol(
                "acct accounts list returned an account action",
                &response.stderr,
            ));
        }
        Ok(response)
    }

    /// Use the provider's native browser flow. A remote node must use its own terminal.
    pub fn account_login(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        self.require_local()?;
        let mut command = args(&[
            "accounts",
            "login",
            provider_name(provider),
            validate_alias(alias)?,
        ]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", scope_name(scope));
        }
        let mut output = self.exec(&command, LOGIN_TIMEOUT_SECS)?;
        // Never expose one-time provider URLs, even for a malformed login response.
        output.stderr.clear();
        Self::parse_response(&command, output)
    }

    pub fn account_save_if_new(
        &self,
        provider: AccountProvider,
    ) -> Result<AcctResponse<acct_protocol::AutoSaveData>, TransportError> {
        self.call(
            &args(&["accounts", "save-if-new", provider_name(provider)]),
            READ_TIMEOUT_SECS,
        )
    }

    pub fn account_save(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&[
            "accounts",
            "save",
            provider_name(provider),
            validate_alias(alias)?,
        ]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", scope_name(scope));
        }
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn account_import(
        &self,
        provider: AccountProvider,
        path: &Path,
        alias: Option<&str>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&["accounts", "import", provider_name(provider)]);
        if path.as_os_str().is_empty()
            || path
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(u8::is_ascii_control)
        {
            return Err(TransportError::invalid_target(
                "invalid account import path",
            ));
        }
        if path.as_os_str().as_encoded_bytes().first() == Some(&b'-') {
            return Err(TransportError::invalid_target(
                "account import path starts with an option prefix",
            ));
        }
        command.push(path.as_os_str().to_owned());
        if let Some(alias) = alias {
            push_flag(&mut command, "--alias", validate_alias(alias)?);
        }
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn account_verify(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&[
            "accounts",
            "verify",
            provider_name(provider),
            validate_alias(alias)?,
        ]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", scope_name(scope));
        }
        let timeout = match provider {
            AccountProvider::Agy => AGY_VERIFY_TIMEOUT_SECS,
            AccountProvider::Codex => READ_TIMEOUT_SECS,
        };
        self.call(&command, timeout)
    }

    pub fn account_rename(
        &self,
        provider: AccountProvider,
        old: &str,
        new: &str,
        scope: Option<AccountScope>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&[
            "accounts",
            "rename",
            provider_name(provider),
            validate_alias(old)?,
            validate_alias(new)?,
        ]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", scope_name(scope));
        }
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn account_remove(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let mut command = args(&[
            "accounts",
            "remove",
            provider_name(provider),
            validate_alias(alias)?,
        ]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", scope_name(scope));
        }
        self.call(&command, READ_TIMEOUT_SECS)
    }

    pub fn switch_codex(
        &self,
        alias: &str,
        scope: Option<SwitchScope>,
        source_owner: Option<&str>,
        state_backend: Option<StateBackend>,
        dry_run: bool,
    ) -> Result<AcctResponse<SwitchData>, TransportError> {
        let mut command = args(&["switch", "codex", validate_alias(alias)?]);
        if let Some(scope) = scope {
            push_flag(&mut command, "--scope", switch_scope_name(scope));
        }
        if let Some(owner) = source_owner {
            push_flag(
                &mut command,
                "--source-owner",
                validate_value("source owner", owner)?,
            );
        }
        if let Some(backend) = state_backend {
            push_flag(&mut command, "--state-backend", state_backend_name(backend));
        }
        if dry_run {
            command.push(OsString::from("--dry-run"));
        }
        self.call(&command, SWITCH_TIMEOUT_SECS)
    }

    pub fn switch_agy(
        &self,
        alias: &str,
        force_stop_external: bool,
        dry_run: bool,
    ) -> Result<AcctResponse<SwitchData>, TransportError> {
        let mut command = args(&["switch", "agy", validate_alias(alias)?]);
        if force_stop_external {
            command.push(OsString::from("--force-stop-external"));
        }
        if dry_run {
            command.push(OsString::from("--dry-run"));
        }
        self.call(&command, SWITCH_TIMEOUT_SECS)
    }

    pub fn recover(
        &self,
        provider: Option<AccountProvider>,
    ) -> Result<AcctResponse<RecoverData>, TransportError> {
        let mut command = args(&["recover"]);
        if let Some(provider) = provider {
            command.push(OsString::from(provider_name(provider)));
        }
        self.call(&command, RECOVER_TIMEOUT_SECS)
    }

    pub fn service_agy(
        &self,
        action: ServiceAction,
        lines: Option<usize>,
    ) -> Result<AcctResponse<ServiceData>, TransportError> {
        let mut command = args(&["service", "agy", service_action_name(action)]);
        if let Some(lines) = lines {
            push_flag(&mut command, "--lines", lines.to_string());
        }
        self.call(&command, SERVICE_TIMEOUT_SECS)
    }

    pub fn service_codex(
        &self,
        action: ServiceAction,
    ) -> Result<AcctResponse<ServiceData>, TransportError> {
        self.call(
            &args(&["service", "codex", service_action_name(action)]),
            SERVICE_TIMEOUT_SECS,
        )
    }
}

fn unsupported_flag(output: &ExecOutput, command: &str, flag: &str) -> bool {
    output.exit_code == Some(ExitCode::ConfigOrArgError as i32)
        && match parse_envelope(&output.stdout) {
            Some(envelope) => {
                envelope.schema_version == SCHEMA_VERSION
                    && envelope.command == command
                    && !envelope.ok
                    && envelope.error.is_some_and(|error| {
                        error.code == error_codes::INVALID_ARGS
                            && error.message == "Unknown command or argument. Use --help for usage"
                    })
            }
            None => output
                .stderr_text()
                .contains(&format!("unexpected argument '{flag}'")),
        }
}

fn args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

/// Reject values that would parse as another option or smuggle control characters.
fn validate_value<'a>(label: &str, value: &'a str) -> Result<&'a str, TransportError> {
    let valid =
        !value.trim().is_empty() && !value.starts_with('-') && !value.chars().any(char::is_control);
    if valid {
        Ok(value)
    } else {
        Err(TransportError::invalid_target(format!("invalid {label}")))
    }
}

fn push_flag(command: &mut Vec<OsString>, flag: &str, value: impl Into<OsString>) {
    command.push(OsString::from(flag));
    command.push(value.into());
}

pub fn provider_name(provider: AccountProvider) -> &'static str {
    match provider {
        AccountProvider::Codex => "codex",
        AccountProvider::Agy => "agy",
    }
}

pub fn scope_name(scope: AccountScope) -> &'static str {
    match scope {
        AccountScope::Desktop => "desktop",
        AccountScope::Headless => "headless",
    }
}

pub fn switch_scope_name(scope: SwitchScope) -> &'static str {
    match scope {
        SwitchScope::Desktop => "desktop",
        SwitchScope::HeadlessDefault => "headless-default",
    }
}

pub fn state_backend_name(backend: StateBackend) -> &'static str {
    match backend {
        StateBackend::Sqlite => "sqlite",
        StateBackend::Json => "json",
    }
}

pub fn service_action_name(action: ServiceAction) -> &'static str {
    match action {
        ServiceAction::Status => "status",
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "restart",
        ServiceAction::Logs => "logs",
        ServiceAction::Upgrade => "upgrade",
        ServiceAction::EnableLinger => "enable-linger",
    }
}

/// Accept the single UTF-8 JSON line defined by the CLI contract.
fn parse_envelope(stdout: &[u8]) -> Option<Envelope<Value>> {
    let text = std::str::from_utf8(stdout).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.contains(['\r', '\n']) {
        return None;
    }
    serde_json::from_str(text).ok()
}

#[cfg(test)]
mod tests {
    use acct_protocol::{error_codes, ErrorInfo, ExitCode, HostInfo};
    use serde_json::json;

    use std::path::PathBuf;

    use super::*;
    use crate::test_support::{request_args, MockTransport};

    fn envelope(
        ok: bool,
        command: &str,
        data: serde_json::Value,
        error: Option<ErrorInfo>,
    ) -> String {
        json!({
            "schema_version": 1,
            "ok": ok,
            "command": command,
            "host": { "hostname": "fixture", "os": "linux", "arch": "x86_64" },
            "generated_at": "2026-12-10T06:00:00Z",
            "data": data,
            "warnings": [],
            "error": error,
        })
        .to_string()
    }

    fn node() -> ManagedNode {
        ManagedNode::new(
            "wsl-ubuntu",
            "Ubuntu",
            NodeTarget::Wsl {
                distribution: "Ubuntu".into(),
                user: None,
            },
        )
    }

    #[test]
    fn returns_the_envelope_of_a_partial_failure_with_its_exit_code() {
        let stdout = envelope(
            true,
            "quota",
            json!({ "codex": [], "agy": [], "magpie": null }),
            None,
        );
        let transport = MockTransport::static_output(
            ExitCode::PartialFailure as i32,
            &stdout,
            "one account failed",
        );
        let client = AcctClient::for_node(&transport, &node());
        let response = client
            .quota(QuotaTarget::All, &[], QuotaScope::All, false)
            .unwrap();
        assert_eq!(response.exit_code, Some(5));
        assert!(!response.ok());
        assert!(response.envelope.data.is_some());
        assert_eq!(response.stderr, "one account failed");
    }

    #[test]
    fn stderr_is_redacted_before_reaching_node_errors_and_technical_details() {
        let stderr = "OPENAI_API_KEY=sk-fixture-secret\nfailed ghp_fixture\nCODEX_ACCESS_TOKEN=fixture-value";
        let safe = "OPENAI_API_KEY=[hidden]\nfailed [hidden]\nCODEX_ACCESS_TOKEN=[hidden]";
        let stdout = envelope(
            true,
            "quota",
            json!({"codex": [], "agy": [], "magpie": null}),
            None,
        );
        let transport = MockTransport::static_output(5, &stdout, stderr);
        let response = AcctClient::for_node(&transport, &node())
            .quota(QuotaTarget::All, &[], QuotaScope::All, false)
            .unwrap();
        assert_eq!(response.stderr, safe);
        let outcome = crate::fleet::NodeCallOutcome::from_response(response);
        assert_eq!(outcome.error.as_deref(), Some(safe));
        assert_eq!(outcome.exit_code, Some(5));

        let transport = MockTransport::static_output(1, "not an envelope", stderr);
        let error = AcctClient::for_node(&transport, &node())
            .status()
            .unwrap_err();
        let details = error.technical_details();
        assert_eq!(details.stderr.as_deref(), Some(safe));
        assert!(!serde_json::to_string(&details).unwrap().contains("fixture"));
    }

    #[test]
    fn returns_preflight_and_credential_failures_as_parsed_envelopes() {
        for (code, exit_code, error_code) in [
            (
                "status",
                ExitCode::PreflightBlocked,
                error_codes::PREFLIGHT_BLOCKED,
            ),
            (
                "doctor",
                ExitCode::CredentialInvalid,
                error_codes::CREDENTIAL_INVALID,
            ),
        ] {
            let stdout = envelope(
                false,
                code,
                json!(null),
                Some(ErrorInfo {
                    code: error_code.into(),
                    message: "blocked".into(),
                    details: Some(json!({ "pids": [1] })),
                }),
            );
            let transport = MockTransport::static_output(exit_code as i32, &stdout, "");
            let client = AcctClient::for_node(&transport, &node());
            let (exit, ok, message) = match code {
                "status" => {
                    let response = client.status().unwrap();
                    (response.exit_code, response.ok(), response.error_message())
                }
                _ => {
                    let response = client.doctor().unwrap();
                    (response.exit_code, response.ok(), response.error_message())
                }
            };
            assert_eq!(exit, Some(exit_code as i32));
            assert!(!ok);
            assert_eq!(
                message.as_deref(),
                Some(format!("{error_code}: blocked").as_str())
            );
        }
    }

    #[test]
    fn reports_unparsable_stdout_as_a_redacted_protocol_error() {
        let transport = MockTransport::static_output(
            1,
            "access_token=fixture-secret\nnot json",
            "Authorization: Bearer fixture-token",
        );
        let client = AcctClient::for_node(&transport, &node());
        let error = client.status().expect_err("stdout is not an envelope");
        let message = error.to_string();
        assert!(!message.contains("fixture-secret"), "{message}");
        match error {
            TransportError::Protocol { message, stderr } => {
                assert!(message.contains("stdout "));
                assert!(!message.contains("not json"));
                assert_eq!(stderr, "Authorization: Bearer [hidden]");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn rejects_stdout_noise_multiple_envelopes_and_inconsistent_metadata() {
        let stdout = envelope(true, "doctor", json!({ "checks": [] }), None);
        for (exit, reply) in [
            (0, format!("banner\n{stdout}\n")),
            (0, format!("{stdout}\ntrailing diagnostic")),
            (0, format!("{stdout}\n{stdout}")),
            (
                0,
                stdout.replace("\"schema_version\":1", "\"schema_version\":2"),
            ),
            (
                0,
                stdout.replace("\"command\":\"doctor\"", "\"command\":\"status\""),
            ),
            (3, stdout.clone()),
            (4, stdout.clone()),
            (255, stdout.clone()),
        ] {
            let transport = MockTransport::static_output(exit, &reply, "");
            assert!(AcctClient::for_node(&transport, &node()).doctor().is_err());
        }
        let framed = format!("\u{feff}{stdout}\r\n");
        let transport = MockTransport::static_output(0, &framed, "");
        assert!(AcctClient::for_node(&transport, &node())
            .doctor()
            .unwrap()
            .ok());
        let mut malformed = stdout.into_bytes();
        malformed[2] = 0xff;
        assert!(parse_envelope(&malformed).is_none());
    }

    #[test]
    fn redacts_nested_diagnostics_before_returning_typed_data() {
        let stdout = envelope(
            false,
            "quota",
            json!({
                "codex": [],
                "agy": [],
                "magpie": {
                    "gateway": "https://user:fixture-a@example.invalid/api?opaque=fixture-b",
                    "models": [],
                    "quotas": [],
                    "annotations": [],
                    "error": { "code": "IO_ERROR", "message": "access_token=fixture-c",
                               "details": {"cookie": ["fixture-d"], "id_token": "fixture-e"} }
                }
            }),
            Some(ErrorInfo {
                code: "PARTIAL_FAILURE".into(),
                message: "Authorization: Digest fixture-f".into(),
                details: Some(json!({"refresh_token": "fixture-g", "safe": "keep me"})),
            }),
        );
        let transport =
            MockTransport::static_output(5, &stdout, "https://example.invalid/#opaque=fixture-h");
        let response = AcctClient::for_node(&transport, &node())
            .quota(QuotaTarget::All, &[], QuotaScope::All, false)
            .unwrap();
        assert!(!response.ok());
        assert_eq!(response.exit_code, Some(5));
        assert!(response.envelope.data.is_some());
        let printable = format!("{response:?}");
        assert!(!printable.contains("fixture-"));
        assert!(printable.contains("keep me"));
    }

    #[test]
    fn preserves_a_safe_action_url_and_still_redacts_credentials() {
        let action_url = "https://accounts.google.com/o/oauth2/auth?continue=https%3A%2F%2Fantigravity.google.com%2F&hl=en&pli=1";
        let stdout = envelope(
            false,
            "accounts",
            json!({
                "action": "save",
                "provider": "agy",
                "alias": "work",
                "verified": false,
                "action_url": action_url,
            }),
            Some(ErrorInfo {
                code: "LOGIN_REQUIRED".into(),
                message: "Bearer fixture-token".into(),
                details: Some(json!({ "access_token": "fixture-secret" })),
            }),
        );
        let transport = MockTransport::static_output(1, &stdout, "Authorization: Bearer fixture");
        let response = AcctClient::for_node(&transport, &node())
            .account_save(AccountProvider::Agy, "work", None)
            .unwrap();
        let printable = format!("{response:?}");
        assert!(!printable.contains("fixture-token"), "{printable}");
        assert!(!printable.contains("fixture-secret"), "{printable}");
        assert!(printable.contains("Bearer [hidden]"), "{printable}");
        assert!(
            printable.contains(action_url),
            "the followable link survives redaction"
        );
        match response.envelope.data {
            Some(AccountsData::Action(action)) => {
                assert_eq!(action.action_url.as_deref(), Some(action_url));
            }
            other => panic!("unexpected data: {other:?}"),
        }
    }

    #[test]
    fn typed_commands_do_not_forward_user_values_as_options() {
        let transport = MockTransport::static_output(0, "{}", "");
        let client = AcctClient::for_node(&transport, &node());
        assert!(client.warmup_codex(&["--all".into()], false).is_err());
        assert!(client
            .switch_agy("--force-stop-external", false, false)
            .is_err());
        assert!(client
            .account_import(AccountProvider::Agy, Path::new("--help"), None)
            .is_err());
        assert!(client
            .schedule_warmup_enable(None, Some("--all"), &[], false)
            .is_err());
        assert!(client
            .schedule_warmup_enable(None, None, &["--all".into()], false)
            .is_err());
        assert!(client.jobs_resume("--offline", false).is_err());
        assert!(client.jobs_resume("  ", false).is_err());
        for invalid in ["", "a\nb"] {
            assert!(client
                .switch_codex("work", None, Some(invalid), None, false)
                .is_err());
            assert!(client
                .account_import(AccountProvider::Agy, Path::new(invalid), None)
                .is_err());
        }
        assert!(client.warmup_codex(&[], false).is_err());
        assert!(client.warmup_codex(&["work".into()], true).is_err());
        assert!(client.warmup_codex(&["  ".into()], false).is_err());
        assert!(client
            .schedule_warmup_enable(Some(1), Some("0 * * * *"), &[], false)
            .is_err());
        assert!(client
            .schedule_warmup_enable(None, None, &["work".into()], true)
            .is_err());
        assert!(client
            .schedule_warmup_enable(Some(0), None, &[], true)
            .is_err());
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn builds_the_documented_arguments_for_every_command() {
        let transport = MockTransport::static_output(0, "{\"schema_version\":1}", "");
        let client = AcctClient::for_node(&transport, &node());
        let _ = client.status();
        let _ = client.doctor();
        let _ = client.quota(
            QuotaTarget::Codex,
            &["primary".into(), "secondary".into()],
            QuotaScope::Headless,
            true,
        );
        let _ = client.warmup_codex(&["primary".into()], false);
        let _ = client.jobs_list(Some(5));
        let _ = client.accounts_list(Some(AccountProvider::Agy));
        let _ = client.account_save(
            AccountProvider::Codex,
            "primary",
            Some(AccountScope::Headless),
        );
        let _ = client.account_import(
            AccountProvider::Codex,
            Path::new("/tmp/auth.json"),
            Some("imported"),
        );
        let _ = client.account_verify(AccountProvider::Agy, "active", None);
        let _ = client.account_rename(AccountProvider::Agy, "old", "new", None);
        let _ = client.account_remove(AccountProvider::Codex, "primary", None);
        let _ = client.switch_codex(
            "primary",
            Some(SwitchScope::HeadlessDefault),
            Some("owner"),
            Some(StateBackend::Sqlite),
            true,
        );
        let _ = client.switch_agy("active", true, true);
        let _ = client.recover(Some(AccountProvider::Agy));
        let _ = client.service_agy(ServiceAction::Logs, Some(200));
        let _ = client.service_codex(ServiceAction::EnableLinger);

        let calls = transport.calls();
        let args = calls
            .iter()
            .map(|(_, request)| {
                request
                    .args
                    .iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(args[0], ["--json", "status"]);
        assert_eq!(args[1], ["--json", "doctor"]);
        assert_eq!(
            args[2],
            [
                "--json",
                "quota",
                "codex",
                "--account",
                "primary",
                "--account",
                "secondary",
                "--scope",
                "headless",
                "--offline",
                "--timeout-secs",
                "30"
            ]
        );
        assert_eq!(args[3], ["--json", "warmup", "codex", "primary"]);
        assert_eq!(args[4], ["--json", "jobs", "list", "--limit", "5"]);
        assert_eq!(args[5], ["--json", "accounts", "list", "agy"]);
        assert_eq!(
            args[6],
            ["--json", "accounts", "save", "codex", "primary", "--scope", "headless"]
        );
        assert_eq!(
            args[7],
            [
                "--json",
                "accounts",
                "import",
                "codex",
                "/tmp/auth.json",
                "--alias",
                "imported"
            ]
        );
        assert_eq!(args[8], ["--json", "accounts", "verify", "agy", "active"]);
        assert_eq!(
            args[9],
            ["--json", "accounts", "rename", "agy", "old", "new"]
        );
        assert_eq!(
            args[10],
            ["--json", "accounts", "remove", "codex", "primary"]
        );
        assert_eq!(
            args[11],
            [
                "--json",
                "switch",
                "codex",
                "primary",
                "--scope",
                "headless-default",
                "--source-owner",
                "owner",
                "--state-backend",
                "sqlite",
                "--dry-run"
            ]
        );
        assert_eq!(
            args[12],
            [
                "--json",
                "switch",
                "agy",
                "active",
                "--force-stop-external",
                "--dry-run"
            ]
        );
        assert_eq!(args[13], ["--json", "recover", "agy"]);
        assert_eq!(
            args[14],
            ["--json", "service", "agy", "logs", "--lines", "200"]
        );
        assert_eq!(args[15], ["--json", "service", "codex", "enable-linger"]);
        assert!(calls.iter().all(|(target, _)| *target == node().target));
    }

    #[test]
    fn builds_the_schedule_wakeup_and_resume_arguments() {
        let transport = MockTransport::static_output(0, "{\"schema_version\":1}", "");
        let client = AcctClient::for_node(&transport, &node());
        let _ = client.schedule_warmup_status();
        let _ = client.schedule_warmup_enable(Some(240), None, &[], false);
        let _ = client.schedule_warmup_enable(
            None,
            Some("0 9-17 * * 1"),
            &["primary".into(), "secondary".into()],
            false,
        );
        let _ = client.schedule_warmup_enable(None, None, &[], true);
        let _ = client.schedule_warmup_disable();
        let _ = client.jobs_resume("job-1", true);
        let _ = client.wakeup_plan(true);

        let args = transport
            .requests()
            .iter()
            .map(|(_, request)| request_args(request))
            .collect::<Vec<_>>();
        assert_eq!(args[0], ["--json", "schedule", "warmup", "status"]);
        assert_eq!(
            args[1],
            [
                "--json",
                "schedule",
                "warmup",
                "enable",
                "--interval-mins",
                "240"
            ]
        );
        assert_eq!(
            args[2],
            [
                "--json",
                "schedule",
                "warmup",
                "enable",
                "--cron",
                "0 9-17 * * 1",
                "--accounts",
                "primary",
                "--accounts",
                "secondary"
            ]
        );
        assert_eq!(args[3], ["--json", "schedule", "warmup", "enable", "--all"]);
        assert_eq!(args[4], ["--json", "schedule", "warmup", "disable"]);
        assert_eq!(args[5], ["--json", "jobs", "resume", "job-1", "--offline"]);
        assert_eq!(args[6], ["--json", "wakeup", "plan", "--offline"]);
        let timeouts = transport
            .calls()
            .into_iter()
            .map(|(_, request)| request.timeout_secs)
            .collect::<Vec<_>>();
        assert_eq!(timeouts[0], Some(READ_TIMEOUT_SECS));
        assert_eq!(timeouts[1], Some(SCHEDULE_TIMEOUT_SECS));
        assert_eq!(timeouts[5], Some(QUOTA_TIMEOUT_SECS));
        assert_eq!(timeouts[6], Some(QUOTA_TIMEOUT_SECS));
    }

    #[test]
    fn forwards_an_explicit_account_scope_and_a_configured_annotations_file() {
        let transport = MockTransport::static_output(0, "{\"schema_version\":1}", "");
        let client = AcctClient::for_node(&transport, &node())
            .with_config(Some(PathBuf::from("C:\\annotations.toml")));
        let _ = client.account_verify(
            AccountProvider::Codex,
            "shared",
            Some(AccountScope::Desktop),
        );
        let _ = client.account_rename(
            AccountProvider::Codex,
            "shared",
            "renamed",
            Some(AccountScope::Headless),
        );
        let _ = client.account_remove(
            AccountProvider::Codex,
            "shared",
            Some(AccountScope::Desktop),
        );
        assert_eq!(
            transport
                .requests()
                .iter()
                .map(|(_, request)| request_args(request))
                .collect::<Vec<_>>(),
            [
                vec![
                    "--json",
                    "--config",
                    "C:\\annotations.toml",
                    "accounts",
                    "verify",
                    "codex",
                    "shared",
                    "--scope",
                    "desktop",
                ],
                vec![
                    "--json",
                    "--config",
                    "C:\\annotations.toml",
                    "accounts",
                    "rename",
                    "codex",
                    "shared",
                    "renamed",
                    "--scope",
                    "headless",
                ],
                vec![
                    "--json",
                    "--config",
                    "C:\\annotations.toml",
                    "accounts",
                    "remove",
                    "codex",
                    "shared",
                    "--scope",
                    "desktop",
                ],
            ]
        );
    }

    #[test]
    fn verify_allows_time_for_native_refresh_retries_and_respects_overrides() {
        let transport = MockTransport::static_output(1, "{}", "");
        let client = AcctClient::for_node(&transport, &node());
        let _ = client.account_verify(AccountProvider::Agy, "work", None);
        let _ = client.account_verify(AccountProvider::Codex, "work", None);
        let _ = client
            .with_timeout(7)
            .account_verify(AccountProvider::Agy, "work", None);
        let timeouts: Vec<_> = transport
            .requests()
            .into_iter()
            .map(|(_, request)| request.timeout_secs)
            .collect();
        assert_eq!(timeouts, [Some(180), Some(30), Some(7)]);
    }

    #[test]
    fn local_browser_login_suppresses_prompts_and_rejects_remote_nodes() {
        let transport = MockTransport::static_output(
            1,
            "bad response",
            "https://example.test/login?private=code",
        );
        let local = ManagedNode::new("local", "Local", NodeTarget::Local);
        let client = AcctClient::for_node(&transport, &local);
        let error = client
            .account_login(AccountProvider::Agy, "test", None)
            .unwrap_err();
        assert!(matches!(error, TransportError::Protocol { ref stderr, .. } if stderr.is_empty()));
        assert!(matches!(
            AcctClient::for_node(&transport, &node()).account_login(
                AccountProvider::Agy,
                "test",
                None
            ),
            Err(TransportError::UnsupportedTarget)
        ));
        let calls = transport.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            request_args(&calls[0].1),
            ["--json", "accounts", "login", "agy", "test"]
        );
        assert_eq!(calls[0].1.timeout_secs, Some(300));
    }

    #[test]
    fn quota_leaves_head_room_inside_the_process_timeout() {
        let transport = MockTransport::static_output(
            0,
            &envelope(
                true,
                "quota",
                json!({ "codex": [], "agy": [], "magpie": null }),
                None,
            ),
            "",
        );
        let client = AcctClient::for_node(&transport, &node()).with_timeout(45);
        let _ = client.quota(QuotaTarget::Codex, &[], QuotaScope::All, true);
        let (_, request) = &transport.requests()[0];
        assert_eq!(request.timeout_secs, Some(45));
        assert!(request.args.iter().any(|arg| arg == "--timeout-secs"));
        assert!(request.args.iter().any(|arg| arg == "30"));
    }

    #[test]
    fn carries_the_node_executable_and_timeout_into_every_request() {
        let transport = MockTransport::static_output(0, "{\"schema_version\":1}", "");
        let mut node = node();
        node.acct_bin = Some("/opt/acct".into());
        let client = AcctClient::for_node(&transport, &node);
        let _ = client.status();
        let (_, request) = &transport.requests()[0];
        assert_eq!(request.acct_bin, Some(PathBuf::from("/opt/acct")));
        assert_eq!(request.timeout_secs, Some(READ_TIMEOUT_SECS));
    }

    #[test]
    fn names_map_to_the_cli_vocabulary() {
        assert_eq!(provider_name(AccountProvider::Agy), "agy");
        assert_eq!(scope_name(AccountScope::Headless), "headless");
        assert_eq!(
            switch_scope_name(SwitchScope::HeadlessDefault),
            "headless-default"
        );
        assert_eq!(state_backend_name(StateBackend::Json), "json");
        assert_eq!(service_action_name(ServiceAction::Upgrade), "upgrade");
        assert_eq!(
            service_action_name(ServiceAction::EnableLinger),
            "enable-linger"
        );
        assert_eq!(QuotaTarget::Magpie.as_str(), "magpie");
        assert_eq!(QuotaScope::Desktop.as_str(), "desktop");
    }

    #[test]
    fn response_helpers_report_status_and_errors() {
        let host = HostInfo {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
        };
        let envelope = Envelope::<QuotaData>::success(
            "quota",
            host.clone(),
            "2026-12-10T06:00:00Z",
            QuotaData::default(),
        );
        let response = AcctResponse {
            envelope,
            exit_code: Some(0),
            stderr: String::new(),
        };
        assert!(response.ok());
        assert_eq!(response.error_message(), None);

        let failed = AcctResponse::<QuotaData> {
            envelope: Envelope::failure(
                "quota",
                host,
                "2026-12-10T06:00:00Z",
                ErrorInfo {
                    code: "PARTIAL_FAILURE".into(),
                    message: "one failed".into(),
                    details: None,
                },
                None,
            ),
            exit_code: Some(5),
            stderr: String::new(),
        };
        assert!(!failed.ok());
        assert_eq!(
            failed.error_message().as_deref(),
            Some("PARTIAL_FAILURE: one failed")
        );
    }
}
