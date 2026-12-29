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
    error_codes, AccountProvider, AccountScope, AccountsData, AgyIntentLayout,
    AgySwitchIntentInspection, AgySwitchIntentReceipt, AgySwitchIntentRequest, DoctorData,
    Envelope, ExitCode, JobResumePlan, JobsListData, QuotaData, RecoverData, ScheduleWarmupData,
    ServiceAction, ServiceData, StateBackend, StatusData, SwitchData, SwitchIntentInspection,
    SwitchIntentReceipt, SwitchIntentRequest, SwitchScope, WakeupPlanData, WarmupData,
    SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{
    evidence::{self, CallCertainty, CallEvidence, CallStage},
    redact,
    terminal::{login_attempt_args, login_intent_args, validate_alias},
    ExecOutput, ExecRequest, ManagedNode, NodeTarget, Transport, TransportError,
};

/// Timeout for read-only calls.
pub const READ_TIMEOUT_SECS: u64 = 30;
pub(crate) const INVALID_AGY_PROVIDER_ERROR: &str = "acct returned an invalid AGY provider error";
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

/// A native warmup cadence, independent of the reviewed target selection.
pub enum WarmupCadence<'a> {
    Periodic {
        interval_mins: Option<u32>,
        cron: Option<&'a str>,
    },
    AfterReset,
}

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
    pub evidence: Vec<CallEvidence>,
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
            local_handoff: false,
        }
    }

    fn call_local_handoff<D: DeserializeOwned>(
        &self,
        args: &[OsString],
        timeout_secs: u64,
    ) -> Result<AcctResponse<D>, TransportError> {
        self.require_local()?;
        let mut args = args.to_vec();
        args.push(OsString::from("--local-handoff"));
        let mut request = self.request(&args, timeout_secs);
        request.local_handoff = true;
        let output = self.exec_request(&args, &request)?;
        if unsupported_flag(
            &output,
            args.first().and_then(|v| v.to_str()).unwrap_or(""),
            "--local-handoff",
        ) || unsupported_flag(
            &output,
            args.first().and_then(|v| v.to_str()).unwrap_or(""),
            "--require-resume-lease",
        ) {
            return Err(Self::unsupported_response(
                &args, &output,
                TransportError::invalid_target("The configured acct does not support verified local task lifecycle handoff; update the matching CLI before requesting start or resume"),
            ));
        }
        Self::parse_response(&args, output)
    }

    fn exec(&self, args: &[OsString], timeout_secs: u64) -> Result<ExecOutput, TransportError> {
        let request = self.request(args, timeout_secs);
        self.exec_request(args, &request)
    }

    fn exec_request(
        &self,
        args: &[OsString],
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        self.node.target.validate().map_err(|error| {
            let proof = CallEvidence::failed_attempt(evidence::command_label(args), &error, true);
            error.with_evidence(vec![proof])
        })?;
        self.transport
            .exec_on(&self.node, request)
            .map_err(|error| {
                // A generic transport failure (even an I/O or route-looking
                // error) does not prove that the remote side never started.
                let command = evidence::command_label(args);
                match error {
                    // Transport may have classified a trust failure before
                    // redaction. Label that actual receipt, don't duplicate it.
                    TransportError::Call {
                        error,
                        mut evidence,
                    } if !evidence.is_empty() => {
                        for proof in &mut evidence {
                            if proof.command.is_none() {
                                proof.command = command.clone();
                            }
                        }
                        TransportError::Call { error, evidence }.redacted()
                    }
                    error => {
                        let proof = CallEvidence::failed_attempt(command, &error, false);
                        error.redacted().with_evidence(vec![proof])
                    }
                }
            })
    }

    fn unsupported_response(
        args: &[OsString],
        output: &ExecOutput,
        error: TransportError,
    ) -> TransportError {
        let mut proof = match Self::parse_response::<Value>(args, output.clone()) {
            Ok(mut response) => response.evidence.remove(0),
            Err(_) => CallEvidence::invalid_response(
                evidence::command_label(args),
                output.exit_code,
                evidence::now(),
                None,
            ),
        };
        // The CLI parser explicitly refused the argument. No business
        // operation was dispatched; the parser response is still an actual call.
        proof.certainty = CallCertainty::NotDispatched;
        proof.stage = CallStage::Response;
        if proof
            .error
            .as_ref()
            .is_none_or(|e| e.code == "TRANSPORT_RESPONSE_UNVERIFIED")
        {
            proof.error = Some(evidence::fixed_error(
                "UNSUPPORTED_ARGUMENT",
                "The CLI rejected the requested argument before executing the operation",
            ));
        }
        error.with_evidence(vec![proof])
    }

    fn parse_response<D: DeserializeOwned>(
        args: &[OsString],
        output: ExecOutput,
    ) -> Result<AcctResponse<D>, TransportError> {
        let stderr = output.stderr_text();
        let received_at = evidence::now();
        let command = evidence::command_label(args);
        let protocol_error =
            |message: &str, envelope: Option<&Envelope<Value>>, host_valid: bool| {
                let mut proof = CallEvidence::invalid_response(
                    command.clone(),
                    output.exit_code,
                    received_at.clone(),
                    envelope,
                );
                if !host_valid {
                    proof.host = None;
                }
                TransportError::protocol(
                    format!(
                        "{message} (exit code {:?}, stdout {} bytes)",
                        output.exit_code,
                        output.stdout.len()
                    ),
                    &stderr,
                )
                .with_evidence(vec![proof])
            };
        let mut envelope = parse_envelope(&output.stdout).ok_or_else(|| {
            protocol_error(
                "acct returned no JSON envelope on a single stdout line",
                None,
                false,
            )
        })?;
        let sanitize = |text: String| redact::redact_text(&text, &[]);
        envelope.host.hostname = sanitize(envelope.host.hostname);
        envelope.host.os = sanitize(envelope.host.os);
        envelope.host.arch = sanitize(envelope.host.arch);
        let timestamp_valid = evidence::valid_timestamp(&envelope.generated_at);
        if !timestamp_valid {
            // Do not propagate arbitrary remote text in a purported time.
            envelope.generated_at.clear();
        }
        envelope.warnings = envelope.warnings.into_iter().map(sanitize).collect();
        envelope.error = envelope.error.take().map(evidence::safe_error);
        // A malformed digest is neither a strong context nor a legitimate
        // legacy response. Reject it instead of downgrading it or printing it.
        let host_valid = valid_host_context(&envelope.host);
        let expected = args
            .first()
            .and_then(|arg| arg.to_str())
            .filter(|arg| !arg.starts_with('-'));
        if envelope.schema_version != SCHEMA_VERSION
            || expected.is_some_and(|command| command != envelope.command)
            || !host_valid
        {
            return Err(protocol_error(
                "acct returned an unexpected schema version, command or host context",
                Some(&envelope),
                host_valid,
            ));
        }
        if !timestamp_valid {
            return Err(protocol_error(
                "acct returned an invalid response timestamp",
                Some(&envelope),
                true,
            ));
        }
        let consistent = match output.exit_code {
            Some(0) => envelope.ok && envelope.error.is_none() && envelope.data.is_some(),
            Some(1..=4) => !envelope.ok && envelope.error.is_some(),
            // A partial result can carry both data and a typed failure.
            Some(5) => envelope.data.is_some() && (envelope.ok != envelope.error.is_some()),
            _ => false,
        };
        if !consistent {
            return Err(protocol_error(
                "acct exit status and JSON envelope did not agree",
                Some(&envelope),
                true,
            ));
        }
        let data = envelope
            .data
            .take()
            .map(|mut data| {
                redact::redact_json(&mut data);
                serde_json::from_value(data).map_err(|_| {
                    protocol_error("acct returned unexpected JSON data", Some(&envelope), true)
                })
            })
            .transpose()?;
        let proof = CallEvidence::response(command, &envelope, output.exit_code, received_at);
        Ok(AcctResponse {
            envelope: Envelope {
                schema_version: envelope.schema_version,
                command: sanitize(envelope.command),
                ok: envelope.ok,
                host: envelope.host,
                generated_at: envelope.generated_at,
                warnings: envelope.warnings,
                error: envelope.error,
                data,
            },
            exit_code: output.exit_code,
            stderr,
            evidence: vec![proof],
        })
    }

    pub fn status(&self) -> Result<AcctResponse<StatusData>, TransportError> {
        Self::validate_status_response(self.call(&args(&["status"]), READ_TIMEOUT_SECS)?, false)
    }

    fn semantic_response_error(
        message: &str,
        stderr: &str,
        command: &str,
        mut evidence: Vec<CallEvidence>,
    ) -> TransportError {
        if let Some(actual) = evidence
            .iter_mut()
            .rev()
            .find(|proof| proof.source == evidence::CallSource::Actual)
        {
            actual.certainty = CallCertainty::Uncertain;
            actual.stage = CallStage::Decode;
        }
        evidence.push(CallEvidence::derived(
            CallCertainty::Uncertain,
            CallStage::Decode,
            Some(command),
            Some(evidence::fixed_error(
                "TRANSPORT_RESPONSE_UNVERIFIED",
                message,
            )),
        ));
        TransportError::protocol(message, stderr).with_evidence(evidence)
    }

    fn validate_status_response(
        mut response: AcctResponse<StatusData>,
        provider_errors: bool,
    ) -> Result<AcctResponse<StatusData>, TransportError> {
        let accept_provider_error = provider_errors && response.ok();
        if let Some(status) = response.envelope.data.as_mut() {
            if let Some(error) = &status.providers.agy.error {
                // A partial provider roster is only part of the successful, explicit opt-in protocol.
                if !accept_provider_error {
                    return Err(Self::semantic_response_error(
                        INVALID_AGY_PROVIDER_ERROR,
                        "",
                        "status",
                        response.evidence.clone(),
                    ));
                }
                let safe = acct_protocol::agy_status_error_with_details(
                    &error.code,
                    error.details.as_ref(),
                )
                .ok_or_else(|| {
                    Self::semantic_response_error(
                        INVALID_AGY_PROVIDER_ERROR,
                        "",
                        "status",
                        response.evidence.clone(),
                    )
                })?;
                status.providers.agy.error = Some(safe);
                status.providers.agy.active = None;
                if let Some(accounts) = &mut status.accounts {
                    accounts.retain(|account| account.provider != AccountProvider::Agy);
                }
            }
        }
        Ok(response)
    }

    /// The fleet negotiates only a provider-isolated, disk/read status. An
    /// older CLI is not queried with broader status or account commands.
    pub fn overview_independent(&self) -> Result<AcctResponse<StatusData>, TransportError> {
        const LABEL: &str = "status independent overview";
        let request = args(&["status", "--overview", "--independent-providers"]);
        let output = self.exec(&request, READ_TIMEOUT_SECS)?;
        if unsupported_flag(&output, "status", "--independent-providers") {
            return Err(Self::unsupported_response(&request, &output, TransportError::invalid_target(
                "The device acct does not support provider-isolated status; update it before reading providers",
            )));
        }
        let mut response: AcctResponse<StatusData> = Self::parse_response(&request, output)?;
        let strong = Self::strong_actual_read(&response, LABEL);
        let host = response.envelope.host.clone();
        let valid = if response.ok() {
            response.envelope.data.as_mut().is_some_and(|status| {
                if !acct_protocol::valid_independent_overview(status)
                    || !host.evidence.as_ref().is_some_and(|evidence| {
                        status.cli_version.as_deref() == Some(evidence.acct_version.as_str())
                    })
                {
                    return false;
                }
                let marker = status
                    .independent_providers
                    .as_ref()
                    .expect("validated marker");
                let rows = status.accounts.as_ref().expect("validated rows");
                if [AccountProvider::Codex, AccountProvider::Agy]
                    .into_iter()
                    .any(|provider| {
                        let rows = rows
                            .iter()
                            .filter(|row| row.provider == provider)
                            .cloned()
                            .collect::<Vec<_>>();
                        !valid_scoped_rows(provider, &host, &rows)
                    })
                {
                    return false;
                }
                // The marker is authoritative about whether the roster is known.
                // Only canonical typed AGY credential detail may supplement it.
                if let Some(problem) = marker.agy.roster_problem {
                    let fallback =
                        acct_protocol::provider_read_problem_error(AccountProvider::Agy, problem);
                    let canonical = status
                        .providers
                        .agy
                        .error
                        .as_ref()
                        .filter(|error| {
                            error.code == fallback.code
                                && matches!(
                                    problem,
                                    acct_protocol::ProviderReadProblem::StorageConflict
                                        | acct_protocol::ProviderReadProblem::SessionUnavailable
                                        | acct_protocol::ProviderReadProblem::InvalidCredential
                                )
                        })
                        .and_then(|error| {
                            acct_protocol::agy_status_error_with_details(
                                &error.code,
                                error.details.as_ref(),
                            )
                        });
                    status.providers.agy.error = Some(canonical.unwrap_or(fallback));
                } else if status.providers.agy.error.is_some() {
                    return false;
                }
                // The protocol already validates the exact safe Magpie
                // unknown marker. Preserve it unchanged for future merges.
                if marker.agy.processes == acct_protocol::ReadKnowledge::Known {
                    let windows = host.os.eq_ignore_ascii_case("windows");
                    if status.processes.iter().any(|process| {
                        (windows && process.name == "antigravity-cli-daemon.service")
                            || (!windows
                                && matches!(
                                    process.name.as_str(),
                                    "antigravity-desktop" | "language_server"
                                ))
                    }) {
                        return false;
                    }
                }
                true
            })
        } else {
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        if !strong || !valid {
            return Err(Self::semantic_response_error(
                "The provider-isolated status or host context could not be verified; update or inspect the selected device",
                "", LABEL, response.evidence,
            ));
        }
        Ok(response)
    }

    /// Exactly one provider's on-disk account roster. No fallback to a native
    /// provider status or a combined list.
    pub fn accounts_list_disk(
        &self,
        provider: AccountProvider,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        let label = match provider {
            AccountProvider::Codex => "accounts list codex disk-only",
            AccountProvider::Agy => "accounts list agy disk-only",
        };
        let request = args(&["accounts", "list", provider_name(provider), "--disk-only"]);
        let output = self.exec(&request, READ_TIMEOUT_SECS)?;
        if unsupported_flag(&output, "accounts", "--disk-only") {
            return Err(Self::unsupported_response(&request, &output, TransportError::invalid_target(
                "The device acct does not support a disk-only provider roster; update it before reading accounts",
            )));
        }
        let response: AcctResponse<AccountsData> = Self::parse_response(&request, output)?;
        let valid = if response.ok() {
            matches!(response.envelope.data.as_ref(), Some(AccountsData::List(list))
                if valid_scoped_rows(provider, &response.envelope.host, &list.accounts))
        } else {
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        Self::checked_independent_read(response, label, valid)
    }

    pub fn device_inspect(
        &self,
    ) -> Result<AcctResponse<acct_protocol::DeviceInspectData>, TransportError> {
        const LABEL: &str = "device inspect";
        let response: AcctResponse<acct_protocol::DeviceInspectData> =
            self.call(&args(&["device", "inspect"]), READ_TIMEOUT_SECS)?;
        let valid = if response.ok() {
            response.envelope.data.as_ref().is_some_and(|data| {
                valid_acct_version(&data.cli_version)
                    && response
                        .envelope
                        .host
                        .evidence
                        .as_ref()
                        .is_some_and(|host| host.acct_version == data.cli_version)
            })
        } else {
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        Self::checked_independent_read(response, LABEL, valid)
    }

    pub fn recovery_inspect(
        &self,
        provider: AccountProvider,
    ) -> Result<AcctResponse<acct_protocol::RecoveryInspection>, TransportError> {
        let label = match provider {
            AccountProvider::Codex => "recovery inspect codex",
            AccountProvider::Agy => "recovery inspect agy",
        };
        let response: AcctResponse<acct_protocol::RecoveryInspection> = self.call(
            &args(&["recovery", "inspect", provider_name(provider)]),
            READ_TIMEOUT_SECS,
        )?;
        let valid = if response.ok() {
            response.envelope.data.as_ref().is_some_and(|data| {
                data.provider == provider && acct_protocol::valid_recovery_inspection(data)
            })
        } else {
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        Self::checked_independent_read(response, label, valid)
    }

    /// Apply exactly the reviewed recovery generation on the selected node.
    /// This never falls back to the legacy recover command or replays an
    /// interrupted call. The caller also compares this actual receipt's host
    /// to the prior reviewed host before accepting completion.
    pub fn recovery_apply(
        &self,
        provider: AccountProvider,
        binding: &str,
    ) -> Result<AcctResponse<acct_protocol::RecoveryApplyReceipt>, TransportError> {
        let label = match provider {
            AccountProvider::Codex => "recovery apply codex",
            AccountProvider::Agy => "recovery apply agy",
        };
        if !acct_protocol::valid_recovery_review_binding(binding) {
            let error = TransportError::invalid_target("invalid recovery review binding");
            let proof = CallEvidence::failed_attempt(Some(label.into()), &error, true);
            return Err(error.with_evidence(vec![proof]));
        }
        let response: AcctResponse<acct_protocol::RecoveryApplyReceipt> = self.call(
            &args(&["recovery", "apply", provider_name(provider), binding]),
            RECOVER_TIMEOUT_SECS,
        )?;
        let valid = if response.ok() {
            response.envelope.data.as_ref().is_some_and(|receipt| {
                acct_protocol::valid_recovery_apply_receipt(receipt, provider, binding)
            })
        } else {
            // A failure can still mean execution started; it is not an apply
            // receipt. Preserve typed rejection only when no data is claimed.
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        if !valid || !Self::strong_actual_read(&response, label) {
            return Err(Self::semantic_response_error(
                "The recovery apply response did not confirm the reviewed operation or host context",
                "", label, response.evidence,
            ));
        }
        Ok(response)
    }

    fn strong_actual_read<D>(response: &AcctResponse<D>, label: &str) -> bool {
        let expected = if response.ok() {
            CallCertainty::ConfirmedSuccess
        } else {
            CallCertainty::ConfirmedFailure
        };
        matches!(response.evidence.as_slice(), [proof] if proof.source == evidence::CallSource::Actual
            && proof.stage == CallStage::Response && proof.certainty == expected
            && proof.command.as_deref() == Some(label) && proof.exit_code == response.exit_code
            && proof.host.as_ref().is_some_and(|host| host.relation(&response.envelope.host) == acct_protocol::HostRelation::Confirmed))
    }

    fn checked_independent_read<D>(
        response: AcctResponse<D>,
        label: &str,
        valid: bool,
    ) -> Result<AcctResponse<D>, TransportError> {
        if !valid || !Self::strong_actual_read(&response, label) {
            return Err(Self::semantic_response_error(
                "The independent read response did not verify the requested scope or host context",
                "",
                label,
                response.evidence,
            ));
        }
        Ok(response)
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
            return Err(Self::unsupported_response(
                &command,
                &output,
                TransportError::invalid_target(format!(
                    "此设备上的 acct 不支持直接查额，请更新至 {} 或更高版本",
                    env!("CARGO_PKG_VERSION")
                )),
            ));
        }
        Self::parse_response(&command, output)
    }

    /// Query selected Magpie gateways. The typed parser rejection conveys that
    /// a legacy fallback is allowed without losing the original call evidence.
    pub(crate) fn quota_gateways(
        &self,
        gateways: &[String],
    ) -> Result<AcctResponse<QuotaData>, TransportError> {
        let (mut command, budget) =
            self.quota_command(QuotaTarget::Magpie, &[], QuotaScope::All, false)?;
        for gateway in gateways {
            push_flag(&mut command, "--gateway", gateway);
        }
        let output = self.exec(&command, budget)?;
        if unsupported_flag(&output, "quota", "--gateway") {
            return Err(Self::unsupported_response(
                &command,
                &output,
                TransportError::invalid_target("该设备的 acct 不支持按网关查额，请更新 CLI"),
            ));
        }
        Self::parse_response(&command, output)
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
        self.warmup_codex_mode(aliases, all, false)
    }

    pub fn warmup_codex_mode(
        &self,
        aliases: &[String],
        all: bool,
        explicit_manual: bool,
    ) -> Result<AcctResponse<WarmupData>, TransportError> {
        if all != aliases.is_empty() {
            return Err(TransportError::invalid_target("select aliases or --all"));
        }
        let mut command = args(&["warmup", "codex"]);
        if explicit_manual {
            command.push(OsString::from("--manual"));
        }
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
        self.call_local_handoff(
            &args(&[
                "jobs",
                "desktop-resume",
                "--require-resume-lease",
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
            .map_err(|error| {
                let proof =
                    CallEvidence::failed_attempt(evidence::command_label(&command), &error, false);
                error.redacted().with_evidence(vec![proof])
            })?;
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
        self.schedule_warmup_enable_mode(
            WarmupCadence::Periodic {
                interval_mins,
                cron,
            },
            aliases,
            all,
            jitter_mins,
            None,
        )
    }

    pub fn schedule_warmup_enable_after_reset(
        &self,
        aliases: &[String],
        all: bool,
        jitter_mins: u32,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        self.schedule_warmup_enable_mode(WarmupCadence::AfterReset, aliases, all, jitter_mins, None)
    }

    /// The GUI must use this path with the roster explicitly shown to the user.
    /// A target which cannot parse the binding flag is never retried unbound.
    pub fn schedule_warmup_enable_expected(
        &self,
        cadence: WarmupCadence<'_>,
        aliases: &[String],
        all: bool,
        jitter_mins: u32,
        expected: &[acct_protocol::WarmupTargetExpectation],
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        self.schedule_warmup_enable_mode(cadence, aliases, all, jitter_mins, Some(expected))
    }

    fn schedule_warmup_enable_mode(
        &self,
        cadence: WarmupCadence<'_>,
        aliases: &[String],
        all: bool,
        jitter_mins: u32,
        expected: Option<&[acct_protocol::WarmupTargetExpectation]>,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        let (interval_mins, cron, after_reset) = match cadence {
            WarmupCadence::Periodic {
                interval_mins,
                cron,
            } => (interval_mins, cron, false),
            WarmupCadence::AfterReset => (None, None, true),
        };
        if (all && !aliases.is_empty())
            || (interval_mins.is_some() && cron.is_some())
            || jitter_mins > 1440
            || (after_reset && (jitter_mins > 300 || (!all && aliases.is_empty())))
            || interval_mins.is_some_and(|mins| mins <= jitter_mins)
        {
            return Err(TransportError::invalid_target(
                "invalid warmup schedule options",
            ));
        }
        let mut command = args(&["schedule", "warmup", "enable"]);
        if after_reset {
            command.push(OsString::from("--after-reset"));
        }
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
        if let Some(expected) = expected {
            if !acct_protocol::valid_warmup_target_expectations(expected)
                || (!all
                    && (aliases.len() != expected.len()
                        || aliases
                            .iter()
                            .any(|a| !expected.iter().any(|t| &t.alias == a))))
            {
                return Err(TransportError::invalid_target(
                    "invalid reviewed warmup targets",
                ));
            }
            let json = serde_json::to_string(expected)
                .map_err(|_| TransportError::invalid_target("invalid reviewed warmup targets"))?;
            if json.len() > acct_protocol::MAX_WARMUP_TARGETS_JSON_BYTES {
                return Err(TransportError::invalid_target(
                    "too many reviewed warmup targets",
                ));
            }
            push_flag(&mut command, "--expect-targets-json", json);
            let output = self.exec(&command, SCHEDULE_TIMEOUT_SECS)?;
            if unsupported_flag(&output, "schedule", "--expect-targets-json") {
                return Err(Self::unsupported_response(&command, &output, TransportError::protocol(
                    "Target acct does not support confirmed warmup targets; update it and confirm again. No unbound retry was sent.", ""
                )));
            }
            return Self::parse_response(&command, output);
        }
        self.call(&command, SCHEDULE_TIMEOUT_SECS)
    }

    pub fn schedule_warmup_fleet(
        &self,
        role: &str,
        expected_instance: &str,
        expected_authority: Option<&str>,
    ) -> Result<AcctResponse<ScheduleWarmupData>, TransportError> {
        let valid = |id: &str| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !valid(expected_instance)
            || expected_authority.is_some_and(|id| !valid(id))
            || (role != "primary" && role != "leave" && !valid(role))
        {
            return Err(TransportError::invalid_target(
                "invalid primary warmup scheduler ID",
            ));
        }
        self.call(
            &args(&[
                "schedule",
                "warmup",
                "fleet",
                role,
                "--expect-instance",
                expected_instance,
                "--expect-authority",
                expected_authority.unwrap_or("none"),
            ]),
            SCHEDULE_TIMEOUT_SECS,
        )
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
            return Err(Self::semantic_response_error(
                "acct accounts list returned an account action",
                &response.stderr,
                "accounts list",
                response.evidence,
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
        self.account_login_bound(provider, alias, scope, None)
    }

    pub fn account_login_bound(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
        intent: Option<&acct_protocol::SharedLoginIntent>,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        self.account_login_with_attempt(provider, alias, scope, intent, None)
    }
    pub fn account_login_with_attempt(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
        intent: Option<&acct_protocol::SharedLoginIntent>,
        attempt: Option<&str>,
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
        command.extend(
            login_intent_args(provider, scope, intent, false)?
                .into_iter()
                .map(OsString::from),
        );
        command.extend(
            login_attempt_args(provider, scope, intent, attempt)?
                .into_iter()
                .map(OsString::from),
        );
        let mut output = self.exec(&command, LOGIN_TIMEOUT_SECS)?;
        // Identify a peer that rejected the explicit AGY contract before clearing
        // its stderr. Never expose the raw output, or retry a legacy unbound login.
        if matches!(
            intent,
            Some(
                acct_protocol::SharedLoginIntent::Agy { .. }
                    | acct_protocol::SharedLoginIntent::AgyRegion { .. }
            )
        ) && [
            "--agy-billing",
            "--agy-project",
            "--agy-location",
            "--agy-expected-identity",
            "--agy-region-from",
            "--agy-attempt",
        ]
        .iter()
        .any(|flag| unsupported_flag(&output, "accounts", flag))
        {
            return Err(Self::unsupported_response(
                &command,
                &output,
                TransportError::invalid_target(
                    "AGY billing login unsupported; update the selected device before retrying",
                ),
            ));
        }
        // Never expose one-time provider URLs, even for a malformed login response.
        output.stderr.clear();
        Self::parse_response(&command, output)
    }

    pub fn agy_login_receipt(
        &self,
        attempt: &str,
    ) -> Result<AcctResponse<acct_protocol::AgyLoginReceiptData>, TransportError> {
        if !acct_protocol::valid_agy_credential_identity(attempt) {
            return Err(TransportError::invalid_target(
                "invalid AGY login attempt ID",
            ));
        }
        self.call(
            &args(&["accounts", "login-receipt", "agy", attempt]),
            READ_TIMEOUT_SECS,
        )
    }
    pub fn agy_project_note(
        &self,
        project_id: &str,
        name: Option<&str>,
    ) -> Result<AcctResponse<acct_protocol::AgyProjectNoteData>, TransportError> {
        if !acct_protocol::valid_agy_project_id(project_id)
            || name.is_some_and(|v| !acct_protocol::valid_agy_project_note(v))
        {
            return Err(TransportError::invalid_target(
                "invalid AGY project ID or local note",
            ));
        }
        let mut command = args(&["accounts", "agy-project-note", project_id]);
        match name {
            Some(value) => push_flag(&mut command, "--name", value),
            None => command.push("--clear".into()),
        }
        self.call(&command, READ_TIMEOUT_SECS)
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
        self.save_request(provider, alias, scope, None)
    }

    pub fn account_save_checked(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
        expected: &str,
    ) -> Result<AcctResponse<AccountsData>, TransportError> {
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TransportError::invalid_target(
                "invalid shared-login selection",
            ));
        }
        self.save_request(provider, alias, scope, Some(expected))
    }

    fn save_request(
        &self,
        provider: AccountProvider,
        alias: &str,
        scope: Option<AccountScope>,
        expected: Option<&str>,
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
        if let Some(expected) = expected {
            push_flag(&mut command, "--expected-login", expected);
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

    /// Prepare the exact reviewed Codex switch on this target. This is not
    /// a legacy dry run and must never be downgraded to one.
    pub fn switch_intent_prepare(
        &self,
        request: &SwitchIntentRequest,
    ) -> Result<AcctResponse<SwitchIntentReceipt>, TransportError> {
        const LABEL: &str = "switch-intent codex prepare";
        if !acct_protocol::valid_switch_intent_request(request) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid Codex switch intent request",
            ));
        }
        let mut command = args(&["switch-intent", "codex", "prepare", &request.target_alias]);
        push_flag(&mut command, "--scope", switch_scope_name(request.scope));
        if let Some(owner) = &request.source_owner {
            push_flag(&mut command, "--source-owner", owner);
        }
        if let Some(backend) = request.state_backend {
            push_flag(&mut command, "--state-backend", state_backend_name(backend));
        }
        if request.apply_saved {
            command.push("--apply-saved".into());
        }
        self.switch_intent_call(
            &command,
            LABEL,
            SWITCH_TIMEOUT_SECS,
            |receipt: &SwitchIntentReceipt, _| {
                acct_protocol::valid_switch_intent_receipt(receipt)
                    && !receipt.committed
                    && receipt.binding.request == *request
            },
        )
    }

    /// Send exactly one commit for an already reviewed intent. An interrupted
    /// response is uncertain, not permission to retry this command.
    pub fn switch_intent_commit(
        &self,
        id: &str,
    ) -> Result<AcctResponse<SwitchIntentReceipt>, TransportError> {
        const LABEL: &str = "switch-intent codex commit";
        if !acct_protocol::valid_switch_confirmation(id) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid Codex switch intent confirmation",
            ));
        }
        let command = args(&["switch-intent", "codex", "commit", id]);
        self.switch_intent_call(
            &command,
            LABEL,
            SWITCH_TIMEOUT_SECS,
            |receipt: &SwitchIntentReceipt, _| {
                acct_protocol::valid_switch_intent_receipt(receipt)
                    && receipt.committed
                    && receipt.confirmation == id
            },
        )
    }

    /// Read the target's recorded state after an interrupted commit. This
    /// method never prepares or commits, even for a Prepared/Unknown state.
    pub fn switch_intent_inspect(
        &self,
        id: &str,
    ) -> Result<AcctResponse<SwitchIntentInspection>, TransportError> {
        const LABEL: &str = "switch-intent codex inspect";
        if !acct_protocol::valid_switch_confirmation(id) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid Codex switch intent confirmation",
            ));
        }
        let command = args(&["switch-intent", "codex", "inspect", id]);
        self.switch_intent_call(
            &command,
            LABEL,
            READ_TIMEOUT_SECS,
            |inspection: &SwitchIntentInspection, _| {
                acct_protocol::valid_switch_intent_inspection(inspection)
                    && inspection.confirmation == id
            },
        )
    }

    fn invalid_switch_intent_input(label: &str, message: &str) -> TransportError {
        let error = TransportError::invalid_target(message);
        let proof = CallEvidence::failed_attempt(Some(label.into()), &error, true);
        error.with_evidence(vec![proof])
    }

    fn switch_intent_call<D: DeserializeOwned>(
        &self,
        command: &[OsString],
        label: &str,
        timeout_secs: u64,
        validate_receipt: impl FnOnce(&D, &acct_protocol::HostInfo) -> bool,
    ) -> Result<AcctResponse<D>, TransportError> {
        // One call with the new command. There is deliberately no unsupported
        // argument fallback or replay after timeout/malformed data.
        let response: AcctResponse<D> = self.call(command, timeout_secs)?;
        let expected_certainty = if response.ok() {
            CallCertainty::ConfirmedSuccess
        } else {
            CallCertainty::ConfirmedFailure
        };
        let actual = match response.evidence.as_slice() {
            [proof] => {
                proof.source == evidence::CallSource::Actual
                    && proof.stage == CallStage::Response
                    && proof.certainty == expected_certainty
                    && proof.command.as_deref() == Some(label)
                    && proof.exit_code == response.exit_code
                    && proof.host.as_ref().is_some_and(|host| {
                        host.relation(&response.envelope.host)
                            == acct_protocol::HostRelation::Confirmed
                    })
            }
            _ => false,
        };
        let valid_receipt = if response.ok() {
            response
                .envelope
                .data
                .as_ref()
                .is_some_and(|data| validate_receipt(data, &response.envelope.host))
        } else {
            // A failure envelope cannot also be used as a committed receipt.
            // Preserve a genuine typed failure with no data; the caller still
            // must not infer from a failed commit that it never started.
            response.envelope.data.is_none() && response.envelope.error.is_some()
        };
        if !actual || !valid_receipt {
            return Err(Self::semantic_response_error(
                "The switch intent response did not confirm the requested operation or host context",
                "",
                label,
                response.evidence,
            ));
        }
        Ok(response)
    }

    /// Inspect the original device's shared desktop resume lease; never
    /// replay the prior turn, stop a process or interpret an old CLI as clear.
    pub fn desktop_resume_lease_inspect(
        &self,
    ) -> Result<AcctResponse<acct_protocol::DesktopResumeLeaseInspection>, TransportError> {
        const LABEL: &str = "jobs resume-lease-inspect";
        self.switch_intent_call(
            &args(&["jobs", "resume-lease-inspect"]),
            LABEL,
            READ_TIMEOUT_SECS,
            |receipt: &acct_protocol::DesktopResumeLeaseInspection, _| {
                acct_protocol::valid_desktop_resume_lease_inspection(receipt)
            },
        )
    }

    /// Release exactly the reviewed lease once, with an explicit stopped
    /// attestation when required. This is not permission to repeat the turn
    /// or proof that a later lease is clear.
    pub fn desktop_resume_lease_release(
        &self,
        binding: &str,
        confirmed_stopped: bool,
    ) -> Result<AcctResponse<acct_protocol::DesktopResumeLeaseReleaseReceipt>, TransportError> {
        const LABEL: &str = "jobs resume-lease-release";
        if !acct_protocol::valid_desktop_resume_lease_binding(binding) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid desktop resume lease review binding",
            ));
        }
        let mut argv = args(&["jobs", "resume-lease-release", binding]);
        if confirmed_stopped {
            argv.push("--confirmed-stopped".into());
        }
        self.switch_intent_call(
            &argv,
            LABEL,
            SWITCH_TIMEOUT_SECS,
            |receipt: &acct_protocol::DesktopResumeLeaseReleaseReceipt, _| {
                acct_protocol::valid_desktop_resume_lease_release_receipt(receipt)
                    && receipt.review_binding == binding
            },
        )
    }

    /// Prepare an exact AGY shared-login change on the selected device, with
    /// explicit process-stop/reload authorization only as requested.
    pub fn agy_switch_intent_prepare(
        &self,
        request: &AgySwitchIntentRequest,
    ) -> Result<AcctResponse<AgySwitchIntentReceipt>, TransportError> {
        const LABEL: &str = "switch-intent agy prepare";
        if !acct_protocol::valid_agy_switch_intent_request(request) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid AGY switch intent request",
            ));
        }
        let mut command = args(&["switch-intent", "agy", "prepare", &request.target_alias]);
        push_flag(&mut command, "--credential-id", &request.credential_id);
        if request.force_stop_external {
            command.push("--force-stop-external".into());
        }
        if request.reload_desktop_servers {
            command.push("--reload-desktop-servers".into());
        }
        if request.apply_saved {
            command.push("--apply-saved".into());
        }
        self.switch_intent_call(
            &command,
            LABEL,
            SWITCH_TIMEOUT_SECS,
            |receipt: &AgySwitchIntentReceipt, host| {
                Self::valid_agy_intent_host(receipt, host)
                    && !receipt.committed
                    && receipt.binding.request == *request
            },
        )
    }

    /// Commit a reviewed AGY intent once. A missing/invalid response is not
    /// permission to retry. The caller compares the actual host and binding
    /// against the previous review before accepting completion.
    pub fn agy_switch_intent_commit(
        &self,
        id: &str,
    ) -> Result<AcctResponse<AgySwitchIntentReceipt>, TransportError> {
        const LABEL: &str = "switch-intent agy commit";
        if !acct_protocol::valid_switch_confirmation(id) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid AGY switch intent confirmation",
            ));
        }
        self.switch_intent_call(
            &args(&["switch-intent", "agy", "commit", id]),
            LABEL,
            SWITCH_TIMEOUT_SECS,
            |receipt: &AgySwitchIntentReceipt, host| {
                Self::valid_agy_intent_host(receipt, host)
                    && receipt.committed
                    && receipt.confirmation == id
            },
        )
    }

    /// Read the device's recorded intent, without preparing or committing again.
    pub fn agy_switch_intent_inspect(
        &self,
        id: &str,
    ) -> Result<AcctResponse<AgySwitchIntentInspection>, TransportError> {
        const LABEL: &str = "switch-intent agy inspect";
        if !acct_protocol::valid_switch_confirmation(id) {
            return Err(Self::invalid_switch_intent_input(
                LABEL,
                "invalid AGY switch intent confirmation",
            ));
        }
        self.switch_intent_call(
            &args(&["switch-intent", "agy", "inspect", id]),
            LABEL,
            READ_TIMEOUT_SECS,
            |inspection: &AgySwitchIntentInspection, host| {
                acct_protocol::valid_agy_switch_intent_inspection(inspection)
                    && inspection.confirmation == id
                    && inspection
                        .receipt
                        .as_ref()
                        .is_none_or(|receipt| Self::valid_agy_intent_host(receipt, host))
            },
        )
    }

    fn valid_agy_intent_host(
        receipt: &AgySwitchIntentReceipt,
        host: &acct_protocol::HostInfo,
    ) -> bool {
        acct_protocol::valid_agy_switch_intent_receipt(receipt)
            && match receipt.binding.layout {
                AgyIntentLayout::WindowsKeyring | AgyIntentLayout::WindowsFileOnly => {
                    host.os.eq_ignore_ascii_case("windows")
                }
                AgyIntentLayout::LinuxLegacy | AgyIntentLayout::LinuxUnified => {
                    host.os.eq_ignore_ascii_case("linux")
                }
            }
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
        let command = args(&["service", "codex", service_action_name(action)]);
        if action == ServiceAction::Start && self.node.target == NodeTarget::Local {
            self.call_local_handoff(&command, SERVICE_TIMEOUT_SECS)
        } else {
            self.call(&command, SERVICE_TIMEOUT_SECS)
        }
    }
}

pub(crate) fn valid_scoped_rows(
    provider: AccountProvider,
    host: &acct_protocol::HostInfo,
    rows: &[acct_protocol::AccountEntry],
) -> bool {
    use std::collections::BTreeSet;
    let mut seen = BTreeSet::new();
    let mut active = BTreeSet::new();
    let insensitive = provider == AccountProvider::Agy || host.os.eq_ignore_ascii_case("windows");
    rows.iter().all(|row| {
        let scope = match (provider, row.scope) {
            (AccountProvider::Agy, None) => 0,
            (AccountProvider::Codex, Some(AccountScope::Desktop)) => 1,
            (AccountProvider::Codex, Some(AccountScope::Headless))
                if row.codex_home.as_deref().is_some_and(|home| {
                    !home.trim().is_empty() && !home.chars().any(char::is_control)
                }) =>
            {
                2
            }
            _ => return false,
        };
        row.provider == provider
            && !row.alias.trim().is_empty()
            && row.alias.len() <= 256
            && row.alias.trim() == row.alias
            && !row.alias.chars().any(char::is_control)
            && seen.insert((
                scope,
                if insensitive {
                    row.alias.to_ascii_lowercase()
                } else {
                    row.alias.clone()
                },
            ))
            && (!row.active || active.insert(scope))
    })
}

fn valid_acct_version(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 || !value.is_ascii() {
        return false;
    }
    let numeric = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    let identifiers = |value: &str, prerelease: bool| {
        value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && (!prerelease || !part.bytes().all(|byte| byte.is_ascii_digit()) || numeric(part))
        })
    };
    let release = match value.split_once('+') {
        Some((release, build)) if identifiers(build, false) => release,
        Some(_) => return false,
        None => value,
    };
    let core = match release.split_once('-') {
        Some((core, prerelease)) if identifiers(prerelease, true) => core,
        Some(_) => return false,
        None => release,
    };
    let mut parts = core.split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| numeric(part) && part.parse::<u64>().is_ok())
    }) && parts.next().is_none()
}

fn valid_host_context(host: &acct_protocol::HostInfo) -> bool {
    // Preserve legitimate legacy machine labels without accepting arbitrary
    // multiline diagnostics or unbounded text as host metadata.
    let label = |text: &str, max: usize| {
        !text.is_empty()
            && text.len() <= max
            && text
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    };
    if !label(&host.hostname, 253) || !label(&host.os, 32) || !label(&host.arch, 32) {
        return false;
    }
    host.evidence.as_ref().is_none_or(|host| {
        valid_acct_version(&host.acct_version)
            && [
                host.instance_context.as_deref(),
                host.principal_context.as_deref(),
            ]
            .into_iter()
            .all(|digest| {
                digest.is_none_or(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
            })
    })
}

fn unsupported_flag(output: &ExecOutput, command: &str, flag: &str) -> bool {
    output.exit_code == Some(ExitCode::ConfigOrArgError as i32)
        && match parse_envelope(&output.stdout) {
            Some(envelope) => {
                envelope.schema_version == SCHEMA_VERSION
                    && envelope.command == command
                    && valid_host_context(&envelope.host)
                    && evidence::valid_timestamp(&envelope.generated_at)
                    && !envelope.ok
                    && envelope.data.is_none()
                    && envelope.error.is_some_and(|error| {
                        error.code == error_codes::INVALID_ARGS
                            && error.message == "Unknown command or argument. Use --help for usage"
                    })
            }
            None => {
                output.stdout.iter().all(u8::is_ascii_whitespace)
                    && output.stderr_text().lines().next().is_some_and(|line| {
                        line.trim() == format!("error: unexpected argument '{flag}' found")
                    })
            }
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
    fn actual_partial_receipt_preserves_safe_typed_error_warning_host_and_both_times() {
        use crate::fleet::{CallCertainty, CallSource, CallStage, NodeCallOutcome};
        let mut document: Value = serde_json::from_str(&envelope(
            false,
            "quota",
            json!({"codex": [], "agy": []}),
            Some(ErrorInfo {
                code: "PARTIAL_FAILURE".into(),
                message: "one account failed".into(),
                details: Some(json!({"count": 2, "access_token": "evidence-secret-canary"})),
            }),
        ))
        .unwrap();
        document["host"]["evidence"] = json!({
            "acct_version":"0.4.0",
            "instance_context":"a".repeat(64),
            "principal_context":"b".repeat(64)
        });
        document["warnings"] = json!(["one item paused", "OPENAI_API_KEY=sk-evidence-canary"]);
        let transport = MockTransport::static_output(5, &document.to_string(), "");
        let response = AcctClient::for_node(&transport, &node())
            .quota(
                QuotaTarget::Agy,
                &["private-alias-canary".into()],
                QuotaScope::All,
                false,
            )
            .unwrap();
        let outcome = NodeCallOutcome::from_response(response);
        let proof = &outcome.evidence[0];
        assert_eq!(proof.source, CallSource::Actual);
        assert_eq!(proof.certainty, CallCertainty::Partial);
        assert_eq!(proof.stage, CallStage::Response);
        assert_eq!(proof.command.as_deref(), Some("quota agy"));
        assert_eq!(proof.exit_code, Some(5));
        let host = proof.host.as_ref().unwrap();
        assert_eq!(host.relation(host), acct_protocol::HostRelation::Confirmed);
        assert_eq!(proof.generated_at.as_deref(), Some("2026-12-10T06:00:00Z"));
        assert!(
            chrono::DateTime::parse_from_rfc3339(proof.received_at.as_deref().unwrap()).is_ok()
        );
        let error = proof.error.as_ref().unwrap();
        assert_eq!(error.code, "PARTIAL_FAILURE");
        assert_eq!(error.details.as_ref().unwrap()["count"], 2);
        assert_eq!(error.details.as_ref().unwrap()["access_token"], "[hidden]");
        assert_eq!(proof.warnings[0], "one item paused");
        let encoded = serde_json::to_string(&outcome.evidence).unwrap();
        assert!(
            !encoded.contains("evidence-secret-canary")
                && !encoded.contains("sk-evidence-canary")
                && !encoded.contains("private-alias-canary")
        );
    }

    #[test]
    fn malformed_host_context_is_not_promoted_or_copied_into_evidence() {
        use crate::fleet::{CallCertainty, CallStage};
        assert!(valid_acct_version("0.4.0"));
        assert!(valid_acct_version("0.4.0-rc.1+build.02"));
        for (version, instance) in [
            ("0.4.0".to_owned(), "invalid-secret-canary".to_owned()),
            ("INVALID-CONTEXT-CANARY".to_owned(), "a".repeat(64)),
            ("1".repeat(65), "a".repeat(64)),
            ("123456".to_owned(), "a".repeat(64)),
            ("00.4.0".to_owned(), "a".repeat(64)),
            ("0.4.0++invalid-canary".to_owned(), "a".repeat(64)),
            ("0.4.0-".to_owned(), "a".repeat(64)),
            ("0.4.0\n".to_owned(), "a".repeat(64)),
        ] {
            let mut document: Value = serde_json::from_str(&envelope(
                true,
                "quota",
                json!({"codex": [], "agy": []}),
                None,
            ))
            .unwrap();
            document["host"]["evidence"] = json!({"acct_version":version,"instance_context":instance,
                "principal_context":"b".repeat(64)});
            let transport = MockTransport::static_output(0, &document.to_string(), "");
            let failure = AcctClient::for_node(&transport, &node())
                .quota(QuotaTarget::All, &[], QuotaScope::All, false)
                .unwrap_err();
            let proof = &failure.evidence()[0];
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.stage, CallStage::Decode);
            assert!(proof.host.is_none());
            assert!(!serde_json::to_string(failure.evidence())
                .unwrap()
                .contains("canary"));
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn response_timestamp_and_host_labels_cannot_carry_free_text_into_evidence() {
        use crate::fleet::{CallCertainty, CallStage};
        for (field, value) in [
            ("generated_at", "non-date-secret-canary".to_owned()),
            (
                "generated_at",
                format!("2026-12-10T06:00:00Z{}", "1".repeat(80)),
            ),
            ("hostname", "invalid host metadata-canary".to_owned()),
            ("arch", "overlong-metadata-canary".repeat(5)),
        ] {
            let mut document: Value = serde_json::from_str(&envelope(
                true,
                "quota",
                json!({"codex": [], "agy": []}),
                None,
            ))
            .unwrap();
            if field == "generated_at" {
                document[field] = json!(value);
            } else {
                document["host"][field] = json!(value);
            }
            let transport = MockTransport::static_output(0, &document.to_string(), "");
            let failure = AcctClient::for_node(&transport, &node())
                .quota(QuotaTarget::All, &[], QuotaScope::All, false)
                .unwrap_err();
            let proof = &failure.evidence()[0];
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.stage, CallStage::Decode);
            if field == "generated_at" {
                assert!(proof.generated_at.is_none());
            } else {
                assert!(proof.host.is_none());
            }
            assert!(proof
                .received_at
                .as_deref()
                .is_some_and(evidence::valid_timestamp));
            assert!(!serde_json::to_string(failure.evidence())
                .unwrap()
                .contains("canary"));
            assert!(!failure.to_string().contains("canary"));
        }
        assert!(evidence::valid_timestamp(
            "2026-12-10T06:00:00.123456+08:00"
        ));
        assert!(!evidence::valid_timestamp("2026-02-30T00:00:00Z"));
    }

    #[test]
    fn dispatch_timeout_and_malformed_write_are_uncertain_without_replay() {
        use crate::fleet::{CallCertainty, CallSource, CallStage, NodeCallOutcome};
        let arguments = args(&["accounts", "save", "codex", "private-argv-canary"]);
        for malformed in [false, true] {
            let transport = MockTransport::new(move |_, _| {
                if malformed {
                    Ok(crate::test_support::output(0, "malformed-secret-canary"))
                } else {
                    Err(TransportError::Timeout(10))
                }
            });
            let failure = AcctClient::for_node(&transport, &node())
                .call::<Value>(&arguments, 10)
                .unwrap_err();
            let outcome = NodeCallOutcome::<Value>::from_transport_error(failure);
            let proof = &outcome.evidence[0];
            assert_eq!(proof.source, CallSource::Actual);
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(
                proof.stage,
                if malformed {
                    CallStage::Decode
                } else {
                    CallStage::Dispatch
                }
            );
            assert_eq!(proof.command.as_deref(), Some("accounts save"));
            assert_eq!(proof.received_at.is_some(), malformed);
            assert_eq!(proof.exit_code, malformed.then_some(0));
            assert!(!serde_json::to_string(&outcome.evidence)
                .unwrap()
                .contains("canary"));
            assert_eq!(transport.calls().len(), 1);
        }
        let invalid = ManagedNode::new(
            "fixture",
            "fixture",
            NodeTarget::Ssh {
                host: "-invalid".into(),
                user: None,
            },
        );
        let transport = MockTransport::new(|_, _| panic!("invalid route must not reach transport"));
        let failure = AcctClient::for_node(&transport, &invalid)
            .call::<Value>(&arguments, 10)
            .unwrap_err();
        assert_eq!(
            failure.evidence()[0].certainty,
            CallCertainty::NotDispatched
        );
        assert_eq!(failure.evidence()[0].stage, CallStage::Route);
        assert!(transport.calls().is_empty());
    }

    fn fixture_intent_request(scope: SwitchScope, apply_saved: bool) -> SwitchIntentRequest {
        SwitchIntentRequest {
            scope,
            target_alias: "reviewed-target".into(),
            source_owner: (scope == SwitchScope::Desktop).then(|| "signed-out".into()),
            state_backend: (scope == SwitchScope::Desktop).then_some(StateBackend::Sqlite),
            apply_saved,
        }
    }

    fn fixture_intent_receipt(
        request: &SwitchIntentRequest,
        id: &str,
        committed: bool,
    ) -> SwitchIntentReceipt {
        use acct_protocol::{SwitchIntentAccount, SwitchIntentBinding};
        let desktop = request.scope == SwitchScope::Desktop;
        let target = SwitchIntentAccount {
            alias: request.target_alias.clone(),
            owner: if request.apply_saved { "a" } else { "c" }.repeat(64),
            home: if desktop {
                "/fixture/desktop"
            } else {
                "/fixture/slots/target"
            }
            .into(),
            saved: true,
            reauth_pending: request.apply_saved,
            email: None,
        };
        let current = desktop.then(|| SwitchIntentAccount {
            alias: if request.apply_saved {
                request.target_alias.clone()
            } else {
                "previous".into()
            },
            owner: "a".repeat(64),
            home: target.home.clone(),
            saved: true,
            reauth_pending: false,
            email: None,
        });
        let effective_backend = desktop.then_some(StateBackend::Sqlite);
        let effective_source_owner = desktop.then(|| "signed-out".into());
        let receipt = SwitchIntentReceipt {
            confirmation: id.into(),
            expires_at: 1_800_000_000,
            binding: SwitchIntentBinding {
                request: request.clone(),
                current,
                target,
                effective_backend,
                effective_source_owner,
                context_id: "d".repeat(64),
            },
            result: SwitchData {
                dry_run: !committed,
                provider: AccountProvider::Codex,
                scope: Some(request.scope),
                target_alias: request.target_alias.clone(),
                state_backend: effective_backend,
                actions: vec!["fixture reviewed operation".into()],
                rollback_available: desktop,
                sessions: vec![],
            },
            committed,
        };
        assert!(acct_protocol::valid_switch_intent_receipt(&receipt));
        receipt
    }

    fn fixture_intent_envelope(data: impl serde::Serialize, strong: bool) -> String {
        let mut doc: Value = serde_json::from_str(&envelope(
            true,
            "switch-intent",
            serde_json::to_value(data).unwrap(),
            None,
        ))
        .unwrap();
        if strong {
            doc["host"]["evidence"] = json!({
                "acct_version":"0.4.0",
                "instance_context":"a".repeat(64),
                "principal_context":"b".repeat(64)
            });
        }
        doc.to_string()
    }

    #[test]
    fn switch_intent_exact_three_verbs_and_apply_saved_receipts_are_actual() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        use acct_protocol::SwitchIntentState;
        let request = fixture_intent_request(SwitchScope::Desktop, true);
        let id = "f".repeat(48);
        let prepared = fixture_intent_receipt(&request, &id, false);
        let committed = fixture_intent_receipt(&request, &id, true);
        let prepared_wire = fixture_intent_envelope(&prepared, true);
        let committed_wire = fixture_intent_envelope(&committed, true);
        let inspect_wire = fixture_intent_envelope(
            SwitchIntentInspection {
                confirmation: id.clone(),
                state: SwitchIntentState::Committed,
                receipt: Some(committed.clone()),
            },
            true,
        );
        let expected_id = id.clone();
        let transport = MockTransport::new(move |_, req| {
            let argv = request_args(req);
            let wire = match argv[3].as_str() {
                "prepare" => {
                    assert_eq!(
                        argv,
                        [
                            "--json",
                            "switch-intent",
                            "codex",
                            "prepare",
                            "reviewed-target",
                            "--scope",
                            "desktop",
                            "--source-owner",
                            "signed-out",
                            "--state-backend",
                            "sqlite",
                            "--apply-saved"
                        ]
                    );
                    assert_eq!(req.timeout_secs, Some(SWITCH_TIMEOUT_SECS));
                    &prepared_wire
                }
                "commit" => {
                    assert_eq!(
                        argv,
                        [
                            "--json",
                            "switch-intent",
                            "codex",
                            "commit",
                            expected_id.as_str()
                        ]
                    );
                    assert_eq!(req.timeout_secs, Some(SWITCH_TIMEOUT_SECS));
                    &committed_wire
                }
                "inspect" => {
                    assert_eq!(
                        argv,
                        [
                            "--json",
                            "switch-intent",
                            "codex",
                            "inspect",
                            expected_id.as_str()
                        ]
                    );
                    assert_eq!(req.timeout_secs, Some(READ_TIMEOUT_SECS));
                    &inspect_wire
                }
                _ => panic!("unexpected switch-intent verb"),
            };
            Ok(crate::test_support::output(0, wire))
        });
        let client = AcctClient::for_node(&transport, &node());
        let preview = client.switch_intent_prepare(&request).unwrap();
        assert_eq!(preview.envelope.data.as_ref(), Some(&prepared));
        let commit = client.switch_intent_commit(&id).unwrap();
        assert_eq!(commit.envelope.data.as_ref(), Some(&committed));
        let inspect = client.switch_intent_inspect(&id).unwrap();
        assert_eq!(
            inspect.envelope.data.as_ref().unwrap().receipt.as_ref(),
            Some(&committed)
        );
        for (evidence, label) in [
            (&preview.evidence, "switch-intent codex prepare"),
            (&commit.evidence, "switch-intent codex commit"),
            (&inspect.evidence, "switch-intent codex inspect"),
        ] {
            assert_eq!(evidence.len(), 1);
            let proof = &evidence[0];
            assert_eq!(proof.source, CallSource::Actual);
            assert_eq!(proof.stage, CallStage::Response);
            assert_eq!(proof.certainty, CallCertainty::ConfirmedSuccess);
            assert_eq!(proof.command.as_deref(), Some(label));
            let host = proof.host.as_ref().unwrap();
            assert_eq!(host.relation(host), acct_protocol::HostRelation::Confirmed);
            let safe = serde_json::to_string(evidence).unwrap();
            assert!(
                !safe.contains(&id)
                    && !safe.contains("reviewed-target")
                    && !safe.contains("signed-out")
            );
        }
        assert_eq!(transport.calls().len(), 3);
    }

    #[test]
    fn switch_intent_headless_first_default_and_invalid_inputs_do_not_widen_options() {
        use crate::fleet::{CallCertainty, CallStage};
        let request = fixture_intent_request(SwitchScope::HeadlessDefault, false);
        let prepared = fixture_intent_receipt(&request, &"a".repeat(48), false);
        assert!(prepared.binding.current.is_none());
        let wire = fixture_intent_envelope(&prepared, true);
        let transport = MockTransport::new(move |_, req| {
            assert_eq!(
                request_args(req),
                [
                    "--json",
                    "switch-intent",
                    "codex",
                    "prepare",
                    "reviewed-target",
                    "--scope",
                    "headless-default"
                ]
            );
            Ok(crate::test_support::output(0, &wire))
        });
        let client = AcctClient::for_node(&transport, &node());
        assert_eq!(
            client
                .switch_intent_prepare(&request)
                .unwrap()
                .envelope
                .data,
            Some(prepared)
        );
        for invalid in [
            SwitchIntentRequest {
                source_owner: Some("signed-out".into()),
                ..request.clone()
            },
            SwitchIntentRequest {
                state_backend: Some(StateBackend::Json),
                ..request.clone()
            },
            SwitchIntentRequest {
                apply_saved: true,
                ..request.clone()
            },
            SwitchIntentRequest {
                target_alias: "--scope".into(),
                ..request.clone()
            },
            SwitchIntentRequest {
                target_alias: " trailing ".into(),
                ..request.clone()
            },
            SwitchIntentRequest {
                target_alias: "x".repeat(257),
                ..request.clone()
            },
            SwitchIntentRequest {
                source_owner: Some("not-an-owner".into()),
                ..fixture_intent_request(SwitchScope::Desktop, false)
            },
        ] {
            let error = client.switch_intent_prepare(&invalid).unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::NotDispatched);
            assert_eq!(error.evidence()[0].stage, CallStage::Route);
        }
        for invalid_id in ["short".to_owned(), "F".repeat(48), "-".repeat(48)] {
            let commit = client.switch_intent_commit(&invalid_id).unwrap_err();
            let inspect = client.switch_intent_inspect(&invalid_id).unwrap_err();
            for error in [commit, inspect] {
                assert_eq!(error.evidence()[0].certainty, CallCertainty::NotDispatched);
                assert_eq!(error.evidence()[0].stage, CallStage::Route);
            }
        }
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn switch_intent_rejects_wrong_binding_phase_id_weak_host_and_invalid_inspection() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        use acct_protocol::SwitchIntentState;
        let request = fixture_intent_request(SwitchScope::Desktop, false);
        let id = "f".repeat(48);
        let prepared = fixture_intent_receipt(&request, &id, false);
        let committed = fixture_intent_receipt(&request, &id, true);
        let wrong = fixture_intent_receipt(
            &SwitchIntentRequest {
                target_alias: "other-target".into(),
                ..request.clone()
            },
            &id,
            false,
        );
        let wrong_id = fixture_intent_receipt(&request, &"e".repeat(48), true);
        let bad_inspect = SwitchIntentInspection {
            confirmation: id.clone(),
            state: SwitchIntentState::Unknown,
            receipt: Some(committed.clone()),
        };
        let wrong_inspect = SwitchIntentInspection {
            confirmation: "e".repeat(48),
            state: SwitchIntentState::Unknown,
            receipt: None,
        };
        let cases = [
            ("prepare", fixture_intent_envelope(wrong, true)),
            ("prepare", fixture_intent_envelope(&committed, true)),
            ("prepare", fixture_intent_envelope(&prepared, false)),
            ("commit", fixture_intent_envelope(&prepared, true)),
            ("commit", fixture_intent_envelope(wrong_id, true)),
            ("commit", fixture_intent_envelope(&committed, false)),
            ("inspect", fixture_intent_envelope(bad_inspect, true)),
            ("inspect", fixture_intent_envelope(wrong_inspect, true)),
            (
                "inspect",
                fixture_intent_envelope(
                    SwitchIntentInspection {
                        confirmation: id.clone(),
                        state: SwitchIntentState::Unknown,
                        receipt: None,
                    },
                    false,
                ),
            ),
        ];
        for (verb, wire) in cases {
            let transport = MockTransport::static_output(0, &wire, "");
            let client = AcctClient::for_node(&transport, &node());
            let error = match verb {
                "prepare" => client.switch_intent_prepare(&request).unwrap_err(),
                "commit" => client.switch_intent_commit(&id).unwrap_err(),
                _ => client.switch_intent_inspect(&id).unwrap_err(),
            };
            assert!(matches!(
                error.root_cause(),
                TransportError::Protocol { .. }
            ));
            let proof = error
                .evidence()
                .iter()
                .find(|p| p.source == CallSource::Actual)
                .unwrap();
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.stage, CallStage::Decode);
            assert_eq!(proof.exit_code, Some(0));
            assert_eq!(
                proof.command.as_deref(),
                Some(format!("switch-intent codex {verb}").as_str())
            );
            assert!(!serde_json::to_string(error.evidence())
                .unwrap()
                .contains(&id));
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn switch_intent_failure_is_not_a_commit_receipt_even_with_valid_typed_data() {
        use crate::fleet::{CallCertainty, CallStage};
        let id = "f".repeat(48);
        let request = fixture_intent_request(SwitchScope::Desktop, false);
        let receipt = fixture_intent_receipt(&request, &id, true);
        let mut doc: Value =
            serde_json::from_str(&fixture_intent_envelope(&receipt, true)).unwrap();
        doc["ok"] = json!(false);
        doc["error"] =
            json!({"code":"PREFLIGHT_BLOCKED","message":"synthetic blocked","details":null});
        // A valid-shaped committed receipt on a failed envelope must not be
        // treated as a verified committed response.
        let transport = MockTransport::static_output(5, &doc.to_string(), "");
        let error = AcctClient::for_node(&transport, &node())
            .switch_intent_commit(&id)
            .unwrap_err();
        assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
        assert_eq!(error.evidence()[0].stage, CallStage::Decode);
        assert_eq!(
            error.evidence()[0].error.as_ref().unwrap().code,
            "PREFLIGHT_BLOCKED"
        );
        assert_eq!(transport.calls().len(), 1);

        doc["data"] = Value::Null;
        let transport = MockTransport::static_output(3, &doc.to_string(), "");
        let failure = AcctClient::for_node(&transport, &node())
            .switch_intent_commit(&id)
            .unwrap();
        assert!(!failure.ok() && failure.envelope.data.is_none());
        assert_eq!(
            failure.evidence[0].certainty,
            CallCertainty::ConfirmedFailure
        );
        assert_eq!(failure.evidence[0].stage, CallStage::Response);
        assert_eq!(
            failure.evidence[0].error.as_ref().unwrap().code,
            "PREFLIGHT_BLOCKED"
        );
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn switch_intent_commit_timeout_never_replays_and_inspect_is_independent() {
        use crate::fleet::{CallCertainty, CallStage};
        use acct_protocol::SwitchIntentState;
        let id = "f".repeat(48);
        let wire = fixture_intent_envelope(
            SwitchIntentInspection {
                confirmation: id.clone(),
                state: SwitchIntentState::Unknown,
                receipt: None,
            },
            true,
        );
        let expected_id = id.clone();
        let transport = MockTransport::new(move |_, req| {
            let argv = request_args(req);
            assert_eq!(argv[1..3], ["switch-intent", "codex"]);
            assert_eq!(argv[4], expected_id);
            match argv[3].as_str() {
                "commit" => Err(TransportError::Timeout(10)),
                "inspect" => Ok(crate::test_support::output(0, &wire)),
                _ => panic!("unexpected verb after uncertain commit"),
            }
        });
        let client = AcctClient::for_node(&transport, &node());
        let error = client.switch_intent_commit(&id).unwrap_err();
        assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
        assert_eq!(error.evidence()[0].stage, CallStage::Dispatch);
        assert_eq!(transport.calls().len(), 1);
        let inspection = client
            .switch_intent_inspect(&id)
            .unwrap()
            .envelope
            .data
            .unwrap();
        assert_eq!(inspection.state, SwitchIntentState::Unknown);
        assert!(inspection.receipt.is_none());
        let calls = transport.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(request_args(&calls[0].1)[3], "commit");
        assert_eq!(request_args(&calls[1].1)[3], "inspect");

        for (exit, stdout, stderr) in [
            (2, "", "error: unrecognized subcommand 'switch-intent'"),
            (0, "malformed output", ""),
        ] {
            let transport = MockTransport::static_output(exit, stdout, stderr);
            let error = AcctClient::for_node(&transport, &node())
                .switch_intent_commit(&id)
                .unwrap_err();
            assert_eq!(transport.calls().len(), 1);
            assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
            assert_eq!(error.evidence()[0].stage, CallStage::Decode);
            assert_eq!(
                error.evidence()[0].command.as_deref(),
                Some("switch-intent codex commit")
            );
        }
    }

    fn fixture_agy_intent_request(windows_apply_saved: bool) -> AgySwitchIntentRequest {
        AgySwitchIntentRequest {
            target_alias: "reviewed-agy-target".into(),
            credential_id: "12345678-1234-1234-1234-123456789abc".into(),
            force_stop_external: windows_apply_saved,
            reload_desktop_servers: windows_apply_saved,
            apply_saved: windows_apply_saved,
        }
    }

    fn fixture_agy_intent_receipt(
        request: &AgySwitchIntentRequest,
        id: &str,
        committed: bool,
        layout: AgyIntentLayout,
    ) -> AgySwitchIntentReceipt {
        use acct_protocol::{
            AgyCredentialSource, AgyIntentAuthMethod, AgyIntentLicense, AgyIntentProcessPlan,
            AgyIntentRoute, AgyIntentSourcePresence, AgySwitchIntentAccount,
            AgySwitchIntentBinding,
        };
        let target = AgySwitchIntentAccount {
            alias: request.target_alias.clone(),
            credential_id: Some(request.credential_id.clone()),
            owner: "a".repeat(64),
            email: None,
            saved: true,
            reauth_pending: request.apply_saved,
            route: AgyIntentRoute {
                method: AgyIntentAuthMethod::Gcp,
                project_id: Some("fixture-project".into()),
                location: Some("eu".into()),
                license: AgyIntentLicense::Enterprise,
            },
        };
        let current = if request.apply_saved {
            target.clone()
        } else {
            AgySwitchIntentAccount {
                alias: "current-agy".into(),
                credential_id: Some("87654321-4321-4321-4321-cba987654321".into()),
                owner: "b".repeat(64),
                reauth_pending: false,
                route: AgyIntentRoute {
                    method: AgyIntentAuthMethod::Consumer,
                    project_id: None,
                    location: None,
                    license: AgyIntentLicense::Unknown,
                },
                ..target.clone()
            }
        };
        let source = |source, present| AgyIntentSourcePresence { source, present };
        let windows = matches!(
            layout,
            AgyIntentLayout::WindowsKeyring | AgyIntentLayout::WindowsFileOnly
        );
        let sources = if windows {
            vec![
                source(AgyCredentialSource::CredentialManager, true),
                source(AgyCredentialSource::UnifiedCli, true),
                source(AgyCredentialSource::UnifiedDesktop, true),
            ]
        } else {
            vec![
                source(AgyCredentialSource::LegacyCli, false),
                source(AgyCredentialSource::LegacyDesktop, false),
                source(AgyCredentialSource::UnifiedCli, true),
                source(AgyCredentialSource::UnifiedDesktop, false),
            ]
        };
        let receipt = AgySwitchIntentReceipt {
            confirmation: id.into(),
            expires_at: 1_800_000_000,
            binding: AgySwitchIntentBinding {
                request: request.clone(),
                target,
                current: Some(current),
                layout,
                sources,
                processes: AgyIntentProcessPlan {
                    external_pids: if request.force_stop_external {
                        vec![101]
                    } else {
                        vec![]
                    },
                    desktop_pids: if request.reload_desktop_servers {
                        vec![102]
                    } else {
                        vec![]
                    },
                    language_server_pids: if request.reload_desktop_servers {
                        vec![103]
                    } else {
                        vec![]
                    },
                    restart_daemon: false,
                },
                shared_home: if windows {
                    r"C:\fixture\home".into()
                } else {
                    "/fixture/home".into()
                },
                context_id: "d".repeat(64),
            },
            result: SwitchData {
                dry_run: !committed,
                provider: AccountProvider::Agy,
                scope: None,
                target_alias: request.target_alias.clone(),
                state_backend: None,
                actions: vec!["fixture reviewed AGY operation".into()],
                rollback_available: true,
                sessions: vec![],
            },
            committed,
        };
        assert!(acct_protocol::valid_agy_switch_intent_receipt(&receipt));
        receipt
    }

    fn fixture_agy_intent_wire(data: impl serde::Serialize, windows: bool) -> Value {
        let mut wire: Value = serde_json::from_str(&fixture_intent_envelope(data, true)).unwrap();
        if windows {
            wire["host"]["os"] = json!("windows");
        }
        wire
    }

    #[test]
    fn agy_switch_intent_exact_flags_three_verbs_and_typed_actual_receipts() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        use acct_protocol::SwitchIntentState;
        let id = "f".repeat(48);
        for windows_apply_saved in [false, true] {
            let request = fixture_agy_intent_request(windows_apply_saved);
            let layout = if windows_apply_saved {
                AgyIntentLayout::WindowsKeyring
            } else {
                AgyIntentLayout::LinuxUnified
            };
            let prepared = fixture_agy_intent_receipt(&request, &id, false, layout);
            let committed = fixture_agy_intent_receipt(&request, &id, true, layout);
            let prepared_wire = fixture_agy_intent_wire(&prepared, windows_apply_saved).to_string();
            let commit_wire = fixture_agy_intent_wire(&committed, windows_apply_saved).to_string();
            let inspected = AgySwitchIntentInspection {
                confirmation: id.clone(),
                state: SwitchIntentState::Committed,
                receipt: Some(committed.clone()),
            };
            let inspect_wire = fixture_agy_intent_wire(&inspected, windows_apply_saved).to_string();
            let mut expected_prepare = vec![
                "--json".into(),
                "switch-intent".into(),
                "agy".into(),
                "prepare".into(),
                request.target_alias.clone(),
                "--credential-id".into(),
                request.credential_id.clone(),
            ];
            if windows_apply_saved {
                expected_prepare.extend([
                    "--force-stop-external".to_owned(),
                    "--reload-desktop-servers".to_owned(),
                    "--apply-saved".to_owned(),
                ]);
            }
            let expected_id = id.clone();
            let transport = MockTransport::new(move |_, req| {
                let argv = request_args(req);
                let (wire, timeout) = match argv[3].as_str() {
                    "prepare" => {
                        assert_eq!(argv, expected_prepare);
                        (&prepared_wire, SWITCH_TIMEOUT_SECS)
                    }
                    "commit" => {
                        assert_eq!(
                            argv,
                            [
                                "--json",
                                "switch-intent",
                                "agy",
                                "commit",
                                expected_id.as_str()
                            ]
                        );
                        (&commit_wire, SWITCH_TIMEOUT_SECS)
                    }
                    "inspect" => {
                        assert_eq!(
                            argv,
                            [
                                "--json",
                                "switch-intent",
                                "agy",
                                "inspect",
                                expected_id.as_str()
                            ]
                        );
                        (&inspect_wire, READ_TIMEOUT_SECS)
                    }
                    _ => panic!("unexpected intent verb"),
                };
                assert_eq!(req.timeout_secs, Some(timeout));
                Ok(crate::test_support::output(0, wire))
            });
            let endpoint = if windows_apply_saved {
                ManagedNode::new("local", "fixture", NodeTarget::Local)
            } else {
                node()
            };
            let client = AcctClient::for_node(&transport, &endpoint);
            let prepare = client.agy_switch_intent_prepare(&request).unwrap();
            let commit = client.agy_switch_intent_commit(&id).unwrap();
            let inspect = client.agy_switch_intent_inspect(&id).unwrap();
            assert_eq!(prepare.envelope.data, Some(prepared));
            assert_eq!(commit.envelope.data, Some(committed));
            assert_eq!(inspect.envelope.data, Some(inspected));
            for (proofs, label) in [
                (&prepare.evidence, "switch-intent agy prepare"),
                (&commit.evidence, "switch-intent agy commit"),
                (&inspect.evidence, "switch-intent agy inspect"),
            ] {
                assert_eq!(proofs.len(), 1);
                let proof = &proofs[0];
                assert_eq!(proof.source, CallSource::Actual);
                assert_eq!(proof.stage, CallStage::Response);
                assert_eq!(proof.certainty, CallCertainty::ConfirmedSuccess);
                assert_eq!(proof.command.as_deref(), Some(label));
                assert_eq!(
                    proof
                        .host
                        .as_ref()
                        .unwrap()
                        .relation(&prepare.envelope.host),
                    acct_protocol::HostRelation::Confirmed
                );
                assert!(!format!("{proof:?}").contains(&id));
                assert!(!format!("{proof:?}").contains(&request.credential_id));
            }
            assert_eq!(transport.calls().len(), 3);
        }
    }

    #[test]
    fn agy_switch_intent_rejects_altered_prepare_or_incomplete_host_and_plan() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        let request = fixture_agy_intent_request(true);
        let id = "f".repeat(48);
        let receipt =
            fixture_agy_intent_receipt(&request, &id, false, AgyIntentLayout::WindowsKeyring);
        let valid = fixture_agy_intent_wire(&receipt, true);
        let mut different_request = request.clone();
        different_request.target_alias = "another-agy-target".into();
        different_request.credential_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into();
        let changed = fixture_agy_intent_receipt(
            &different_request,
            &id,
            false,
            AgyIntentLayout::WindowsKeyring,
        );
        let mut no_force = valid.clone();
        no_force["data"]["binding"]["request"]["force_stop_external"] = json!(false);
        no_force["data"]["binding"]["processes"]["external_pids"] = json!([]);
        let mut missing_source = valid.clone();
        missing_source["data"]["binding"]["sources"]
            .as_array_mut()
            .unwrap()
            .pop();
        let mut unauthorized_process = valid.clone();
        unauthorized_process["data"]["binding"]["processes"]["desktop_pids"] = json!([1]);
        let mut wrong_route = valid.clone();
        wrong_route["data"]["binding"]["target"]["route"]["method"] = json!("consumer");
        let mut wrong_provider = valid.clone();
        wrong_provider["data"]["result"]["provider"] = json!("codex");
        let mut weak_host = valid.clone();
        weak_host["host"]
            .as_object_mut()
            .unwrap()
            .remove("evidence");
        let mut malformed_host = valid.clone();
        malformed_host["host"]["evidence"]["principal_context"] = json!("invalid");
        let mut wrong_platform = valid.clone();
        wrong_platform["host"]["os"] = json!("linux");
        let mut wrong_phase = valid.clone();
        wrong_phase["data"]["committed"] = json!(true);
        wrong_phase["data"]["result"]["dry_run"] = json!(false);
        for wire in [
            fixture_agy_intent_wire(changed, true),
            no_force,
            missing_source,
            unauthorized_process,
            wrong_route,
            wrong_provider,
            weak_host,
            malformed_host,
            wrong_platform,
            wrong_phase,
        ] {
            let transport = MockTransport::static_output(0, &wire.to_string(), "");
            let error = AcctClient::for_node(&transport, &node())
                .agy_switch_intent_prepare(&request)
                .unwrap_err();
            let proof = &error.evidence()[0];
            assert_eq!(proof.source, CallSource::Actual);
            assert_eq!(proof.stage, CallStage::Decode);
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.command.as_deref(), Some("switch-intent agy prepare"));
            assert_eq!(transport.calls().len(), 1);
        }

        let transport = MockTransport::new(|_, _| panic!("invalid route dispatched"));
        let client = AcctClient::for_node(&transport, &node());
        for invalid in [
            AgySwitchIntentRequest {
                target_alias: "--force".into(),
                ..request.clone()
            },
            AgySwitchIntentRequest {
                target_alias: "bad\nname".into(),
                ..request.clone()
            },
            AgySwitchIntentRequest {
                credential_id: "wrong-uuid".into(),
                ..request.clone()
            },
        ] {
            let error = client.agy_switch_intent_prepare(&invalid).unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::NotDispatched);
            assert_eq!(error.evidence()[0].stage, CallStage::Route);
        }
        assert!(client.agy_switch_intent_commit("--force").is_err());
        assert!(client.agy_switch_intent_inspect("bad-id").is_err());
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn agy_switch_intent_rejects_wrong_commit_or_inspection_phase_and_id() {
        use acct_protocol::SwitchIntentState;
        let id = "f".repeat(48);
        let request = fixture_agy_intent_request(false);
        let prepared =
            fixture_agy_intent_receipt(&request, &id, false, AgyIntentLayout::LinuxUnified);
        let committed =
            fixture_agy_intent_receipt(&request, &id, true, AgyIntentLayout::LinuxUnified);
        let mut wrong_commit = committed.clone();
        wrong_commit.confirmation = "e".repeat(48);
        for receipt in [wrong_commit, prepared.clone()] {
            let transport = MockTransport::static_output(
                0,
                &fixture_agy_intent_wire(receipt, false).to_string(),
                "",
            );
            let error = AcctClient::for_node(&transport, &node())
                .agy_switch_intent_commit(&id)
                .unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
            assert_eq!(
                error.evidence()[0].command.as_deref(),
                Some("switch-intent agy commit")
            );
            assert_eq!(transport.calls().len(), 1);
        }

        for (confirmation, state, receipt, valid) in [
            (
                id.clone(),
                SwitchIntentState::Prepared,
                Some(prepared.clone()),
                true,
            ),
            (id.clone(), SwitchIntentState::Unknown, None, true),
            (id.clone(), SwitchIntentState::Expired, None, true),
            (id.clone(), SwitchIntentState::Consumed, None, true),
            (id.clone(), SwitchIntentState::Committed, None, false),
            (
                id.clone(),
                SwitchIntentState::Unknown,
                Some(committed.clone()),
                false,
            ),
            (
                id.clone(),
                SwitchIntentState::Prepared,
                Some(committed),
                false,
            ),
            ("e".repeat(48), SwitchIntentState::Unknown, None, false),
        ] {
            let inspection = AgySwitchIntentInspection {
                confirmation,
                state,
                receipt,
            };
            let wire = fixture_agy_intent_wire(&inspection, false).to_string();
            let transport = MockTransport::static_output(0, &wire, "");
            let reply = AcctClient::for_node(&transport, &node()).agy_switch_intent_inspect(&id);
            if valid {
                assert_eq!(reply.unwrap().envelope.data, Some(inspection));
            } else {
                let error = reply.unwrap_err();
                assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
                assert_eq!(error.evidence()[0].stage, CallStage::Decode);
            }
            assert_eq!(
                request_args(&transport.calls()[0].1),
                ["--json", "switch-intent", "agy", "inspect", id.as_str()]
            );
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn agy_switch_intent_timeout_and_old_cli_never_replay_or_fall_back() {
        use acct_protocol::SwitchIntentState;
        let id = "f".repeat(48);
        let unknown = AgySwitchIntentInspection {
            confirmation: id.clone(),
            state: SwitchIntentState::Unknown,
            receipt: None,
        };
        let inspect_wire = fixture_agy_intent_wire(unknown, false).to_string();
        let transport = MockTransport::new(move |_, req| match request_args(req)[3].as_str() {
            "commit" => Err(TransportError::Timeout(300)),
            "inspect" => Ok(crate::test_support::output(0, &inspect_wire)),
            _ => panic!("unreviewed fallback"),
        });
        let client = AcctClient::for_node(&transport, &node());
        let error = client.agy_switch_intent_commit(&id).unwrap_err();
        assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
        assert_eq!(error.evidence()[0].stage, CallStage::Dispatch);
        assert_eq!(transport.calls().len(), 1);
        let inspection = client
            .agy_switch_intent_inspect(&id)
            .unwrap()
            .envelope
            .data
            .unwrap();
        assert_eq!(inspection.state, SwitchIntentState::Unknown);
        assert!(inspection.receipt.is_none());
        assert_eq!(transport.calls().len(), 2);
        for (exit, stdout, stderr) in [
            (2, "", "error: unrecognized subcommand 'agy'"),
            (0, "malformed response", ""),
        ] {
            let transport = MockTransport::static_output(exit, stdout, stderr);
            let error = AcctClient::for_node(&transport, &node())
                .agy_switch_intent_commit(&id)
                .unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
            assert_eq!(error.evidence()[0].stage, CallStage::Decode);
            assert_eq!(
                error.evidence()[0].command.as_deref(),
                Some("switch-intent agy commit")
            );
            assert_eq!(transport.calls().len(), 1);
        }

        let mut failed: Value = serde_json::from_str(&envelope(
            false,
            "switch-intent",
            Value::Null,
            Some(ErrorInfo {
                code: error_codes::PREFLIGHT_BLOCKED.into(),
                message: "reviewed switch no longer matches".into(),
                details: None,
            }),
        ))
        .unwrap();
        failed["host"]["evidence"] = json!({
            "acct_version":"0.4.0",
            "instance_context":"a".repeat(64),
            "principal_context":"b".repeat(64)
        });
        let transport = MockTransport::static_output(3, &failed.to_string(), "");
        let response = AcctClient::for_node(&transport, &node())
            .agy_switch_intent_commit(&id)
            .unwrap();
        assert!(!response.ok());
        assert!(response.envelope.data.is_none());
        assert_eq!(
            response.evidence[0].certainty,
            CallCertainty::ConfirmedFailure
        );
        assert_eq!(response.evidence[0].stage, CallStage::Response);
        assert_eq!(transport.calls().len(), 1);

        let request = fixture_agy_intent_request(false);
        let committed =
            fixture_agy_intent_receipt(&request, &id, true, AgyIntentLayout::LinuxUnified);
        let mut wire = fixture_agy_intent_wire(committed, false);
        let prior_host: acct_protocol::HostInfo =
            serde_json::from_value(wire["host"].clone()).unwrap();
        wire["host"]["evidence"]["instance_context"] = json!("e".repeat(64));
        let transport = MockTransport::static_output(0, &wire.to_string(), "");
        let response = AcctClient::for_node(&transport, &node())
            .agy_switch_intent_commit(&id)
            .unwrap();
        assert_eq!(
            response.evidence[0]
                .host
                .as_ref()
                .unwrap()
                .relation(&prior_host),
            acct_protocol::HostRelation::Changed
        );
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn desktop_resume_lease_reads_and_releases_exact_review_without_fallback() {
        use acct_protocol::{
            DesktopResumeLeaseInspection, DesktopResumeLeasePhase,
            DesktopResumeLeaseReleaseReceipt, DesktopResumeLeaseState,
        };
        let binding = "c".repeat(64);
        let inspected = DesktopResumeLeaseInspection {
            phase: Some(DesktopResumeLeasePhase::Running),
            failure: None,
            target: None,
            follow_up_confirmed: Some(false),
            state: DesktopResumeLeaseState::PendingReview,
            review_binding: Some(binding.clone()),
            can_release: true,
            requires_confirmed_stopped: true,
        };
        let receipt = DesktopResumeLeaseReleaseReceipt {
            review_binding: binding.clone(),
            released: true,
        };
        let make_wire = |data: Value| {
            let mut w: Value = serde_json::from_str(&envelope(true, "jobs", data, None)).unwrap();
            w["host"]["evidence"] = json!({"acct_version":"0.4.0","instance_context":"a".repeat(64),"principal_context":"b".repeat(64)});
            w.to_string()
        };
        let inspect_wire = make_wire(serde_json::to_value(&inspected).unwrap());
        let release_wire = make_wire(serde_json::to_value(&receipt).unwrap());
        let expect = binding.clone();
        let transport = MockTransport::new(move |_, request| {
            let argv = request_args(request);
            let w = match argv[1..]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["jobs", "resume-lease-inspect"] => &inspect_wire,
                ["jobs", "resume-lease-release", id, "--confirmed-stopped"] => {
                    assert_eq!(*id, expect);
                    &release_wire
                }
                _ => panic!("unexpected command"),
            };
            Ok(crate::test_support::output(0, w))
        });
        let client = AcctClient::for_node(&transport, &node());
        assert_eq!(
            client.desktop_resume_lease_inspect().unwrap().envelope.data,
            Some(inspected)
        );
        assert_eq!(
            client
                .desktop_resume_lease_release(&binding, true)
                .unwrap()
                .envelope
                .data,
            Some(receipt)
        );
        assert_eq!(transport.calls().len(), 2);
        assert!(client.desktop_resume_lease_release("bad-id", true).is_err());
        assert_eq!(transport.calls().len(), 2);
        let bad = make_wire(json!({"review_binding":"d".repeat(64),"released":true}));
        let transport = MockTransport::new(move |_, _| Ok(crate::test_support::output(0, &bad)));
        assert!(AcctClient::for_node(&transport, &node())
            .desktop_resume_lease_release(&binding, false)
            .is_err());
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn device_and_recovery_inspection_are_exact_typed_independent_reads() {
        use acct_protocol::{
            DeviceInspectData, RecoveryAdvice, RecoveryInspection, RecoveryReason, RecoveryScope,
            RecoverySource, RecoverySourceKind, RecoveryState,
        };
        let source = |kind, scope| RecoverySource {
            scope,
            kind,
            state: RecoveryState::Clear,
            reason: RecoveryReason::Absent,
            advice: RecoveryAdvice::None,
            marker_count: Some(0),
        };
        let codex = RecoveryInspection {
            provider: AccountProvider::Codex,
            sources: vec![
                source(
                    RecoverySourceKind::TransactionJournal,
                    RecoveryScope::Shared,
                ),
                source(RecoverySourceKind::NativeFence, RecoveryScope::Shared),
            ],
            review_binding: None,
        };
        let mut agy = RecoveryInspection {
            provider: AccountProvider::Agy,
            sources: codex.sources.clone(),
            review_binding: None,
        };
        agy.sources.extend([
            source(RecoverySourceKind::IsolatedRun, RecoveryScope::Isolated),
            source(RecoverySourceKind::IsolatedHandoff, RecoveryScope::Isolated),
        ]);
        let device = DeviceInspectData {
            cli_version: "0.4.0".into(),
            independent_providers: 1,
            codex_switch_intent: 1,
            codex_resume_lease: 1,
            agy_switch_intent: 1,
            recovery_inspection: 2,
        };
        let strong = |command: &str, data: Value| {
            let mut wire: Value =
                serde_json::from_str(&envelope(true, command, data, None)).unwrap();
            wire["host"]["evidence"] = json!({"acct_version":"0.4.0","instance_context":"a".repeat(64),"principal_context":"b".repeat(64)});
            wire.to_string()
        };
        let device_wire = strong("device", serde_json::to_value(&device).unwrap());
        let codex_wire = strong("recovery", serde_json::to_value(&codex).unwrap());
        let agy_wire = strong("recovery", serde_json::to_value(&agy).unwrap());
        let transport = MockTransport::new(move |_, request| {
            let argv = request_args(request);
            let wire = match argv[1..]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["device", "inspect"] => &device_wire,
                ["recovery", "inspect", "codex"] => &codex_wire,
                ["recovery", "inspect", "agy"] => &agy_wire,
                _ => panic!("unexpected read"),
            };
            Ok(crate::test_support::output(0, wire))
        });
        let client = AcctClient::for_node(&transport, &node());
        let info = client.device_inspect().unwrap();
        let c = client.recovery_inspect(AccountProvider::Codex).unwrap();
        let a = client.recovery_inspect(AccountProvider::Agy).unwrap();
        assert_eq!(info.envelope.data, Some(device.clone()));
        assert_eq!(c.envelope.data, Some(codex.clone()));
        assert_eq!(a.envelope.data, Some(agy.clone()));
        assert_eq!(info.evidence[0].command.as_deref(), Some("device inspect"));
        assert_eq!(
            c.evidence[0].command.as_deref(),
            Some("recovery inspect codex")
        );
        assert_eq!(
            a.evidence[0].command.as_deref(),
            Some("recovery inspect agy")
        );
        assert_eq!(transport.calls().len(), 3);

        let mut missing = agy.clone();
        missing.sources.pop();
        for wire in [
            strong("recovery", serde_json::to_value(&codex).unwrap()),
            strong("recovery", serde_json::to_value(missing).unwrap()),
        ] {
            let transport = MockTransport::static_output(0, &wire, "");
            let error = AcctClient::for_node(&transport, &node())
                .recovery_inspect(AccountProvider::Agy)
                .unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
            assert_eq!(transport.calls().len(), 1);
        }

        // An earlier capability version stays an honest read, not a
        // negotiated upgrade to the bound recovery apply protocol.
        let legacy = DeviceInspectData {
            recovery_inspection: 1,
            agy_switch_intent: 0,
            codex_resume_lease: 0,
            ..device
        };
        let mut legacy_wire = serde_json::to_value(&legacy).unwrap();
        legacy_wire
            .as_object_mut()
            .unwrap()
            .remove("agy_switch_intent");
        legacy_wire
            .as_object_mut()
            .unwrap()
            .remove("codex_resume_lease");
        let transport = MockTransport::static_output(0, &strong("device", legacy_wire), "");
        assert_eq!(
            AcctClient::for_node(&transport, &node())
                .device_inspect()
                .unwrap()
                .envelope
                .data,
            Some(legacy)
        );
        assert_eq!(transport.calls().len(), 1);

        // Complete read-only recovery inspections remain valid on old peers,
        // but a missing generation binding cannot authorize a recovery.
        let mut pending = codex;
        pending.sources[0].state = RecoveryState::Pending;
        pending.sources[0].reason = RecoveryReason::MarkerPresent;
        pending.sources[0].advice = RecoveryAdvice::ReviewTransaction;
        pending.sources[0].marker_count = Some(1);
        pending.sources[1].state = RecoveryState::Pending;
        pending.sources[1].reason = RecoveryReason::OwnedFence;
        pending.sources[1].advice = RecoveryAdvice::ReviewTransaction;
        pending.sources[1].marker_count = Some(1);
        for binding in [None, Some("c".repeat(64))] {
            pending.review_binding = binding.clone();
            let transport = MockTransport::static_output(
                0,
                &strong("recovery", serde_json::to_value(&pending).unwrap()),
                "",
            );
            let reply = AcctClient::for_node(&transport, &node())
                .recovery_inspect(AccountProvider::Codex)
                .unwrap();
            let actual = reply.envelope.data.unwrap();
            assert_eq!(actual, pending);
            assert_eq!(actual.can_review_shared_recovery(), binding.is_some());
            assert_eq!(transport.calls().len(), 1);
        }
        pending.review_binding = Some("invalid".into());
        let transport = MockTransport::static_output(
            0,
            &strong("recovery", serde_json::to_value(pending).unwrap()),
            "",
        );
        assert!(AcctClient::for_node(&transport, &node())
            .recovery_inspect(AccountProvider::Codex)
            .is_err());
        assert_eq!(transport.calls().len(), 1);
    }

    fn fixture_recovery_receipt(
        provider: AccountProvider,
        binding: &str,
        recovered: bool,
    ) -> acct_protocol::RecoveryApplyReceipt {
        acct_protocol::RecoveryApplyReceipt {
            review_binding: binding.into(),
            result: RecoverData {
                provider,
                recovered,
                status: if recovered {
                    "recovered"
                } else if provider == AccountProvider::Codex {
                    "clear"
                } else {
                    "clean"
                }
                .into(),
                message: "fixture recovery result".into(),
                details: (provider == AccountProvider::Agy && recovered)
                    .then(|| json!({"interrupted_pids":[112,208]})),
            },
        }
    }

    fn fixture_recovery_wire(data: impl serde::Serialize) -> Value {
        let mut document: Value = serde_json::from_str(&envelope(
            true,
            "recovery",
            serde_json::to_value(data).unwrap(),
            None,
        ))
        .unwrap();
        document["host"]["evidence"] = json!({
            "acct_version":"0.4.0",
            "instance_context":"a".repeat(64),
            "principal_context":"b".repeat(64)
        });
        document
    }

    #[test]
    fn recovery_apply_exact_provider_binding_and_actual_receipt() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        let binding = "c".repeat(64);
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            for recovered in [true, false] {
                let receipt = fixture_recovery_receipt(provider, &binding, recovered);
                let wire = fixture_recovery_wire(&receipt).to_string();
                let expected_binding = binding.clone();
                let transport = MockTransport::new(move |_, req| {
                    assert_eq!(
                        request_args(req),
                        [
                            "--json",
                            "recovery",
                            "apply",
                            provider_name(provider),
                            expected_binding.as_str()
                        ]
                    );
                    assert_eq!(req.timeout_secs, Some(RECOVER_TIMEOUT_SECS));
                    Ok(crate::test_support::output(0, &wire))
                });
                let response = AcctClient::for_node(&transport, &node())
                    .recovery_apply(provider, &binding)
                    .unwrap();
                assert!(response.ok());
                assert_eq!(response.envelope.data, Some(receipt));
                assert_eq!(response.evidence.len(), 1);
                let proof = &response.evidence[0];
                assert_eq!(proof.source, CallSource::Actual);
                assert_eq!(proof.stage, CallStage::Response);
                assert_eq!(proof.certainty, CallCertainty::ConfirmedSuccess);
                let label = format!("recovery apply {}", provider_name(provider));
                assert_eq!(proof.command.as_deref(), Some(label.as_str()));
                assert_eq!(
                    proof
                        .host
                        .as_ref()
                        .unwrap()
                        .relation(&response.envelope.host),
                    acct_protocol::HostRelation::Confirmed
                );
                assert!(!format!("{proof:?}").contains(&binding));
                assert_eq!(transport.calls().len(), 1);
            }
        }
    }

    #[test]
    fn recovery_apply_rejects_wrong_binding_provider_receipt_and_weak_host_without_retry() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        let binding = "c".repeat(64);
        let receipt = fixture_recovery_receipt(AccountProvider::Codex, &binding, true);
        let valid = fixture_recovery_wire(receipt);
        let mut wrong_binding = valid.clone();
        wrong_binding["data"]["review_binding"] = json!("d".repeat(64));
        let mut wrong_provider = valid.clone();
        wrong_provider["data"]["result"]["provider"] = json!("agy");
        let mut wrong_state = valid.clone();
        wrong_state["data"]["result"]["status"] = json!("clear");
        let mut wrong_details = valid.clone();
        wrong_details["data"]["result"]["details"] = json!({"unreviewed":true});
        let mut weak_host = valid.clone();
        weak_host["host"]
            .as_object_mut()
            .unwrap()
            .remove("evidence");
        let mut malformed_host = valid.clone();
        malformed_host["host"]["evidence"]["principal_context"] = json!("not-a-context");
        let mut wrong_command = valid.clone();
        wrong_command["command"] = json!("recover");

        for wire in [
            wrong_binding,
            wrong_provider,
            wrong_state,
            wrong_details,
            weak_host,
            malformed_host,
            wrong_command,
        ] {
            let transport = MockTransport::static_output(0, &wire.to_string(), "");
            let error = AcctClient::for_node(&transport, &node())
                .recovery_apply(AccountProvider::Codex, &binding)
                .unwrap_err();
            let proof = &error.evidence()[0];
            assert_eq!(proof.source, CallSource::Actual);
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.stage, CallStage::Decode);
            assert_eq!(proof.command.as_deref(), Some("recovery apply codex"));
            assert_eq!(transport.calls().len(), 1);
            assert_eq!(
                request_args(&transport.calls()[0].1),
                ["--json", "recovery", "apply", "codex", binding.as_str()]
            );
        }

        let transport = MockTransport::new(|_, _| panic!("invalid binding dispatched"));
        let client = AcctClient::for_node(&transport, &node());
        for invalid in ["".into(), "A".repeat(64), "--force".into(), "c".repeat(63)] {
            let error = client
                .recovery_apply(AccountProvider::Agy, &invalid)
                .unwrap_err();
            let proof = &error.evidence()[0];
            assert_eq!(proof.source, CallSource::Derived);
            assert_eq!(proof.stage, CallStage::Route);
            assert_eq!(proof.certainty, CallCertainty::NotDispatched);
            assert_eq!(proof.command.as_deref(), Some("recovery apply agy"));
        }
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn recovery_apply_linux_interrupted_pids_are_exact_bounded_typed_metadata() {
        let binding = "c".repeat(64);
        // Linux recovery may legitimately report the journal's interrupted
        // process IDs, including an empty set. Windows may omit the detail.
        for details in [
            None,
            Some(json!({"interrupted_pids":[]})),
            Some(json!({"interrupted_pids":[7,u32::MAX]})),
        ] {
            let mut receipt = fixture_recovery_receipt(AccountProvider::Agy, &binding, true);
            receipt.result.details = details;
            let wire = fixture_recovery_wire(&receipt).to_string();
            let transport = MockTransport::static_output(0, &wire, "");
            let response = AcctClient::for_node(&transport, &node())
                .recovery_apply(AccountProvider::Agy, &binding)
                .unwrap();
            assert_eq!(response.envelope.data, Some(receipt));
            assert_eq!(
                response.evidence[0].certainty,
                CallCertainty::ConfirmedSuccess
            );
            assert_eq!(transport.calls().len(), 1);
        }

        for (provider, recovered, details) in [
            (
                AccountProvider::Codex,
                true,
                json!({"interrupted_pids":[7]}),
            ),
            (AccountProvider::Agy, false, json!({"interrupted_pids":[7]})),
            (
                AccountProvider::Agy,
                true,
                json!({"interrupted_pids":[7], "raw":"canary"}),
            ),
            (AccountProvider::Agy, true, json!({"interrupted_pids":"7"})),
            (
                AccountProvider::Agy,
                true,
                json!({"interrupted_pids":["7"]}),
            ),
            (AccountProvider::Agy, true, json!({"interrupted_pids":[0]})),
            (AccountProvider::Agy, true, json!({"interrupted_pids":[-1]})),
            (
                AccountProvider::Agy,
                true,
                json!({"interrupted_pids":[4294967296_u64]}),
            ),
            (
                AccountProvider::Agy,
                true,
                json!({"interrupted_pids":[7.5]}),
            ),
        ] {
            let mut receipt = fixture_recovery_receipt(provider, &binding, recovered);
            receipt.result.details = Some(details);
            let wire = fixture_recovery_wire(&receipt).to_string();
            let transport = MockTransport::static_output(0, &wire, "");
            let error = AcctClient::for_node(&transport, &node())
                .recovery_apply(provider, &binding)
                .unwrap_err();
            assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
            assert_eq!(error.evidence()[0].stage, CallStage::Decode);
            assert_eq!(transport.calls().len(), 1);
        }
    }

    #[test]
    fn recovery_apply_interruption_or_old_parser_never_replays_or_falls_back() {
        use crate::fleet::{CallCertainty, CallSource, CallStage};
        let binding = "c".repeat(64);
        let transport = MockTransport::new(|_, _| Err(TransportError::Timeout(120)));
        let error = AcctClient::for_node(&transport, &node())
            .recovery_apply(AccountProvider::Agy, &binding)
            .unwrap_err();
        assert_eq!(error.evidence()[0].certainty, CallCertainty::Uncertain);
        assert_eq!(error.evidence()[0].stage, CallStage::Dispatch);
        assert_eq!(error.evidence()[0].source, CallSource::Actual);
        assert_eq!(
            error.evidence()[0].command.as_deref(),
            Some("recovery apply agy")
        );
        assert_eq!(transport.calls().len(), 1);
        for (exit, stdout, stderr) in [
            (2, "", "error: unrecognized subcommand 'apply'"),
            (0, "malformed output", ""),
        ] {
            let transport = MockTransport::static_output(exit, stdout, stderr);
            let error = AcctClient::for_node(&transport, &node())
                .recovery_apply(AccountProvider::Agy, &binding)
                .unwrap_err();
            let proof = &error.evidence()[0];
            assert_eq!(proof.source, CallSource::Actual);
            assert_eq!(proof.stage, CallStage::Decode);
            assert_eq!(proof.certainty, CallCertainty::Uncertain);
            assert_eq!(proof.command.as_deref(), Some("recovery apply agy"));
            assert_eq!(transport.calls().len(), 1);
        }

        // An actual typed failure is retained as a response, not a recovered
        // result or proof that the requested recovery never started.
        let mut failed: Value = serde_json::from_str(&envelope(
            false,
            "recovery",
            Value::Null,
            Some(ErrorInfo {
                code: "PREFLIGHT_BLOCKED".into(),
                message: "review generation no longer matches".into(),
                details: None,
            }),
        ))
        .unwrap();
        failed["host"]["evidence"] = json!({
            "acct_version":"0.4.0",
            "instance_context":"a".repeat(64),
            "principal_context":"b".repeat(64)
        });
        let transport = MockTransport::static_output(3, &failed.to_string(), "");
        let response = AcctClient::for_node(&transport, &node())
            .recovery_apply(AccountProvider::Agy, &binding)
            .unwrap();
        assert!(!response.ok());
        assert!(response.envelope.data.is_none());
        assert_eq!(
            response.evidence[0].certainty,
            CallCertainty::ConfirmedFailure
        );
        assert_eq!(response.evidence[0].stage, CallStage::Response);
        assert_eq!(transport.calls().len(), 1);
    }

    #[test]
    fn recovery_apply_preserves_actual_host_for_prior_review_comparison() {
        let binding = "c".repeat(64);
        let old = fixture_recovery_wire(fixture_recovery_receipt(
            AccountProvider::Codex,
            &binding,
            true,
        ));
        let prior_host: acct_protocol::HostInfo =
            serde_json::from_value(old["host"].clone()).unwrap();
        let mut changed = old;
        changed["host"]["evidence"]["instance_context"] = json!("e".repeat(64));
        let transport = MockTransport::static_output(0, &changed.to_string(), "");
        let response = AcctClient::for_node(&transport, &node())
            .recovery_apply(AccountProvider::Codex, &binding)
            .unwrap();
        let actual_host = response.evidence[0].host.as_ref().unwrap();
        assert_eq!(
            actual_host.relation(&prior_host),
            acct_protocol::HostRelation::Changed
        );
        assert_eq!(
            actual_host.relation(&response.envelope.host),
            acct_protocol::HostRelation::Confirmed
        );
        assert_eq!(transport.calls().len(), 1);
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
        match error.root_cause() {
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
    fn warmup_fleet_validates_endpoint_preconditions_and_separates_manual_requests() {
        let transport = MockTransport::static_output(0, "{}", "");
        let client = AcctClient::for_node(&transport, &node());
        let id = "a".repeat(32);
        let owner = "b".repeat(32);
        assert!(client.schedule_warmup_fleet(&owner, "bad", None).is_err());
        assert!(client
            .schedule_warmup_fleet("leave", &id, Some("--json"))
            .is_err());
        assert!(transport.requests().is_empty());
        let _ = client.schedule_warmup_fleet(&owner, &id, None);
        let _ = client.schedule_warmup_fleet("leave", &id, Some(&owner));
        let _ = client.warmup_codex_mode(&["slot".into()], false, true);
        let requests = transport.requests();
        assert_eq!(
            request_args(&requests[0].1),
            [
                "--json",
                "schedule",
                "warmup",
                "fleet",
                &owner,
                "--expect-instance",
                &id,
                "--expect-authority",
                "none"
            ]
        );
        assert_eq!(
            request_args(&requests[1].1),
            [
                "--json",
                "schedule",
                "warmup",
                "fleet",
                "leave",
                "--expect-instance",
                &id,
                "--expect-authority",
                &owner
            ]
        );
        assert_eq!(
            request_args(&requests[2].1),
            ["--json", "warmup", "codex", "--manual", "slot"]
        );
    }

    #[test]
    fn confirmed_warmup_targets_never_retry_against_old_cli_and_reject_invalid_before_rpc() {
        let expected = acct_protocol::WarmupTargetExpectation {
            alias: "reviewed".into(),
            owner: "a".repeat(64),
            home_sha256: "b".repeat(64),
        };
        let aliases = vec!["reviewed".into()];
        let old_stdout = envelope(
            false,
            "schedule",
            json!(null),
            Some(ErrorInfo {
                code: error_codes::INVALID_ARGS.into(),
                message: "Unknown command or argument. Use --help for usage".into(),
                details: None,
            }),
        );
        let transport = MockTransport::static_output(2, &old_stdout, "");
        let client = AcctClient::for_node(&transport, &node());
        let cadence = || WarmupCadence::Periodic {
            interval_mins: Some(240),
            cron: None,
        };
        assert!(client
            .schedule_warmup_enable_expected(cadence(), &aliases, false, 0, &[])
            .is_err());
        assert!(client
            .schedule_warmup_enable_expected(
                cadence(),
                &["different".into()],
                false,
                0,
                std::slice::from_ref(&expected)
            )
            .is_err());
        assert!(client
            .schedule_warmup_enable_expected(
                cadence(),
                &[],
                true,
                0,
                &[expected.clone(), expected.clone()]
            )
            .is_err());
        assert!(transport.requests().is_empty());

        let error = client
            .schedule_warmup_enable_expected(
                cadence(),
                &aliases,
                false,
                0,
                std::slice::from_ref(&expected),
            )
            .unwrap_err();
        assert!(error.to_string().contains("No unbound retry"));
        assert!(!error.to_string().contains(&expected.owner));
        assert!(!error.to_string().contains(&expected.home_sha256));
        let calls = transport.requests();
        assert_eq!(calls.len(), 1);
        let args = request_args(&calls[0].1);
        assert_eq!(
            &args[..args.len() - 1],
            [
                "--json",
                "schedule",
                "warmup",
                "enable",
                "--interval-mins",
                "240",
                "--accounts",
                "reviewed",
                "--expect-targets-json"
            ]
        );
        assert_eq!(
            acct_protocol::parse_warmup_target_expectations(args.last().unwrap()).unwrap(),
            vec![expected]
        );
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
        assert!(
            matches!(error.root_cause(), TransportError::Protocol { stderr, .. } if stderr.is_empty())
        );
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
    fn json_agy_login_preserves_subscription_intent_and_rejects_gcp_without_dispatch() {
        use acct_protocol::{AgyLoginBilling, SharedLoginIntent};
        let id = "12345678-1234-4321-abcd-1234567890ab";
        let subscription = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Subscription,
            expected_identity: Some(id.into()),
        };
        let gcp = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Gcp {
                project_id: "test-project".into(),
                location: None,
            },
            expected_identity: None,
        };
        let transport = MockTransport::static_output(
            2,
            "",
            "error: unexpected argument '--agy-billing' found\nhttps://invalid.test/secret-token",
        );
        let local = ManagedNode::new("local", "Local", NodeTarget::Local);
        let client = AcctClient::for_node(&transport, &local);
        assert!(client
            .account_login_bound(AccountProvider::Agy, "fixture", None, Some(&gcp))
            .is_err());
        assert!(client
            .account_login_bound(
                AccountProvider::Agy,
                "fixture",
                Some(AccountScope::Headless),
                Some(&subscription)
            )
            .is_err());
        assert!(client
            .account_login_bound(AccountProvider::Codex, "fixture", None, Some(&subscription))
            .is_err());
        assert!(transport.requests().is_empty());
        let error = client
            .account_login_bound(AccountProvider::Agy, "fixture", None, Some(&subscription))
            .unwrap_err()
            .to_string();
        assert!(error.contains("AGY billing login unsupported"));
        assert!(!error.contains("secret-token"));
        let requests = transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            request_args(&requests[0].1),
            [
                "--json",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--agy-billing",
                "subscription",
                "--agy-expected-identity",
                id
            ]
        );
    }

    #[test]
    fn agy_receipt_and_project_note_have_exact_commands_and_no_implicit_login() {
        use acct_protocol::{AgyLoginBilling, SharedLoginIntent};
        let attempt = "11111111-1111-4111-abcd-111111111111";
        let source = "12345678-1234-4321-abcd-1234567890ab";
        let transport =
            MockTransport::static_output(2, "", "error: unexpected argument '--agy-attempt' found");
        let local = ManagedNode::new("local", "Local", NodeTarget::Local);
        let client = AcctClient::for_node(&transport, &local);
        let region = SharedLoginIntent::AgyRegion {
            billing: AgyLoginBilling::Gcp {
                project_id: "test-project".into(),
                location: Some("eu".into()),
            },
            source_identity: source.into(),
        };
        assert!(client
            .account_login_with_attempt(
                AccountProvider::Agy,
                "new",
                None,
                Some(&region),
                Some(attempt)
            )
            .is_err());
        assert!(client.agy_login_receipt("bad").is_err());
        assert!(client
            .agy_project_note("project/invalid", Some("Note"))
            .is_err());
        assert!(client
            .agy_project_note("test-project", Some("bad\nlabel"))
            .is_err());
        assert!(transport.requests().is_empty());
        let sub = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Subscription,
            expected_identity: None,
        };
        let e = client
            .account_login_with_attempt(
                AccountProvider::Agy,
                "new",
                None,
                Some(&sub),
                Some(attempt),
            )
            .unwrap_err();
        assert!(e.to_string().contains("AGY billing login unsupported"));
        let _ = client.agy_login_receipt(attempt);
        let _ = client.agy_project_note("test-project", Some("团队项目"));
        let _ = client.agy_project_note("test-project", None);
        let requests = transport.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            request_args(&requests[0].1),
            [
                "--json",
                "accounts",
                "login",
                "agy",
                "new",
                "--agy-billing",
                "subscription",
                "--agy-attempt",
                attempt
            ]
        );
        assert_eq!(
            request_args(&requests[1].1),
            ["--json", "accounts", "login-receipt", "agy", attempt]
        );
        assert_eq!(
            request_args(&requests[2].1),
            [
                "--json",
                "accounts",
                "agy-project-note",
                "test-project",
                "--name",
                "团队项目"
            ]
        );
        assert_eq!(
            request_args(&requests[3].1),
            [
                "--json",
                "accounts",
                "agy-project-note",
                "test-project",
                "--clear"
            ]
        );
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
            evidence: None,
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
            evidence: Vec::new(),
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
            evidence: Vec::new(),
        };
        assert!(!failed.ok());
        assert_eq!(
            failed.error_message().as_deref(),
            Some("PARTIAL_FAILURE: one failed")
        );
    }
    #[test]
    fn only_typed_local_application_start_and_resume_use_handoff() {
        let mut local = ManagedNode::new("local", "fixture", NodeTarget::Local);
        local.os_hint = Some("windows".into());
        let transport = MockTransport::new(|_, _| {
            Ok(crate::test_support::output(
                1,
                &envelope(
                    false,
                    "status",
                    serde_json::Value::Null,
                    Some(ErrorInfo {
                        code: "COMMAND_FAILED".into(),
                        message: "synthetic fixture".into(),
                        details: None,
                    }),
                ),
            ))
        });
        let client = AcctClient::for_node(&transport, &local);
        let _ = client.status();
        let _ = client.service_codex(ServiceAction::Stop);
        let _ = client.service_codex(ServiceAction::Start);
        let candidate = acct_protocol::DesktopResumeCandidate {
            thread_id: "thread-fixture".into(),
            turn_id: "turn-fixture".into(),
            cwd: "fixture".into(),
            interrupted_at: "2026-12-28T00:00:00Z".into(),
            reason: "fixture".into(),
            confirmation: "confirmation-fixture".into(),
        };
        let _ = client.desktop_resume("fixture", &candidate);
        let remote = AcctClient::for_node(&transport, &node());
        let _ = remote.service_codex(ServiceAction::Start);
        let _ = remote.desktop_resume("fixture", &candidate);
        let calls = transport.calls();
        assert_eq!(calls.len(), 5);
        assert!(request_args(&calls[3].1)
            .iter()
            .any(|v| v == "--require-resume-lease"));
        assert_eq!(
            calls
                .iter()
                .map(|(_, r)| r.local_handoff)
                .collect::<Vec<_>>(),
            vec![false, false, true, true, false]
        );
    }
    #[test]
    fn legacy_cli_handoff_rejection_never_retries_unprotected_start() {
        let node = ManagedNode::new("local", "fixture", NodeTarget::Local);
        let transport = MockTransport::new(|_, req| {
            assert!(request_args(req).iter().any(|v| v == "--local-handoff"));
            Ok(crate::test_support::output(
                2,
                &envelope(
                    false,
                    "service",
                    serde_json::Value::Null,
                    Some(ErrorInfo {
                        code: error_codes::INVALID_ARGS.into(),
                        message: "Unknown command or argument. Use --help for usage".into(),
                        details: None,
                    }),
                ),
            ))
        });
        let err = AcctClient::for_node(&transport, &node)
            .service_codex(ServiceAction::Start)
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("does not support verified local task lifecycle handoff"));
        assert_eq!(transport.calls().len(), 1);
    }
}
