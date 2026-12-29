use std::{ffi::OsString, path::PathBuf};

use acct_core::app;
use acct_protocol as protocol;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "acct", version, about = "Manage local provider accounts")]
pub struct Cli {
    /// Write one JSON result on stdout.
    #[arg(long, global = true)]
    pub json: bool,
    /// Override the account data directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
    /// Override the Codex desktop home.
    #[arg(long, global = true, value_name = "PATH")]
    pub codex_home: Option<PathBuf>,
    /// Use an explicit Magpie annotations file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Write redacted diagnostics to stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    pub fn try_parse_checked_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = Self::try_parse_from(args)?;
        // Clap checks subcommand requirements before propagating root global flags.
        // Validate the JSON contract after the root and subcommand have both been parsed.
        if !cli.json
            && matches!(
                &cli.command,
                Command::Status {
                    provider_errors: true,
                    ..
                }
            )
        {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--provider-errors requires --json",
            ));
        }
        if !cli.json
            && matches!(
                &cli.command,
                Command::Status {
                    independent_providers: true,
                    ..
                }
            )
        {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--independent-providers requires --json",
            ));
        }
        if let Command::Accounts(Accounts::Login {
            provider,
            scope,
            codex_device_auth,
            agy,
            ..
        }) = &cli.command
        {
            if *codex_device_auth && (!matches!(provider, Provider::Codex) || cli.json) {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::ArgumentConflict,
                    "--codex-device-auth requires an interactive Codex login; omit --json",
                ));
            }
            let billing = agy.billing().map_err(|message| {
                clap::Error::raw(clap::error::ErrorKind::InvalidValue, message)
            })?;
            if agy.no_browser
                && (!matches!(provider, Provider::Agy)
                    || !matches!(scope, AccountScope::Desktop)
                    || cli.json
                    || matches!(billing, Some(protocol::AgyLoginBilling::Gcp { .. })))
            {
                return Err(clap::Error::raw(clap::error::ErrorKind::ArgumentConflict,
                    "AGY --no-browser requires a shared, interactive subscription login; GCP project selection uses the native interactive terminal's SSH code flow"));
            }
            if let Some(billing) = billing {
                if !matches!(provider, Provider::Agy) || !matches!(scope, AccountScope::Desktop) {
                    return Err(clap::Error::raw(
                        clap::error::ErrorKind::ArgumentConflict,
                        "AGY billing options require an AGY shared login",
                    ));
                }
                if cli.json && matches!(billing, protocol::AgyLoginBilling::Gcp { .. }) {
                    return Err(clap::Error::raw(
                        clap::error::ErrorKind::ArgumentConflict,
                        "GCP billing login requires an interactive terminal; omit --json",
                    ));
                }
            }
        }
        if let Command::Schedule(Schedule::Warmup(ScheduleWarmup::Enable {
            expect_targets_json: Some(raw),
            ..
        })) = &cli.command
        {
            if protocol::parse_warmup_target_expectations(raw).is_none() {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "Invalid confirmed warmup target selection; refresh and confirm again",
                ));
            }
        }
        // New enrollment commands require an explicit, complete binding. Do
        // not defer malformed IDs or private-address checks to state changes.
        let enrollment_valid = match &cli.command {
            Command::Host(Host::EnrollmentInspect {
                device_id,
                expected,
            }) => peer_id(device_id) && expected.valid(),
            Command::Host(Host::EnrollmentReceipt {
                device_id,
                expected,
                generation,
                client_fingerprint,
            }) => {
                cli.json
                    && peer_id(device_id)
                    && expected.valid()
                    && peer_id(generation)
                    && peer_id(client_fingerprint)
            }
            Command::Host(Host::AbandonmentReceipt {
                device_id,
                expected,
                generation,
                client_fingerprint,
            }) => {
                cli.json
                    && peer_id(device_id)
                    && expected.valid()
                    && peer_id(generation)
                    && client_fingerprint.as_deref().is_none_or(peer_id)
            }
            Command::Agent(Agent::RotateExact {
                stdin,
                expected,
                expect_device_id,
                expect_generation,
                ..
            }) => {
                *stdin
                    && expected.valid()
                    && peer_id(expect_device_id)
                    && peer_id(expect_generation)
            }
            Command::Host(Host::InviteExact {
                device_id,
                name,
                expected,
            }) => {
                cli.json
                    && peer_id(device_id)
                    && acct_peer::display_label_safe(name, 128)
                    && expected.valid()
            }
            Command::Host(Host::EnrollmentCancel {
                device_id,
                expected,
                generation,
            }) => peer_id(device_id) && expected.valid() && peer_id(generation),
            Command::Host(Host::EnrollmentRevoke {
                device_id,
                expected,
                client_fingerprint,
            }) => peer_id(device_id) && expected.valid() && peer_id(client_fingerprint),
            Command::Agent(Agent::InitExact { expect_scope }) => peer_id(expect_scope),
            Command::Agent(Agent::JoinExact {
                stdin,
                expect_scope,
                expect_device_id,
            }) => *stdin && peer_id(expect_scope) && peer_id(expect_device_id),
            Command::Agent(Agent::HeartbeatExact {
                expect_scope,
                expected,
            }) => peer_id(expect_scope) && expected.valid_exact(),
            Command::Agent(Agent::EnrollmentResume {
                stdin,
                expect_scope,
            }) => *stdin && peer_id(expect_scope),
            _ => true,
        };
        if !enrollment_valid {
            return Err(clap::Error::raw(clap::error::ErrorKind::InvalidValue,
                "Invalid enrollment binding or scope; exact invite and receipt export require --json, resume requires --stdin. Review the original Host and Agent"));
        }
        match &cli.command {
            Command::Accounts(Accounts::LoginReceipt { provider, attempt })
                if !matches!(provider, Provider::Agy)
                    || !protocol::valid_agy_credential_identity(attempt) =>
            {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "A login receipt requires AGY and a valid attempt ID",
                ));
            }
            Command::Accounts(Accounts::AgyProjectNote {
                project_id, name, ..
            }) if !protocol::valid_agy_project_id(project_id)
                || name
                    .as_deref()
                    .is_some_and(|n| !protocol::valid_agy_project_note(n)) =>
            {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "Invalid AGY project ID or local note",
                ));
            }
            Command::Jobs(Jobs::ResumeLeaseRelease { review_binding, .. })
                if !protocol::valid_desktop_resume_lease_binding(review_binding) =>
            {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "Invalid desktop resume lease binding; inspect the original Codex context again",
                ));
            }
            Command::Jobs(Jobs::ResumeSupervise { id })
                if cli.json || !protocol::valid_desktop_resume_lease_binding(id) =>
            {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "Invalid internal desktop resume worker request",
                ));
            }
            Command::Recovery(Recovery::Apply { review_binding, .. })
                if !protocol::valid_recovery_review_binding(review_binding) =>
            {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "Invalid recovery review binding; inspect the selected provider again",
                ));
            }
            Command::SwitchIntent(SwitchIntent::Agy(intent)) => {
                let valid = match intent {
                    AgySwitchIntent::Prepare(selection) => {
                        protocol::valid_agy_switch_intent_request(&selection.request())
                    }
                    AgySwitchIntent::Commit { id } | AgySwitchIntent::Inspect { id } => {
                        protocol::valid_switch_confirmation(id)
                    }
                };
                if !valid {
                    return Err(clap::Error::raw(clap::error::ErrorKind::InvalidValue,
                        "Invalid AGY alias, credential UUID or switch intent ID; refresh the AGY list and select the saved credential"));
                }
            }
            Command::SwitchIntent(SwitchIntent::Codex(intent)) => {
                let valid = match intent {
                    CodexSwitchIntent::Prepare(selection) => {
                        protocol::valid_switch_intent_request(&selection.request())
                    }
                    CodexSwitchIntent::Commit { id } | CodexSwitchIntent::Inspect { id } => {
                        protocol::valid_switch_confirmation(id)
                    }
                };
                if !valid {
                    return Err(clap::Error::raw(
                        clap::error::ErrorKind::InvalidValue,
                        "Invalid Codex switch intent selection or ID; desktop-only options require desktop scope",
                    ));
                }
            }
            _ => {}
        }
        Ok(cli)
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// Show local provider, process, and recovery status.
    Status {
        /// Include the account roster and skip conversation history.
        #[arg(long)]
        overview: bool,
        /// Report known AGY credential problems without losing the Codex roster.
        #[arg(long, requires = "overview")]
        provider_errors: bool,
        /// Read each provider separately with explicit known/unknown evidence.
        #[arg(long, requires = "overview", conflicts_with = "provider_errors")]
        independent_providers: bool,
    },
    /// Inspect the running acct version and supported read/intent contracts.
    #[command(subcommand)]
    Device(Device),
    /// Inspect or explicitly apply a reviewed provider-operation recovery.
    #[command(subcommand)]
    Recovery(Recovery),
    /// Start a one-session mobile view on 127.0.0.1. Stop with Ctrl+C.
    Web {
        /// Local port. Use 0 to choose an unused port.
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Include read-only enrolled device status, in addition to explicitly local actions.
        #[arg(long)]
        host_overview: bool,
    },
    /// Configure and run a read-only management Host (off by default).
    #[command(subcommand)]
    Host(Host),
    /// Enroll and run this user's outbound management Agent.
    #[command(subcommand)]
    Agent(Agent),
    /// Read provider quotas.
    Quota {
        #[arg(value_enum, default_value = "all")]
        target: QuotaTarget,
        /// Select an account for quota codex or quota agy. May be repeated.
        #[arg(long, value_name = "ALIAS")]
        account: Vec<String>,
        /// Select a configured Magpie gateway by URL. May be repeated.
        #[arg(long, value_name = "URL")]
        gateway: Vec<String>,
        #[arg(long, value_enum, default_value = "all")]
        scope: QuotaScope,
        /// Use local rollouts for Codex.
        #[arg(long)]
        offline: bool,
        /// Read saved Codex accounts over HTTPS and skip AGY project billing.
        #[arg(long, conflicts_with = "offline")]
        direct: bool,
        #[arg(long, default_value_t = 15, value_parser = positive_seconds())]
        timeout_secs: u64,
    },
    /// Inspect or explicitly update the current user's AGY, Codex and Pi CLI.
    #[command(subcommand)]
    Maintenance(Maintenance),
    /// Observe managed task and provider process activity (no provider invocation).
    Activity,
    /// Diagnose native credential layouts without starting authorization or modifying credentials.
    #[command(subcommand)]
    Credentials(Credentials),
    /// Check local dependencies and account configuration.
    Doctor,
    /// Start Codex quota windows for headless accounts.
    #[command(subcommand)]
    Warmup(Warmup),
    /// Run a child command with an isolated provider home.
    #[command(subcommand)]
    Run(Run),
    /// Inspect saved job bindings and plan resuming them.
    #[command(subcommand)]
    Jobs(Jobs),
    /// Inspect or control the OS-native Codex warmup schedule.
    #[command(subcommand)]
    Schedule(Schedule),
    /// Plan which bound jobs can run now and when blocked accounts reset.
    #[command(subcommand)]
    Wakeup(Wakeup),
    /// List or manage account slots.
    #[command(subcommand)]
    Accounts(Accounts),
    /// Switch the desktop or default headless account.
    #[command(subcommand)]
    Switch(Switch),
    /// Prepare, commit once, or inspect an exact device-local switch intent.
    #[command(subcommand)]
    SwitchIntent(SwitchIntent),
    /// Prepare or confirm one device-local batch switch. No automatic retry.
    #[command(subcommand)]
    BatchSwitch(BatchSwitch),
    /// Create, check, or restore encrypted account backups.
    #[command(subcommand)]
    Backup(Backup),
    /// Inspect or configure optional behavior on this machine.
    #[command(subcommand)]
    Settings(Settings),
    /// Resolve a pending account switch.
    Recover {
        #[arg(value_enum)]
        provider: Option<Provider>,
    },
    /// Manage provider services.
    #[command(subcommand)]
    Service(Service),
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::Device(_) => "device",
            Self::Recovery(_) => "recovery",
            Self::Quota { .. } => "quota",
            Self::Doctor => "doctor",
            Self::Maintenance(_) => "maintenance",
            Self::Activity => "activity",
            Self::Credentials(_) => "credentials",
            Self::Web { .. } => "web",
            Self::Host(_) => "host",
            Self::Agent(_) => "agent",
            Self::Warmup(_) => "warmup",
            Self::Run(_) => "run",
            Self::Jobs(_) => "jobs",
            Self::Schedule(_) => "schedule",
            Self::Wakeup(_) => "wakeup",
            Self::Accounts(_) => "accounts",
            Self::Switch(_) => "switch",
            Self::SwitchIntent(_) => "switch-intent",
            Self::BatchSwitch(_) => "batch-switch",
            Self::Backup(_) => "backup",
            Self::Settings(_) => "settings",
            Self::Recover { .. } => "recover",
            Self::Service(_) => "service",
        }
    }

    pub fn known_name(name: &str) -> Option<&'static str> {
        use clap::CommandFactory;
        Cli::command().find_subcommand(name).and_then(|command| {
            [
                "status",
                "device",
                "recovery",
                "quota",
                "web",
                "host",
                "agent",
                "doctor",
                "maintenance",
                "activity",
                "credentials",
                "warmup",
                "run",
                "jobs",
                "schedule",
                "wakeup",
                "accounts",
                "switch",
                "switch-intent",
                "batch-switch",
                "settings",
                "backup",
                "recover",
                "service",
            ]
            .into_iter()
            .find(|name| *name == command.get_name())
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ManagedTool {
    Codex,
    Agy,
    Pi,
}
#[derive(Subcommand)]
pub enum Maintenance {
    /// Inspect exact local installation, version, source and observed activity.
    Inspect {
        #[arg(value_enum)]
        tool: ManagedTool,
    },
    /// Apply the exact previously inspected update only after explicit review.
    Upgrade {
        #[arg(value_enum)]
        tool: ManagedTool,
        #[arg(long)]
        confirm: String,
    },
}
#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)] // Keep the public credentials agy-* command names.
pub enum Credentials {
    /// Detect old and unified AGY layouts without reading/printing old grants or converting them.
    AgyLayout,
    /// List saved Windows AGY grants that may be selected for explicit conflict repair.
    AgyRepairTargets,
    /// Prepare a reviewed repair using the exact saved credential slot.
    AgyRepairPrepare {
        #[arg(long)]
        credential: String,
    },
    /// Apply one previously reviewed, single-use Windows AGY conflict repair.
    AgyRepairApply {
        #[arg(long)]
        confirm: String,
    },
}

#[derive(Subcommand)]
pub enum Host {
    /// Create this user's Host identity, without starting a listener.
    Init {
        #[arg(long)]
        name: String,
        /// A specific local loopback or private address. No wildcard or public bind.
        #[arg(long, default_value = "127.0.0.1:34177")]
        listen: std::net::SocketAddr,
    },
    /// Start the configured Host in the foreground; Ctrl+C stops it.
    Run {
        /// Refuse to run if the reviewed Host identity changed.
        #[arg(long, requires = "expect_listen")]
        expect_host_id: Option<String>,
        /// Refuse to run if the reviewed listener address changed.
        #[arg(long, requires = "expect_host_id")]
        expect_listen: Option<std::net::SocketAddr>,
        /// Advertise this private-LAN endpoint as an untrusted discovery hint.
        #[arg(long)]
        discoverable: bool,
    },
    /// Change the listener address only before any active invitation or enrollment.
    Reconfigure {
        #[arg(long)]
        expect_host_id: String,
        #[arg(long)]
        expect_listen: std::net::SocketAddr,
        #[arg(long)]
        listen: std::net::SocketAddr,
    },
    /// Read paired devices and the freshness of their snapshots.
    List,
    /// Read the public Host binding and selected peer-store scope.
    Binding,
    /// Inspect one device on the exact reviewed Host; absence is not a network failure.
    EnrollmentInspect {
        device_id: String,
        #[command(flatten)]
        expected: HostExpected,
    },
    /// Export only the original public certificate receipt, never mint a new one. JSON only.
    EnrollmentReceipt {
        device_id: String,
        #[command(flatten)]
        expected: HostExpected,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        client_fingerprint: String,
    },
    /// Export a signed, short-lived proof of this exact original Host cancellation/revocation. JSON only.
    AbandonmentReceipt {
        device_id: String,
        #[command(flatten)]
        expected: HostExpected,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        client_fingerprint: Option<String>,
    },
    /// Issue a new one-time invitation only against the exact reviewed Host. JSON only; confidential.
    InviteExact {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        expected: HostExpected,
    },
    /// Cancel the exact pending invitation generation on the reviewed Host.
    EnrollmentCancel {
        device_id: String,
        #[command(flatten)]
        expected: HostExpected,
        #[arg(long)]
        generation: String,
    },
    /// Revoke the exact enrolled client certificate on the reviewed Host.
    EnrollmentRevoke {
        device_id: String,
        #[command(flatten)]
        expected: HostExpected,
        #[arg(long)]
        client_fingerprint: String,
    },
    /// Explicitly issue one short-lived invitation for an exact generated Agent ID.
    /// The JSON is a confidential, one-time enrollment artifact. Send only to that Agent.
    Invite {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        name: String,
    },
    /// Revoke the given enrolled device.
    Revoke {
        device_id: String,
        #[arg(long)]
        expect_fingerprint: String,
    },
}

fn peer_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(clap::Args)]
pub struct HostExpected {
    #[arg(long)]
    pub expect_host_id: String,
    #[arg(long)]
    pub expect_endpoint: std::net::SocketAddr,
    #[arg(long)]
    pub expect_host_pin: String,
    #[arg(long)]
    pub expect_scope: String,
}
impl HostExpected {
    fn valid(&self) -> bool {
        let private = match self.expect_endpoint.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00 == 0xfc00),
        };
        private
            && self.expect_endpoint.port() != 0
            && peer_id(&self.expect_host_id)
            && peer_id(&self.expect_host_pin)
            && peer_id(&self.expect_scope)
    }
    pub fn binding(&self) -> acct_peer::HostBinding {
        acct_peer::HostBinding {
            host_id: self.expect_host_id.clone(),
            endpoint: self.expect_endpoint,
            host_fingerprint: self.expect_host_pin.clone(),
        }
    }
}

#[derive(Subcommand)]
pub enum Agent {
    /// Discover untrusted Host addresses on the local network; never enroll automatically.
    Discover,
    /// Initialize a local device identity and print its public ID.
    Init,
    /// Explicitly rotate the original peer identity using a signed Host abandonment proof, never an inspection response.
    RotateExact {
        #[arg(long, required = true)]
        stdin: bool,
        #[arg(long)]
        expect_device_id: String,
        #[arg(long)]
        expect_generation: String,
        #[command(flatten)]
        expected: HostExpected,
        /// Only for a still-Ready old ID after an equally explicit Host cancellation; not for Joining.
        #[arg(long)]
        ready_cancelled: bool,
    },
    /// Initialize only the exact reviewed, previously absent Agent store.
    InitExact {
        #[arg(long)]
        expect_scope: String,
    },
    /// Join once from reviewed scope and device using the confidential invitation.
    JoinExact {
        #[arg(long, required = true)]
        stdin: bool,
        #[arg(long)]
        expect_scope: String,
        #[arg(long)]
        expect_device_id: String,
    },
    /// Request one heartbeat only with exact reviewed store and enrollment binding.
    HeartbeatExact {
        #[arg(long)]
        expect_scope: String,
        #[command(flatten)]
        expected: AgentExpected,
    },
    /// Read the existing local public device ID without creating a new identity.
    Identity,
    /// Read the existing enrollment (only public IDs, address and fingerprints).
    Binding,
    /// Validate an exact expected enrollment without sending a heartbeat.
    CheckBinding {
        #[command(flatten)]
        expected: AgentExpected,
    },
    /// Inspect local identity, pending enrollment or saved binding without initializing.
    Inspection,
    /// Restore an existing pending enrollment from its trusted original PUBLIC receipt, without contacting the Host.
    EnrollmentResume {
        #[arg(long, required = true)]
        stdin: bool,
        #[arg(long)]
        expect_scope: String,
    },
    /// Enroll using the exact, short-lived invitation supplied through standard input.
    Join {
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Start outbound snapshots from the current user; Ctrl+C stops the Agent.
    Run {
        /// Send exactly one snapshot and exit (not a persistent service).
        #[arg(long)]
        once: bool,
        #[command(flatten)]
        expected: AgentExpected,
    },
}

#[derive(clap::Args)]
pub struct AgentExpected {
    /// All five values must match the reviewed enrollment or all must be omitted.
    #[arg(long)]
    pub expect_device_id: Option<String>,
    #[arg(long)]
    pub expect_host_id: Option<String>,
    #[arg(long)]
    pub expect_endpoint: Option<std::net::SocketAddr>,
    #[arg(long)]
    pub expect_host_pin: Option<String>,
    #[arg(long)]
    pub expect_client_fingerprint: Option<String>,
}

impl AgentExpected {
    fn valid_exact(&self) -> bool {
        [
            &self.expect_device_id,
            &self.expect_host_id,
            &self.expect_host_pin,
            &self.expect_client_fingerprint,
        ]
        .iter()
        .all(|v| v.as_deref().is_some_and(peer_id))
            && self.expect_endpoint.is_some_and(|endpoint| {
                endpoint.port() != 0
                    && match endpoint.ip() {
                        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
                        std::net::IpAddr::V6(ip) => {
                            ip.is_loopback() || ip.segments()[0] & 0xfe00 == 0xfc00
                        }
                    }
            })
    }
}

#[derive(Subcommand)]
pub enum Device {
    /// Return version/capability evidence before resolving provider/account paths.
    Inspect,
}

#[derive(Subcommand)]
pub enum Recovery {
    /// Read only the requested provider's recovery marker inventory.
    Inspect {
        #[arg(value_enum)]
        provider: Provider,
    },
    /// Apply only the exact recovery generation reviewed on this device.
    Apply {
        #[arg(value_enum)]
        provider: Provider,
        #[arg(value_name = "REVIEW_BINDING")]
        review_binding: String,
    },
}

#[derive(Subcommand)]
pub enum SwitchIntent {
    /// Explicitly prepare and commit a Codex account selection on this device.
    #[command(subcommand)]
    Codex(CodexSwitchIntent),
    /// Review an exact AGY shared-login credential before switching it once.
    #[command(subcommand)]
    Agy(AgySwitchIntent),
}

#[derive(Subcommand)]
pub enum AgySwitchIntent {
    /// Show the target, credential sources and process plan without applying them.
    Prepare(AgySwitchPrepare),
    /// Apply exactly the reviewed intent once, on the device where it was prepared.
    Commit {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Read this intent's recorded status; never send the switch again.
    Inspect {
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(clap::Args)]
pub struct AgySwitchPrepare {
    #[arg(value_name = "ALIAS")]
    alias: String,
    /// Select the exact saved AGY credential, not merely the email address.
    #[arg(long, value_name = "UUID")]
    credential_id: String,
    /// Allow stopping only the external CLI processes in the reviewed plan.
    #[arg(long)]
    force_stop_external: bool,
    /// Allow reloading the reviewed Windows desktop language servers, not the desktop app.
    #[arg(long)]
    reload_desktop_servers: bool,
    /// Apply an updated saved authorization for this same active credential.
    #[arg(long)]
    apply_saved: bool,
}

impl AgySwitchPrepare {
    pub fn request(&self) -> protocol::AgySwitchIntentRequest {
        protocol::AgySwitchIntentRequest {
            target_alias: self.alias.clone(),
            credential_id: self.credential_id.clone(),
            force_stop_external: self.force_stop_external,
            reload_desktop_servers: self.reload_desktop_servers,
            apply_saved: self.apply_saved,
        }
    }
}

#[derive(Subcommand)]
pub enum CodexSwitchIntent {
    /// Bind and display the exact selection without applying the switch.
    Prepare(CodexSwitchPrepare),
    /// Submit this prepared intent once after reviewing the device's binding.
    Commit {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Read a previous intent's durable state; never submit or replay the switch.
    Inspect {
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(clap::Args)]
pub struct CodexSwitchPrepare {
    #[arg(value_name = "ALIAS")]
    alias: String,
    /// Explicitly choose the shared desktop login or isolated CLI default.
    #[arg(long, value_enum)]
    scope: SwitchScope,
    /// Select the exact workspace source owner (desktop only).
    #[arg(long)]
    source_owner: Option<String>,
    #[arg(long, value_enum)]
    state_backend: Option<StateBackend>,
    /// Explicitly apply a newly saved authorization for the active desktop owner.
    #[arg(long)]
    apply_saved: bool,
}

impl CodexSwitchPrepare {
    pub fn request(&self) -> protocol::SwitchIntentRequest {
        protocol::SwitchIntentRequest {
            scope: self.scope.into(),
            target_alias: self.alias.clone(),
            source_owner: self.source_owner.clone(),
            state_backend: self.state_backend.map(Into::into),
            apply_saved: self.apply_saved,
        }
    }
}

#[derive(Subcommand)]
pub enum BatchSwitch {
    /// Read and bind the exact source and target under the target's transaction lock.
    Prepare {
        #[arg(value_enum)]
        scope: BatchScope,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
    /// Consume a preparation following the user's explicit second confirmation.
    Commit {
        #[arg(long)]
        confirm: String,
    },
}
#[derive(Clone, Copy, ValueEnum)]
pub enum BatchScope {
    Desktop,
    Headless,
}

#[derive(Subcommand)]
pub enum Warmup {
    Codex {
        #[arg(long, hide = true)]
        fleet_tick: Option<String>,
        /// Required for a deliberate one-off request; installed schedules use a bound plan.
        #[arg(long, conflicts_with_all = ["fleet_tick", "after_reset", "jitter_mins"])]
        manual: bool,
        /// Internal argument emitted by an explicitly armed reset schedule.
        #[arg(long, hide = true)]
        after_reset: bool,
        /// Internal argument emitted by the system schedule.
        #[arg(long, default_value_t = 0, hide = true, value_parser = clap::value_parser!(u32).range(0..=1440))]
        jitter_mins: u32,
        #[arg(value_name = "ALIAS", required_unless_present = "all")]
        aliases: Vec<String>,
        #[arg(long, conflicts_with = "aliases")]
        all: bool,
        #[arg(long, default_value_t = 15, value_parser = positive_seconds())]
        timeout_secs: u64,
    },
}

#[derive(clap::Args)]
pub struct RunArgs {
    #[arg(required_unless_present = "for_job")]
    pub alias: Option<String>,
    #[arg(long, value_name = "JOB_ID", conflicts_with = "alias")]
    pub for_job: Option<String>,
    #[arg(long)]
    pub no_job_bind: bool,
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

#[derive(Subcommand)]
pub enum Run {
    Codex(RunArgs),
    Agy {
        #[command(flatten)]
        args: RunArgs,
        /// Stop after this many seconds of continuous native retries. Healthy work is unlimited.
        #[arg(long = "retry-timeout-secs", visible_alias = "timeout-secs", value_parser = positive_seconds())]
        timeout_secs: Option<u64>,
    },
}

#[derive(Subcommand)]
pub enum Backup {
    /// Show the private directory and its encrypted backups.
    List,
    /// Encrypt saved accounts using a passphrase read from a private pipe.
    Create {
        #[arg(value_enum)]
        provider: Provider,
        #[arg(long, required = true)]
        passphrase_stdin: bool,
    },
    /// Authenticate a file and count existing records without changing accounts.
    Check {
        name: String,
        #[arg(long, required = true)]
        passphrase_stdin: bool,
    },
    /// Restore missing accounts only. Never activate or replace a login.
    Restore {
        name: String,
        #[arg(long, required = true)]
        passphrase_stdin: bool,
    },
}

#[derive(Subcommand)]
pub enum Settings {
    /// Disabled by default. Specify both flags to replace the local preference.
    AgyRetry {
        #[arg(long, requires = "timeout_secs", action = clap::ArgAction::Set)]
        enabled: Option<bool>,
        #[arg(long, requires = "enabled", value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout_secs: Option<u64>,
    },
}

#[derive(Subcommand)]
pub enum Jobs {
    /// Before switching, list recent interrupted desktop turns eligible for continuation.
    DesktopPlan { target: String },
    /// After switching to the selected account, continue one confirmed turn once.
    DesktopResume {
        /// Refuse execution on an older binary lacking durable resume supervision.
        #[arg(long, hide = true)]
        require_resume_lease: bool,
        target: String,
        #[arg(long)]
        thread: String,
        #[arg(long)]
        turn: String,
        #[arg(long)]
        confirmation: String,
        /// Verified local application lifecycle handoff (desktop transport only).
        #[arg(long)]
        local_handoff: bool,
    },
    /// Inspect the original Codex desktop follow-up lease without launching or changing anything.
    ResumeLeaseInspect,
    /// Release a reviewed stopped Codex lease; never reruns the previous turn.
    ResumeLeaseRelease {
        #[arg(value_name = "REVIEW_BINDING")]
        review_binding: String,
        /// Attest that all related processes have stopped; cannot override a detected live writer.
        #[arg(long)]
        confirmed_stopped: bool,
    },
    // Accepted only by the original core-verified supervisor process identity.
    #[command(hide = true)]
    ResumeSupervise { id: String },
    /// Recover a pending AGY rotation only after confirming every writer has stopped.
    RecoverAgy {
        alias: String,
        #[arg(long, required = true)]
        confirmed_stopped: bool,
    },
    /// Copy one idle AGY conversation between isolated slots. Never changes default login.
    HandoffAgy {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long, value_name = "UUID")]
        conversation: String,
        /// Undo only a pristine, unmodified handoff.
        #[arg(long, conflicts_with = "resolve_only")]
        undo: bool,
        /// Resolve a previously transferred conversation to the exact slot, without copying.
        #[arg(long)]
        resolve_only: bool,
        /// Require a project source and a native consumer destination.
        #[arg(long)]
        require_consumer: bool,
    },
    List {
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    Resume {
        job_id: String,
        /// Plan against local snapshots instead of live provider RPC.
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value_t = 15, value_parser = positive_seconds())]
        timeout_secs: u64,
    },
}

#[derive(Subcommand)]
pub enum Schedule {
    /// Inspect, install, or remove the scheduled Codex warmup.
    #[command(subcommand)]
    Warmup(ScheduleWarmup),
}

#[derive(Subcommand)]
pub enum ScheduleWarmup {
    /// Show the installed warmup schedule.
    Status,
    /// Assign one scheduler to handle warmups for all enrolled devices. Disable old schedules first.
    Fleet {
        /// primary on the one scheduling device, leave to unenroll, or the primary's instance ID on peers.
        role: String,
        /// Device ID from the most recent schedule status.
        #[arg(long)]
        expect_instance: String,
        /// Current primary ID from status, or none for a device not enrolled.
        #[arg(long)]
        expect_authority: String,
    },
    /// Install or replace the warmup schedule.
    Enable {
        /// Only preheat once after a verified 5-hour reset, with a permitted delay.
        #[arg(long, conflicts_with_all = ["interval_mins", "cron"])]
        after_reset: bool,
        /// Repeat the warmup every N minutes.
        #[arg(long, value_name = "N", conflicts_with = "cron")]
        interval_mins: Option<u32>,
        /// Delay each scheduled run by up to N minutes (0 disables this).
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=1440))]
        jitter_mins: u32,
        /// Five-field cron expression for the warmup trigger.
        #[arg(long, value_name = "EXPR")]
        cron: Option<String>,
        /// Select a headless account. May be repeated or take several values.
        #[arg(long, value_name = "ALIAS", num_args = 1.., conflicts_with = "all")]
        accounts: Vec<String>,
        /// Fix the schedule to the registered headless slots at enable; new slots need re-enabling.
        #[arg(long)]
        all: bool,
        /// Compare the target aliases, account identities and home digests with the reviewed roster.
        #[arg(long, value_name = "JSON")]
        expect_targets_json: Option<String>,
    },
    /// Remove the warmup schedule.
    Disable,
    /// After reviewing/removing the original task and restarting the original
    /// device, acknowledge only the exact unresolved local transition.
    RecoveryAck {
        #[arg(long)]
        expect_instance: String,
        #[arg(long)]
        transition_id: String,
    },
}

#[derive(Subcommand)]
pub enum Wakeup {
    /// Show which jobs can resume now, and when the rest become runnable.
    Plan {
        /// Plan against local snapshots instead of live provider RPC.
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value_t = 15, value_parser = positive_seconds())]
        timeout_secs: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum AgyBillingChoice {
    Subscription,
    Gcp,
}

#[derive(clap::Args)]
pub struct AgyLoginOptions {
    /// For AGY subscription login on a remote/headless terminal, use the
    /// original provider's manual authorization URL/code flow.
    #[arg(long,conflicts_with_all=["expect_new","expected_owner"])]
    pub no_browser: bool,
    /// Explicitly choose the AGY native billing route.
    #[arg(long,value_enum,conflicts_with_all=["expect_new","expected_owner"])]
    pub agy_billing: Option<AgyBillingChoice>,
    /// Exact project ID for GCP billing.
    #[arg(long, requires = "agy_billing")]
    pub agy_project: Option<String>,
    /// Optional GCP endpoint region (global, us, eu).
    #[arg(long,requires="agy_billing",value_parser=["global","us","eu"],ignore_case=true)]
    pub agy_location: Option<String>,
    /// Reauthorize only this existing AGY credential identity. Omit for a new alias.
    #[arg(long, requires = "agy_billing")]
    pub agy_expected_identity: Option<String>,
    /// Authorize a different region for this existing GCP subject/project into a new alias.
    #[arg(
        long,
        requires = "agy_billing",
        conflicts_with = "agy_expected_identity"
    )]
    pub agy_region_from: Option<String>,
    /// One-time desktop watch receipt ID for this explicit login attempt.
    #[arg(long, requires = "agy_billing")]
    pub agy_attempt: Option<String>,
}
impl AgyLoginOptions {
    pub fn billing(&self) -> Result<Option<protocol::AgyLoginBilling>, &'static str> {
        for value in [&self.agy_region_from, &self.agy_attempt] {
            if value
                .as_deref()
                .is_some_and(|v| !protocol::valid_agy_credential_identity(v))
            {
                return Err("Invalid AGY source credential or login attempt ID");
            }
        }
        if self
            .agy_expected_identity
            .as_deref()
            .is_some_and(|value| !protocol::valid_agy_credential_identity(value))
        {
            return Err("Invalid expected AGY credential identity");
        }
        let billing = match self.agy_billing {
            None if self.agy_project.is_some()
                || self.agy_location.is_some()
                || self.agy_expected_identity.is_some() =>
            {
                return Err("AGY login options require --agy-billing")
            }
            None => return Ok(None),
            Some(AgyBillingChoice::Subscription)
                if self.agy_project.is_some() || self.agy_location.is_some() =>
            {
                return Err("Subscription AGY login cannot specify a GCP project or region")
            }
            Some(AgyBillingChoice::Subscription) => protocol::AgyLoginBilling::Subscription,
            Some(AgyBillingChoice::Gcp) => protocol::AgyLoginBilling::Gcp {
                project_id: self
                    .agy_project
                    .clone()
                    .ok_or("GCP AGY login requires --agy-project")?,
                location: self.agy_location.clone(),
            },
        };
        if self.agy_region_from.is_some()
            && (self.agy_expected_identity.is_some()
                || !matches!(
                    billing,
                    protocol::AgyLoginBilling::Gcp {
                        location: Some(_),
                        ..
                    }
                ))
        {
            return Err(
                "An AGY region change requires a new alias, GCP project and explicit region",
            );
        }
        if !billing.is_valid() {
            return Err("Invalid AGY billing project or region");
        }
        Ok(Some(billing))
    }
}
#[derive(Subcommand)]
pub enum Accounts {
    List {
        #[arg(value_enum)]
        provider: Option<Provider>,
        /// Read an explicitly selected provider only from local storage, without native CLI probes.
        #[arg(long, requires = "provider")]
        disk_only: bool,
    },
    /// Return one-time Codex grant equality proofs for a trusted diagnostic pipe.
    /// Requires --json and an independently generated 32-byte challenge on stdin.
    AuditCodexGrants,
    Login {
        #[arg(value_enum)]
        provider: Provider,
        alias: String,
        #[arg(long, value_enum, default_value = "desktop")]
        scope: AccountScope,
        /// Fail if this new shared slot already exists, rather than reauthorizing it.
        #[arg(long, conflicts_with = "expected_owner")]
        expect_new: bool,
        /// Use Codex's native device-code login in this terminal (no localhost callback).
        #[arg(long)]
        codex_device_auth: bool,
        /// Reauthorize only the selected shared Codex identity.
        #[arg(long)]
        expected_owner: Option<String>,
        #[command(flatten)]
        agy: AgyLoginOptions,
    },
    /// Read the exact saved result of one explicit native AGY login attempt.
    LoginReceipt {
        #[arg(value_enum)]
        provider: Provider,
        attempt: String,
    },
    /// Set or clear the local display note for an existing AGY Cloud project.
    AgyProjectNote {
        project_id: String,
        #[arg(
            long,
            required_unless_present = "clear",
            conflicts_with = "clear",
            allow_hyphen_values = true
        )]
        name: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Save the live desktop login only when its identity and route are new.
    SaveIfNew {
        #[arg(value_enum)]
        provider: Provider,
    },
    Save {
        #[arg(value_enum)]
        provider: Provider,
        alias: String,
        #[arg(long, value_enum, default_value = "desktop")]
        scope: AccountScope,
        /// Save only the shared login and state observed in the device's current roster.
        #[arg(long)]
        expected_login: Option<String>,
    },
    Import {
        #[arg(value_enum)]
        provider: Provider,
        path: PathBuf,
        #[arg(long)]
        alias: Option<String>,
    },
    Verify {
        #[arg(value_enum)]
        provider: Provider,
        alias: String,
        /// Pick the slot explicitly when a desktop and a headless slot share the alias.
        #[arg(long, value_enum)]
        scope: Option<AccountScope>,
    },
    Rename {
        #[arg(value_enum)]
        provider: Provider,
        old: String,
        new: String,
        /// Pick the slot explicitly when a desktop and a headless slot share the alias.
        #[arg(long, value_enum)]
        scope: Option<AccountScope>,
    },
    Remove {
        #[arg(value_enum)]
        provider: Provider,
        alias: String,
        /// Pick the slot explicitly when a desktop and a headless slot share the alias.
        #[arg(long, value_enum)]
        scope: Option<AccountScope>,
    },
}

#[derive(Subcommand)]
pub enum Switch {
    Codex {
        alias: String,
        #[arg(long, value_enum, default_value = "desktop")]
        scope: SwitchScope,
        #[arg(long)]
        source_owner: Option<String>,
        #[arg(long, value_enum)]
        state_backend: Option<StateBackend>,
        #[arg(long)]
        dry_run: bool,
    },
    Agy {
        alias: String,
        #[arg(long)]
        force_stop_external: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum Service {
    Agy {
        #[arg(value_enum)]
        action: ServiceAction,
        #[arg(long, value_name = "N")]
        lines: Option<usize>,
    },
    Codex {
        #[arg(value_enum)]
        action: CodexServiceAction,
        /// Verified local application lifecycle handoff for start (desktop transport only).
        #[arg(long)]
        local_handoff: bool,
    },
}

macro_rules! choices {
    ($enum:ident => $module:ident::$target:ident { $($variant:ident),+ }) => {
        #[derive(Clone, Copy, ValueEnum)]
        pub enum $enum { $($variant),+ }
        impl From<$enum> for $module::$target {
            fn from(value: $enum) -> Self {
                match value { $($enum::$variant => Self::$variant),+ }
            }
        }
    };
}

choices!(QuotaTarget => app::QuotaTarget { All, Codex, Agy, Magpie });
choices!(QuotaScope => app::QuotaScope { All, Headless, Desktop });
choices!(Provider => protocol::AccountProvider { Codex, Agy });
choices!(AccountScope => protocol::AccountScope { Desktop, Headless });
choices!(SwitchScope => protocol::SwitchScope { Desktop, HeadlessDefault });
choices!(StateBackend => protocol::StateBackend { Sqlite, Json });
choices!(ServiceAction => protocol::ServiceAction { Status, Start, Stop, Restart, Logs, Upgrade, EnableLinger });
choices!(CodexServiceAction => protocol::ServiceAction { Status, Start, Stop });

fn positive_seconds() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(1..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_resume_lease_cli_has_only_review_and_internal_owner_arguments() {
        use clap::CommandFactory;
        let id = "a".repeat(64);
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let parsed = parse(&[
            "--data-dir",
            "fixture-data",
            "--codex-home",
            "fixture-home",
            "jobs",
            "resume-supervise",
            &id,
        ])
        .unwrap();
        assert_eq!(parsed.data_dir, Some(PathBuf::from("fixture-data")));
        assert_eq!(parsed.codex_home, Some(PathBuf::from("fixture-home")));
        assert!(
            matches!(parsed.command, Command::Jobs(Jobs::ResumeSupervise { id: actual }) if actual == id)
        );
        assert!(parse(&["jobs", "resume-supervise", &id, "--json"]).is_err());
        assert!(parse(&["jobs", "resume-supervise", "bad-id"]).is_err());
        assert!(parse(&["jobs", "resume-supervise", &id, "--confirmed-stopped"]).is_err());
        assert!(parse(&["jobs", "resume-supervise", &id, "--", "arbitrary-program"]).is_err());
        assert!(parse(&["jobs", "resume-lease-release", "bad-binding"]).is_err());
        assert!(matches!(
            parse(&["jobs", "resume-lease-release", &id])
                .unwrap()
                .command,
            Command::Jobs(Jobs::ResumeLeaseRelease {
                confirmed_stopped: false,
                ..
            })
        ));
        assert!(matches!(
            parse(&[
                "--json",
                "jobs",
                "resume-lease-release",
                &id,
                "--confirmed-stopped"
            ])
            .unwrap()
            .command,
            Command::Jobs(Jobs::ResumeLeaseRelease {
                confirmed_stopped: true,
                ..
            })
        ));
        assert!(matches!(
            parse(&["jobs", "resume-lease-inspect"]).unwrap().command,
            Command::Jobs(Jobs::ResumeLeaseInspect)
        ));
        let mut command = Cli::command();
        let jobs = command.find_subcommand_mut("jobs").unwrap();
        assert!(!jobs
            .render_long_help()
            .to_string()
            .contains("resume-supervise"));
    }

    #[test]
    fn signed_abandonment_commands_require_exact_original_binding_and_mode() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let id = "a".repeat(64);
        let flags = [
            "--expect-host-id",
            &id,
            "--expect-endpoint",
            "127.0.0.1:34177",
            "--expect-host-pin",
            &id,
            "--expect-scope",
            &id,
        ];
        let mut host = vec!["host", "abandonment-receipt", &id, "--generation", &id];
        host.extend(&flags);
        assert!(parse(&host).is_err());
        host.push("--json");
        assert!(parse(&host).is_ok());
        let mut agent = vec![
            "agent",
            "rotate-exact",
            "--stdin",
            "--expect-device-id",
            &id,
            "--expect-generation",
            &id,
        ];
        agent.extend(&flags);
        assert!(parse(&agent).is_ok());
        agent.push("--ready-cancelled");
        assert!(parse(&agent).is_ok());
        assert!(parse(&[
            "agent",
            "rotate-exact",
            "--stdin",
            "--expect-device-id",
            &id
        ])
        .is_err());
    }

    #[test]
    fn exact_agent_mutations_require_original_scope_and_full_binding() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let scope = "a".repeat(64);
        let id = "b".repeat(64);
        assert!(parse(&["agent", "init-exact", "--expect-scope", &scope]).is_ok());
        assert!(parse(&["agent", "init-exact"]).is_err());
        assert!(parse(&[
            "agent",
            "join-exact",
            "--stdin",
            "--expect-scope",
            &scope,
            "--expect-device-id",
            &id
        ])
        .is_ok());
        assert!(parse(&["agent", "join-exact", "--stdin", "--expect-scope", &scope]).is_err());
        assert!(parse(&["agent", "heartbeat-exact", "--expect-scope", &scope]).is_err());
        assert!(parse(&[
            "agent",
            "heartbeat-exact",
            "--expect-scope",
            &scope,
            "--expect-device-id",
            &id,
            "--expect-host-id",
            &id,
            "--expect-endpoint",
            "127.0.0.1:34177",
            "--expect-host-pin",
            &id,
            "--expect-client-fingerprint",
            &id
        ])
        .is_ok());
    }

    #[test]
    fn enrollment_commands_require_scope_exact_host_and_explicit_artifact_modes() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let id = "a".repeat(64);
        let pin = "b".repeat(64);
        let scope = "c".repeat(64);
        let expected = [
            "--expect-host-id",
            &id,
            "--expect-endpoint",
            "127.0.0.1:34177",
            "--expect-host-pin",
            &pin,
            "--expect-scope",
            &scope,
        ];
        let mut args = vec!["host", "enrollment-inspect", &id];
        args.extend(&expected);
        assert!(parse(&args).is_ok());
        args.pop();
        assert!(parse(&args).is_err());
        let mut args = vec![
            "host",
            "enrollment-receipt",
            &id,
            "--generation",
            &id,
            "--client-fingerprint",
            &pin,
        ];
        args.extend(&expected);
        assert!(parse(&args).is_err());
        args.push("--json");
        assert!(parse(&args).is_ok());
        let mut args = vec![
            "host",
            "invite-exact",
            "--device-id",
            &id,
            "--name",
            "Fixture device",
        ];
        args.extend(&expected);
        assert!(parse(&args).is_err());
        args.push("--json");
        assert!(parse(&args).is_ok());
        for bad in ["0.0.0.0:1", "203.0.113.1:1", "127.0.0.1:0"] {
            let args = vec![
                "host",
                "enrollment-cancel",
                &id,
                "--generation",
                &id,
                "--expect-host-id",
                &id,
                "--expect-endpoint",
                bad,
                "--expect-host-pin",
                &pin,
                "--expect-scope",
                &scope,
            ];
            assert!(parse(&args).is_err());
        }
        assert!(parse(&[
            "agent",
            "enrollment-resume",
            "--stdin",
            "--expect-scope",
            &scope
        ])
        .is_ok());
        assert!(parse(&["agent", "enrollment-resume", "--expect-scope", &scope]).is_err());
        assert!(parse(&["agent", "enrollment-resume", "--stdin"]).is_err());
        assert!(parse(&["agent", "inspection"]).is_ok());
    }

    #[test]
    fn agy_switch_intent_requires_the_exact_slot_and_separates_stop_permissions() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let uuid = "793e67ef-70cf-49f1-938c-ee3d5faa16d8";
        for (external, desktop, apply) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let mut args = vec![
                "switch-intent",
                "agy",
                "prepare",
                "same-email-gcp",
                "--credential-id",
                uuid,
            ];
            if external {
                args.push("--force-stop-external");
            }
            if desktop {
                args.push("--reload-desktop-servers");
            }
            if apply {
                args.push("--apply-saved");
            }
            args.push("--json");
            let parsed = parse(&args).unwrap();
            let Command::SwitchIntent(SwitchIntent::Agy(AgySwitchIntent::Prepare(selection))) =
                parsed.command
            else {
                panic!("expected typed AGY preparation")
            };
            assert_eq!(
                selection.request(),
                protocol::AgySwitchIntentRequest {
                    target_alias: "same-email-gcp".into(),
                    credential_id: uuid.into(),
                    force_stop_external: external,
                    reload_desktop_servers: desktop,
                    apply_saved: apply
                }
            );
        }
        assert!(parse(&["switch-intent", "agy", "prepare", "alias"]).is_err());
        assert!(parse(&[
            "switch-intent",
            "agy",
            "prepare",
            "alias",
            "--credential-id",
            uuid,
            "--scope",
            "desktop"
        ])
        .is_err());
        assert!(parse(&[
            "switch-intent",
            "agy",
            "prepare",
            "alias",
            "--credential-id",
            "bad-id"
        ])
        .is_err());
        assert!(parse(&[
            "switch-intent",
            "agy",
            "prepare",
            "a\nb",
            "--credential-id",
            uuid
        ])
        .is_err());
        for action in ["commit", "inspect"] {
            assert!(parse(&["switch-intent", "agy", action, &"a".repeat(48)]).is_ok());
            assert!(parse(&["switch-intent", "agy", action, uuid]).is_err());
            assert!(parse(&[
                "switch-intent",
                "agy",
                action,
                &"a".repeat(48),
                "--force-stop-external"
            ])
            .is_err());
        }
    }

    #[test]
    fn switch_intent_cli_requires_exact_scope_and_bounded_confirmation_without_echo() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let owner = "a".repeat(64);
        let selection = parse(&[
            "switch-intent",
            "codex",
            "prepare",
            "fixture",
            "--scope",
            "desktop",
            "--source-owner",
            &owner,
            "--state-backend",
            "json",
            "--apply-saved",
            "--json",
        ])
        .unwrap();
        let Command::SwitchIntent(SwitchIntent::Codex(CodexSwitchIntent::Prepare(selection))) =
            selection.command
        else {
            panic!("expected typed Codex preparation");
        };
        assert_eq!(
            selection.request(),
            protocol::SwitchIntentRequest {
                scope: protocol::SwitchScope::Desktop,
                target_alias: "fixture".into(),
                source_owner: Some(owner.clone()),
                state_backend: Some(protocol::StateBackend::Json),
                apply_saved: true,
            },
        );
        assert!(parse(&[
            "switch-intent",
            "codex",
            "prepare",
            "fixture",
            "--scope",
            "headless-default",
        ])
        .is_ok());
        assert!(parse(&["switch-intent", "codex", "prepare", "fixture"]).is_err());
        for flags in [
            vec!["--source-owner", &owner],
            vec!["--state-backend", "json"],
            vec!["--apply-saved"],
        ] {
            let mut args = vec![
                "switch-intent",
                "codex",
                "prepare",
                "fixture",
                "--scope",
                "headless-default",
            ];
            args.extend(flags);
            assert!(parse(&args).is_err());
        }
        let id = "b".repeat(48);
        for action in ["commit", "inspect"] {
            assert!(parse(&["switch-intent", "codex", action, &id]).is_ok());
            for malformed in [
                "SYNTHETIC_INTENT_CANARY".into(),
                "../SYNTHETIC_INTENT_CANARY".into(),
                "A".repeat(48),
                "b".repeat(49),
            ] {
                let error = parse(&["switch-intent", "codex", action, &malformed])
                    .err()
                    .expect("invalid ID")
                    .to_string();
                assert!(!error.contains("SYNTHETIC_INTENT_CANARY"));
            }
        }
        let malformed = parse(&[
            "switch-intent",
            "codex",
            "prepare",
            "fixture",
            "--scope",
            "desktop",
            "--source-owner",
            "SYNTHETIC_INTENT_CANARY",
        ])
        .err()
        .expect("invalid source owner")
        .to_string();
        assert!(!malformed.contains("SYNTHETIC_INTENT_CANARY"));
        assert!(parse(&[
            "switch-intent",
            "codex",
            "prepare",
            &"x".repeat(257),
            "--scope",
            "desktop",
        ])
        .is_err());
        assert_eq!(Command::known_name("switch-intent"), Some("switch-intent"));
    }

    #[test]
    fn reviewed_warmup_targets_json_is_bounded_typed_and_never_echoed_on_parse_failure() {
        let expected = protocol::WarmupTargetExpectation {
            alias: "work".into(),
            owner: "a".repeat(64),
            home_sha256: "b".repeat(64),
        };
        let proof = serde_json::to_string(std::slice::from_ref(&expected)).unwrap();
        let parse = |json: &str| {
            Cli::try_parse_checked_from([
                "acct",
                "schedule",
                "warmup",
                "enable",
                "--all",
                "--expect-targets-json",
                json,
            ])
        };
        assert!(parse(&proof).is_ok());
        assert!(
            Cli::try_parse_checked_from(["acct", "schedule", "warmup", "enable", "--all"]).is_ok()
        );
        for malformed in [
            "[]".to_owned(),
            serde_json::to_string(&[expected.clone(), expected.clone()]).unwrap(),
            proof.replace("home_sha256", "raw_path"),
            proof.replace(&"a".repeat(64), "SYNTHETIC_PROOF_CANARY"),
            "x".repeat(protocol::MAX_WARMUP_TARGETS_JSON_BYTES + 1),
        ] {
            let error = match parse(&malformed) {
                Ok(_) => panic!("invalid proof must be rejected"),
                Err(error) => error.to_string(),
            };
            assert!(!error.contains("SYNTHETIC_PROOF_CANARY"));
            assert!(!error.contains(&expected.owner));
            assert!(!error.contains(&expected.home_sha256));
        }
    }

    #[test]
    fn agy_billing_requires_explicit_provider_scope_project_and_interactive_gcp() {
        let id = "12345678-1234-4321-abcd-1234567890ab";
        for case in [
            vec!["--agy-project", "example-project"],
            vec!["--agy-location", "us"],
            vec!["--agy-expected-identity", id],
            vec!["--agy-billing", "gcp"],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "example-project",
                "--json",
            ],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "example-project",
                "--scope",
                "headless",
            ],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "example-project",
                "--agy-location",
                "unknown",
            ],
            vec!["--agy-billing", "gcp", "--agy-project", "unsafe project"],
            vec![
                "--agy-billing",
                "subscription",
                "--agy-project",
                "example-project",
            ],
            vec!["--agy-billing", "subscription", "--agy-location", "us"],
            vec!["--agy-billing", "subscription", "--expect-new"],
            vec![
                "--agy-billing",
                "subscription",
                "--agy-expected-identity",
                "invalid",
            ],
        ] {
            let mut args = vec!["acct", "accounts", "login", "agy", "fixture"];
            args.extend(case);
            assert!(Cli::try_parse_checked_from(&args).is_err(), "{args:?}");
        }
        assert!(Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "login",
            "codex",
            "fixture",
            "--agy-billing",
            "subscription"
        ])
        .is_err());
        for args in [
            vec!["acct", "accounts", "login", "agy", "fixture"],
            vec![
                "acct",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--json",
                "--agy-billing",
                "subscription",
            ],
            vec![
                "acct",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--agy-billing",
                "gcp",
                "--agy-project",
                "example-project",
                "--agy-location",
                "EU",
                "--agy-expected-identity",
                id,
            ],
            vec![
                "acct",
                "accounts",
                "login",
                "codex",
                "fixture",
                "--expect-new",
            ],
        ] {
            assert!(Cli::try_parse_checked_from(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn explicit_region_and_attempt_options_reject_ambiguous_cli_commands() {
        let id = "12345678-1234-4321-abcd-1234567890ab";
        let attempt = "11111111-1111-4111-abcd-111111111111";
        let base = ["acct", "accounts", "login", "agy", "new-eu"];
        for suffix in [
            vec!["--agy-region-from", id],
            vec!["--agy-attempt", attempt],
            vec!["--agy-billing", "subscription", "--agy-region-from", id],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "project",
                "--agy-region-from",
                id,
            ],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "project",
                "--agy-location",
                "eu",
                "--agy-region-from",
                id,
                "--agy-expected-identity",
                id,
            ],
            vec![
                "--agy-billing",
                "gcp",
                "--agy-project",
                "project",
                "--agy-location",
                "eu",
                "--agy-region-from",
                "not-an-id",
            ],
            vec![
                "--agy-billing",
                "subscription",
                "--agy-attempt",
                "not-an-attempt",
            ],
        ] {
            let mut args = base.to_vec();
            args.extend(suffix);
            assert!(Cli::try_parse_checked_from(&args).is_err(), "{args:?}");
        }
        let mut args = base.to_vec();
        args.extend([
            "--agy-billing",
            "gcp",
            "--agy-project",
            "project",
            "--agy-location",
            "eu",
            "--agy-region-from",
            id,
            "--agy-attempt",
            attempt,
        ]);
        let cli = Cli::try_parse_checked_from(&args).unwrap();
        let Command::Accounts(Accounts::Login { agy, .. }) = cli.command else {
            panic!("wrong command")
        };
        assert_eq!(agy.agy_region_from.as_deref(), Some(id));
        assert_eq!(agy.agy_attempt.as_deref(), Some(attempt));
        assert!(
            matches!(agy.billing().unwrap(),Some(protocol::AgyLoginBilling::Gcp{location:Some(region),..}) if region=="eu")
        );
        for args in [
            vec!["acct", "accounts", "login-receipt", "codex", attempt],
            vec!["acct", "accounts", "login-receipt", "agy", "bad"],
            vec!["acct", "accounts", "agy-project-note", "project"],
            vec![
                "acct",
                "accounts",
                "agy-project-note",
                "project",
                "--name",
                "bad\nlabel",
            ],
        ] {
            assert!(Cli::try_parse_checked_from(&args).is_err(), "{args:?}");
        }
        assert!(
            Cli::try_parse_checked_from(["acct", "accounts", "login-receipt", "agy", attempt])
                .is_ok()
        );
        assert!(Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "agy-project-note",
            "project",
            "--name",
            "团队项目"
        ])
        .is_ok());
        assert!(Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "agy-project-note",
            "project",
            "--clear"
        ])
        .is_ok());
    }

    #[test]
    fn codex_device_auth_is_interactive_and_provider_specific() {
        for scope in ["desktop", "headless"] {
            let parsed = Cli::try_parse_checked_from([
                "acct",
                "accounts",
                "login",
                "codex",
                "fixture",
                "--scope",
                scope,
                "--codex-device-auth",
            ])
            .unwrap();
            assert!(matches!(
                parsed.command,
                Command::Accounts(Accounts::Login {
                    codex_device_auth: true,
                    ..
                })
            ));
        }
        assert!(Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "login",
            "codex",
            "fixture",
            "--expect-new",
            "--codex-device-auth",
        ])
        .is_ok());
        for args in [
            vec![
                "acct",
                "--json",
                "accounts",
                "login",
                "codex",
                "fixture",
                "--codex-device-auth",
            ],
            vec![
                "acct",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--codex-device-auth",
            ],
        ] {
            assert!(Cli::try_parse_checked_from(args).is_err());
        }
        let default =
            Cli::try_parse_checked_from(["acct", "accounts", "login", "codex", "fixture"]).unwrap();
        assert!(matches!(
            default.command,
            Command::Accounts(Accounts::Login {
                codex_device_auth: false,
                ..
            })
        ));
    }

    #[test]
    fn agy_manual_code_is_interactive_subscription_only() {
        assert!(Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "login",
            "agy",
            "fixture",
            "--no-browser"
        ])
        .is_ok());
        let p = Cli::try_parse_checked_from([
            "acct",
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "subscription",
            "--no-browser",
        ])
        .unwrap();
        assert!(matches!(
            p.command,
            Command::Accounts(Accounts::Login {
                agy: AgyLoginOptions {
                    no_browser: true,
                    ..
                },
                ..
            })
        ));
        for args in [
            vec![
                "acct",
                "accounts",
                "login",
                "codex",
                "fixture",
                "--no-browser",
            ],
            vec![
                "acct",
                "--json",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--no-browser",
            ],
            vec![
                "acct",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--no-browser",
                "--scope",
                "headless",
            ],
            vec![
                "acct",
                "accounts",
                "login",
                "agy",
                "fixture",
                "--no-browser",
                "--agy-billing",
                "gcp",
                "--agy-project",
                "fixture-project",
            ],
        ] {
            assert!(Cli::try_parse_checked_from(args).is_err());
        }
    }
    #[test]
    fn recovery_apply_requires_exact_provider_and_lowercase_binding_without_echo() {
        let parse = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
        };
        let binding = "a".repeat(64);
        for provider in ["codex", "agy"] {
            let parsed = parse(&["--json", "recovery", "apply", provider, &binding]).unwrap();
            assert!(matches!(
                parsed.command,
                Command::Recovery(Recovery::Apply { review_binding, .. }) if review_binding == binding
            ));
            for malformed in [
                "SYNTHETIC_REVIEW_CANARY".into(),
                "../SYNTHETIC_REVIEW_CANARY".into(),
                "A".repeat(64),
                "a".repeat(63),
                "a".repeat(65),
            ] {
                let error = parse(&["--json", "recovery", "apply", provider, &malformed])
                    .err()
                    .expect("invalid review binding")
                    .to_string();
                assert!(!error.contains("SYNTHETIC_REVIEW_CANARY"));
            }
        }
        assert!(parse(&["recovery", "apply", "codex"]).is_err());
        assert!(parse(&["recovery", "apply", &binding]).is_err());
        assert!(parse(&["recovery", "apply", "all", &binding]).is_err());
        // The explicit legacy/manual recovery command keeps its prior syntax.
        assert!(parse(&["recover", "codex"]).is_ok());
        assert!(parse(&["recover"]).is_ok());
    }

    #[test]
    fn independent_provider_read_modes_require_explicit_scope_and_json_overview() {
        for args in [
            vec!["acct", "status", "--overview", "--independent-providers"],
            vec!["acct", "--json", "status", "--independent-providers"],
            vec![
                "acct",
                "--json",
                "status",
                "--overview",
                "--provider-errors",
                "--independent-providers",
            ],
            vec!["acct", "--json", "accounts", "list", "--disk-only"],
            vec!["acct", "recovery", "inspect"],
        ] {
            assert!(Cli::try_parse_checked_from(args).is_err());
        }
        for args in [
            [
                "acct",
                "--json",
                "status",
                "--overview",
                "--independent-providers",
            ],
            [
                "acct",
                "status",
                "--overview",
                "--independent-providers",
                "--json",
            ],
        ] {
            let cli = Cli::try_parse_checked_from(args).unwrap();
            assert!(cli.json);
            assert!(matches!(
                cli.command,
                Command::Status {
                    overview: true,
                    provider_errors: false,
                    independent_providers: true,
                }
            ));
        }
        for provider in ["codex", "agy"] {
            let cli = Cli::try_parse_checked_from([
                "acct",
                "--json",
                "accounts",
                "list",
                provider,
                "--disk-only",
            ])
            .unwrap();
            assert!(matches!(
                cli.command,
                Command::Accounts(Accounts::List {
                    provider: Some(_),
                    disk_only: true,
                })
            ));
            assert!(Cli::try_parse_checked_from([
                "acct", "--json", "recovery", "inspect", provider,
            ])
            .is_ok());
        }
        assert!(matches!(
            Cli::try_parse_checked_from(["acct", "--json", "device", "inspect"])
                .unwrap()
                .command,
            Command::Device(Device::Inspect),
        ));
        assert_eq!(Command::known_name("device"), Some("device"));
        assert_eq!(Command::known_name("recovery"), Some("recovery"));
    }

    #[test]
    fn provider_errors_requires_json_overview() {
        assert!(
            Cli::try_parse_checked_from(["acct", "status", "--overview", "--provider-errors"])
                .is_err()
        );
        assert!(
            Cli::try_parse_checked_from(["acct", "--json", "status", "--provider-errors"]).is_err()
        );
        assert!(
            Cli::try_parse_checked_from(["acct", "status", "--provider-errors", "--json"]).is_err()
        );
        for args in [
            [
                "acct",
                "--json",
                "status",
                "--overview",
                "--provider-errors",
            ],
            [
                "acct",
                "status",
                "--overview",
                "--json",
                "--provider-errors",
            ],
            [
                "acct",
                "status",
                "--overview",
                "--provider-errors",
                "--json",
            ],
        ] {
            let cli = Cli::try_parse_checked_from(args).unwrap();
            assert!(cli.json);
            assert!(matches!(
                cli.command,
                Command::Status {
                    overview: true,
                    provider_errors: true,
                    independent_providers: false,
                }
            ));
        }
        let cli = Cli::try_parse_checked_from(["acct", "--json", "status", "--overview"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Status {
                overview: true,
                provider_errors: false,
                independent_providers: false,
            }
        ));
        let cli = Cli::try_parse_checked_from(["acct", "status"]).unwrap();
        assert!(!cli.json);
        assert!(matches!(
            cli.command,
            Command::Status {
                overview: false,
                provider_errors: false,
                independent_providers: false,
            }
        ));
    }
}
