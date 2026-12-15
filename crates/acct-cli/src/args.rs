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

#[derive(Subcommand)]
pub enum Command {
    /// Show local provider, process, and recovery status.
    Status {
        /// Include the account roster and skip conversation history.
        #[arg(long)]
        overview: bool,
    },
    /// Start a one-session mobile view on 127.0.0.1. Stop with Ctrl+C.
    Web {
        /// Local port. Use 0 to choose an unused port.
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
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
            Self::Quota { .. } => "quota",
            Self::Doctor => "doctor",
            Self::Web { .. } => "web",
            Self::Warmup(_) => "warmup",
            Self::Run(_) => "run",
            Self::Jobs(_) => "jobs",
            Self::Schedule(_) => "schedule",
            Self::Wakeup(_) => "wakeup",
            Self::Accounts(_) => "accounts",
            Self::Switch(_) => "switch",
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
                "status", "quota", "web", "doctor", "warmup", "run", "jobs", "schedule", "wakeup",
                "accounts", "switch", "settings", "backup", "recover", "service",
            ]
            .into_iter()
            .find(|name| *name == command.get_name())
        })
    }
}

#[derive(Subcommand)]
pub enum Warmup {
    Codex {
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
        target: String,
        #[arg(long)]
        thread: String,
        #[arg(long)]
        turn: String,
        #[arg(long)]
        confirmation: String,
    },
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
    /// Install or replace the warmup schedule.
    Enable {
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
        /// Warm up every registered headless account.
        #[arg(long)]
        all: bool,
    },
    /// Remove the warmup schedule.
    Disable,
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

#[derive(Subcommand)]
pub enum Accounts {
    List {
        #[arg(value_enum)]
        provider: Option<Provider>,
    },
    Login {
        #[arg(value_enum)]
        provider: Provider,
        alias: String,
        #[arg(long, value_enum, default_value = "desktop")]
        scope: AccountScope,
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
