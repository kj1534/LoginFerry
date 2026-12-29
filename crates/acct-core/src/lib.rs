//! Local account management and platform adapters.

/// Local credentials and quota for Antigravity.
pub mod agy;
pub mod app;
/// Passphrase-protected exports of saved accounts.
pub mod backup;
pub mod codex;
pub mod error;
mod grant_use;
pub mod journal;
/// Magpie quota queries and annotations.
pub mod magpie;
pub mod maintenance_cli;
mod native_lock;
mod parallel;
pub mod paths;
mod process;
pub mod redact;
/// Zero-daemon OS native scheduled warmup.
pub mod schedule;
pub(crate) mod sqlite_readonly;
pub mod vault;

pub use error::CoreError;
