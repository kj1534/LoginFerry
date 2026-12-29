//! Desktop and headless Codex accounts.

pub mod grants;
pub mod headless;
pub mod identity;
pub mod platform;
pub mod quota;
pub mod resume;
pub mod resume_lease;
pub mod service;
pub mod state_db;
pub mod workspace;

use std::{path::Path, process::Command};

fn isolated_env(command: &mut Command, home: &Path) {
    command.env("CODEX_HOME", home);
    for name in ["OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN"] {
        command.env_remove(name);
    }
}

#[cfg(test)]
pub(crate) mod tests;
