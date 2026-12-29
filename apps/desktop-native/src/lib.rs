//! LoginFerry native desktop. Account operations stay behind acct-transport / acct --json.
#![forbid(unsafe_op_in_unsafe_fn)]
pub mod app;
pub mod commands;
pub mod host;
pub mod model;
pub mod ops;
mod quota_history;
pub mod settings;
pub mod store;
#[cfg(test)]
mod test_support;
pub mod updater;
pub mod workbench;
