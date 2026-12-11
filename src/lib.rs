//! yubikey-agent-rs: seamless ssh-agent for YubiKeys.

pub mod actor;
pub mod agent;
pub mod cert;
pub mod cli;
pub mod device;
pub mod keys;
pub mod notify;
pub mod prompt;
pub mod setup;

/// Version string embedded in the setup certificate issuer OU.
/// Overridable at build time via the `YUBIKEY_AGENT_RS_VERSION` env var.
pub const VERSION: &str = env!("YUBIKEY_AGENT_RS_VERSION");
