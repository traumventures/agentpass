//! agentpass: a passkey-unlocked password manager for AI agents.
//!
//! See the README for the security model.

pub mod audit;
pub mod backup;
pub mod cli;
pub mod crypto;
pub mod daemon;
pub mod identity;
pub mod import;
pub mod ipc;
pub mod secmem;
pub mod site;
pub mod skill;
pub mod source;
pub mod totp;
pub mod vault;
