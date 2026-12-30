//! CLI ⇄ daemon protocol over a Unix socket.
//!
//! One request per connection. The request is a single JSON line (requests
//! never carry plaintext secrets). The response is a single JSON line; for
//! [`Response::Secret`] it is followed by exactly `len` raw bytes, which the
//! client reads straight into locked memory.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::secmem::SecureBuf;
use crate::vault::AgentAccess;

pub const MAX_HEADER: usize = 64 * 1024;
/// Largest secret a request may carry after its line (a paper key).
pub const MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    Setup {
        vault_path: PathBuf,
        name: Option<String>,
        label: Option<String>,
    },
    /// Starts registering another passkey. Needs a grant from a confirmed
    /// [`ConfirmAction::Enroll`]: a passkey slipped in by a program (a
    /// virtual authenticator) would otherwise be as good as the person's.
    Enroll {
        vault_path: PathBuf,
        label: Option<String>,
        #[serde(default)]
        grant: Option<String>,
    },
    Unlock {
        vault_path: PathBuf,
        suggest_secs: Option<u64>,
    },
    Edit {
        vault_path: PathBuf,
    },
    RequestSecret {
        vault_path: PathBuf,
        key: String,
        description: Option<String>,
        reason: Option<String>,
    },
    FlowStatus {
        flow_id: String,
    },
    Get {
        vault_path: PathBuf,
        key: String,
        /// Field of the item; its main field when absent.
        #[serde(default)]
        field: Option<String>,
        /// A confirmed [`ConfirmAction::Reveal`] or [`ConfirmAction::Export`]
        /// (the flow id): reads items closed to agents, even while locked.
        #[serde(default)]
        grant: Option<String>,
        /// Autofill: the address of the page the value goes into (the
        /// top-level page, not a payment iframe). A login, or any item agents
        /// may only fill, needs a signed URL naming that site
        /// ([`crate::site::matches`]); a card needs a confirmed
        /// [`ConfirmAction::Mandate`] for the site, which the daemon finds
        /// itself. Otherwise the read is declined.
        #[serde(default)]
        url: Option<String>,
    },
    /// Narrows what agents may do with an item (`use` → `fill` → `none`),
    /// resealing and signing it; needs the vault unlocked and the item's
    /// metadata signed. Widening needs [`ConfirmAction::OpenItem`].
    Narrow {
        vault_path: PathBuf,
        key: String,
        access: AgentAccess,
    },
    /// Moves an item into another vault (both unlocked; an unconfirmed item
    /// arrives closed to agents):
    /// stored in the destination first, then removed from the source. An
    /// item agents may not read needs `grant`, a confirmed
    /// [`ConfirmAction::Reveal`] of it.
    Move {
        from_vault: PathBuf,
        from_key: String,
        to_vault: PathBuf,
        to_key: String,
        #[serde(default)]
        grant: Option<String>,
    },
    /// The confirmed mandates that are still valid (metadata only).
    Mandates,
    /// Withdraws a mandate or another confirmation before it expires.
    Revoke {
        id: String,
    },
    /// Autofill: the logins of the unlocked vaults whose signed URL names
    /// the site of `url`. Metadata only, never a value.
    Logins {
        url: String,
    },
    /// Starts a browser flow in which a person confirms `action` with a
    /// passkey. Actions that change the vault run when confirmed; reading
    /// and enrolling hand out a grant (the flow id) for five minutes.
    Confirm {
        vault_path: PathBuf,
        action: ConfirmAction,
    },
    /// Unlocks with a paper key, sent as `len` raw bytes after the line.
    UnlockRecovery {
        vault_path: PathBuf,
        duration_secs: u64,
        len: usize,
    },
    /// Renames secrets (old, new); needs the vault unlocked because values
    /// are re-encrypted under their new names. All or nothing.
    Rename {
        vault_path: PathBuf,
        renames: Vec<(String, String)>,
    },
    /// Reseals and signs items changed while the vault is unlocked (see
    /// `Vault::settle`); does nothing while locked.
    Settle {
        vault_path: PathBuf,
    },
    /// What of the vault's metadata is signed; needs it unlocked.
    Verify {
        vault_path: PathBuf,
    },
    /// Write the emergency export of an unlocked vault to `out` (absolute,
    /// ending in `.kdbx.age`): every item as KeePass, encrypted to the
    /// vault's paper keys only. Needs signed metadata and a paper key.
    BackupExport {
        vault_path: PathBuf,
        out: PathBuf,
    },
    Lock {
        vault_path: Option<PathBuf>,
    },
    /// Add a paper key (its age recipient) to the person's identity. Needs
    /// the identity open: a passkey of it unlocked a vault in this session.
    IdentityAddKey {
        label: String,
        recipient: String,
    },
    Shutdown,
}

/// What only a person may do: anything that gives agents more than they
/// have. Agents can ask, but the confirmation needs a passkey of the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ConfirmAction {
    /// Read an item that is closed to agents (`get --reveal`).
    Reveal { key: String },
    /// Read every item, for `export`.
    Export,
    /// Widen what agents may do with an item: seal its fields with
    /// `access` (`use` when absent).
    OpenItem {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<AgentAccess>,
    },
    /// Let agents fill card `key` into checkout pages of `site`: at most
    /// `uses` times (each read of the card number counts), for `valid_secs`
    /// (at most a week). `max_amount` and `purpose` are what the person
    /// agreed to; the agent and the browser enforce the amount at checkout.
    Mandate {
        key: String,
        site: String,
        #[serde(default)]
        max_amount: Option<String>,
        uses: u32,
        valid_secs: u64,
        #[serde(default)]
        purpose: Option<String>,
    },
    /// Change who the vault is shared with.
    VaultInfo {
        scope: Option<crate::vault::Scope>,
        owners: Vec<String>,
    },
    /// Add a paper key (an age recipient).
    AddRecovery { label: String, recipient: String },
    /// Remove a passkey or paper key (by label or id) and rotate the key.
    RemoveKey {
        passkey: Option<String>,
        recovery: Option<String>,
    },
    /// Let a person's identity (`age1…`) open the vault, as `name`.
    AddMember { name: String, recipient: String },
    /// Remove a member (by name or recipient) and rotate the key.
    RemoveMember { member: String },
    /// Register another passkey (then [`Request::Enroll`] with the grant),
    /// for `owner` (one of the vault's owners) if given.
    Enroll {
        #[serde(default)]
        owner: Option<String>,
    },
    /// Accept the vault's scope, owners and keys as they are now: signs
    /// them into the vault key file. Needed once per vault (after the
    /// upgrade to signed metadata) and whenever they were changed by
    /// editing the file.
    AcceptVault,
    /// Accept the metadata (type, URL, user name, agent access) of these
    /// items as it is now and sign it; every unverified item when empty.
    AcceptItems {
        #[serde(default)]
        keys: Vec<String>,
    },
    /// Set what agents may do with several items at once (one passkey for
    /// all of them), and optionally correct their URLs. What is confirmed
    /// is what the page listed: the daemon fills in each item's URL when it
    /// takes the request and writes exactly that one.
    SetAccess {
        items: Vec<AccessChange>,
        access: AgentAccess,
    },
}

/// One item of [`ConfirmAction::SetAccess`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessChange {
    pub key: String,
    /// The site it belongs to; absent keeps the one it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Pong {
        pid: u32,
        version: String,
    },
    Status {
        vaults: Vec<VaultStatus>,
        web_url: String,
    },
    FlowStarted {
        flow_id: String,
        url: String,
    },
    FlowState {
        state: FlowState,
    },
    /// Followed by `len` raw bytes.
    Secret {
        len: usize,
    },
    Locked {
        count: usize,
    },
    /// Answer to [`Request::Verify`].
    Verified {
        /// Whether the keys, scope and owners match the vault key file.
        vault_signed: bool,
        /// Items whose metadata is not signed (closed to agents until
        /// accepted).
        unverified: Vec<String>,
    },
    /// Answer to [`Request::Logins`].
    Logins {
        logins: Vec<LoginMatch>,
    },
    /// Answer to [`Request::BackupExport`].
    BackupExported {
        items: usize,
    },
    /// Answer to [`Request::Mandates`].
    Mandates {
        mandates: Vec<MandateInfo>,
    },
    Ok,
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// A login that fits a page, for autofill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMatch {
    pub vault: String,
    pub vault_path: PathBuf,
    pub key: String,
    #[serde(default)]
    pub description: Option<String>,
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    /// Whether it has a password field.
    pub password: bool,
    /// Whether it has a one-time code (`totp` field).
    pub totp: bool,
    /// Whether agents may fill it (`agents = "use"` or `"fill"`, as sealed).
    pub agents: bool,
}

/// A confirmed mandate, without the card's values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandateInfo {
    /// The flow id the person confirmed; `agentpass revoke` takes it.
    pub id: String,
    pub vault: String,
    pub key: String,
    pub site: String,
    #[serde(default)]
    pub max_amount: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    /// Reads of the card number left.
    pub uses_left: u32,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    NotFound,
    Invalid,
    /// The user declined a request.
    Declined,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FlowState {
    Pending,
    Done {
        message: String,
        /// Result for the CLI, e.g. the final name of a requested secret.
        #[serde(default)]
        detail: Option<String>,
    },
    Failed {
        message: String,
    },
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    pub vault_id: String,
    pub name: String,
    pub path: PathBuf,
    /// Seconds since the Unix epoch.
    pub unlocked_at: u64,
    /// `None` = until locked.
    pub expires_in_secs: Option<u64>,
}

/// Directory holding the daemon socket, lock file and log.
pub fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("AGENTPASS_RUNTIME_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(dir).join("agentpass");
    }
    // SAFETY: getuid never fails.
    let uid = unsafe { libc::getuid() };
    std::env::temp_dir().join(format!("agentpass-{uid}"))
}

pub fn socket_path() -> PathBuf {
    runtime_dir().join("agent.sock")
}

/// Creates the runtime directory with mode 0700 and verifies that nobody
/// else can access it.
pub fn ensure_runtime_dir() -> Result<PathBuf> {
    let dir = runtime_dir();
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    check_private_dir(&dir)?;
    Ok(dir)
}

pub fn check_private_dir(dir: &Path) -> Result<()> {
    let meta = std::fs::metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
    // SAFETY: geteuid never fails.
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        bail!("{} is not owned by the current user", dir.display());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting permissions of {}", dir.display()))?;
    }
    Ok(())
}

/// Error returned by daemon requests, carrying the CLI exit code.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct DaemonError {
    pub code: ErrorCode,
    pub message: String,
}

pub struct Client {
    path: PathBuf,
}

impl Client {
    /// Connects to the running daemon, if any.
    pub fn existing() -> Option<Self> {
        let path = socket_path();
        UnixStream::connect(&path).ok().map(|_| Self { path })
    }

    /// Connects to the daemon, starting it in the background if needed.
    pub fn connect_or_spawn() -> Result<Self> {
        if let Some(c) = Self::existing() {
            return Ok(c);
        }
        let dir = ensure_runtime_dir()?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("daemon.log"))?;
        let exe = std::env::current_exe().context("locating agentpass binary")?;
        if let Some(c) = Self::spawn_in_own_unit(&exe, &dir) {
            return Ok(c);
        }
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("daemon")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log);
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn().context("starting agentpass daemon")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(c) = Self::existing() {
                // The daemon keeps running in its own session after we exit.
                return Ok(c);
            }
            if let Ok(Some(status)) = child.try_wait() {
                // Another daemon may have won the race.
                if let Some(c) = Self::existing() {
                    return Ok(c);
                }
                bail!(
                    "agentpass daemon exited ({status}); see {}",
                    dir.join("daemon.log").display()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        bail!("timed out waiting for the agentpass daemon to start")
    }

    /// Starts the daemon as the systemd user unit `agentpass-daemon` (Linux
    /// with a user manager, default runtime dir). A daemon spawned directly
    /// stays in the caller's cgroup despite setsid, so it dies with a
    /// transient unit (an agent run, a browser bridge) and locks every vault
    /// it held (Werk WRK-592). None: no systemd, fall back to spawning.
    fn spawn_in_own_unit(exe: &Path, dir: &Path) -> Option<Self> {
        if !cfg!(target_os = "linux")
            || std::env::var_os("AGENTPASS_RUNTIME_DIR").is_some()
            || std::env::var_os("XDG_RUNTIME_DIR").is_none()
        {
            return None;
        }
        let ok = std::process::Command::new("systemd-run")
            .args(["--user", "--quiet", "--collect", "--unit=agentpass-daemon"])
            .arg(format!(
                "--property=StandardError=append:{}",
                dir.join("daemon.log").display()
            ))
            .arg(exe)
            .arg("daemon")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return None;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(c) = Self::existing() {
                return Some(c);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        None
    }

    fn send(&self, req: &Request) -> Result<(UnixStream, Response)> {
        let mut stream = UnixStream::connect(&self.path)
            .with_context(|| format!("connecting to {}", self.path.display()))?;
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        stream.write_all(&line)?;
        let resp = Self::read_response(&mut stream)?;
        Ok((stream, resp))
    }

    fn read_response(stream: &mut UnixStream) -> Result<Response> {
        let header = read_line(stream)?;
        let resp: Response = serde_json::from_slice(&header).context("invalid daemon response")?;
        if let Response::Error { code, message } = resp {
            return Err(DaemonError { code, message }.into());
        }
        Ok(resp)
    }

    pub fn request(&self, req: &Request) -> Result<Response> {
        Ok(self.send(req)?.1)
    }

    /// Fetches a secret value into locked memory.
    pub fn get_secret(&self, vault_path: &Path, key: &str) -> Result<SecureBuf> {
        self.get_field(vault_path, key, None, None)
    }

    /// Fetches one field of an item (its main field for `None`) into locked
    /// memory. Items closed to agents need `grant`, the id of a confirmation
    /// a person gave with a passkey (see [`ConfirmAction`]).
    pub fn get_field(
        &self,
        vault_path: &Path,
        key: &str,
        field: Option<&str>,
        grant: Option<&str>,
    ) -> Result<SecureBuf> {
        self.fill_field(vault_path, key, field, grant, None)
    }

    /// [`Client::get_field`] for autofill: declined unless the item is a
    /// login signed for the site of `url`.
    pub fn fill_field(
        &self,
        vault_path: &Path,
        key: &str,
        field: Option<&str>,
        grant: Option<&str>,
        url: Option<&str>,
    ) -> Result<SecureBuf> {
        let (mut stream, resp) = self.send(&Request::Get {
            vault_path: vault_path.to_owned(),
            key: key.to_owned(),
            field: field.map(str::to_owned),
            grant: grant.map(str::to_owned),
            url: url.map(str::to_owned),
        })?;
        let Response::Secret { len } = resp else {
            bail!("unexpected daemon response");
        };
        if len > crate::crypto::MAX_VALUE_LEN {
            bail!("daemon sent an oversized value");
        }
        let mut buf = SecureBuf::new(len)?;
        stream.read_exact(buf.as_mut_slice())?;
        Ok(buf)
    }

    /// Unlocks a vault with a paper key. The key goes as raw bytes after the
    /// request line, never inside the JSON.
    pub fn unlock_recovery(
        &self,
        vault_path: &Path,
        paper_key: &[u8],
        duration_secs: u64,
    ) -> Result<Response> {
        if paper_key.is_empty() || paper_key.len() > MAX_PAYLOAD {
            bail!("not a paper key");
        }
        let req = Request::UnlockRecovery {
            vault_path: vault_path.to_owned(),
            duration_secs,
            len: paper_key.len(),
        };
        let mut stream = UnixStream::connect(&self.path)
            .with_context(|| format!("connecting to {}", self.path.display()))?;
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        stream.write_all(&line)?;
        stream.write_all(paper_key)?;
        Self::read_response(&mut stream)
    }
}

/// Reads one `\n`-terminated line byte by byte, so no secret bytes that
/// follow end up in an unmanaged buffer.
fn read_line(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            bail!("daemon closed the connection");
        }
        if byte[0] == b'\n' {
            return Ok(out);
        }
        if out.len() >= MAX_HEADER {
            bail!("daemon response header too long");
        }
        out.push(byte[0]);
    }
}
