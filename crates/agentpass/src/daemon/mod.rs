//! The background daemon. It holds unlocked vault keys in locked memory,
//! answers CLI requests over a Unix socket and serves the passkey web UI on
//! `127.0.0.1`.

mod edit;
#[cfg(target_os = "macos")]
mod macos;
mod watch;
mod web;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use crate::audit;
use crate::crypto::{self, PrivateKey, KEY_LEN, PRF_LEN};
use crate::identity::{self, Identity, IdentityKey, KeyKind};
use crate::ipc::{self, ConfirmAction, ErrorCode, FlowState, Request, Response, VaultStatus};
use crate::secmem::{self, SecureBuf};
use crate::vault::{self, AgentAccess, PasskeyEntry, RecoveryEntry, Vault, VaultFile};
use agentpass_protocol as proto;

/// Items one confirmation can open; a person has to be able to read the list.
const SET_ACCESS_MAX: usize = 300;

pub const DEFAULT_PORT: u16 = 47117;
const FLOW_TTL: Duration = Duration::from_secs(60 * 60);
/// Pending links per vault file and kind.
const MAX_OPEN_FLOWS: usize = 16;
const FLOW_MAX_ATTEMPTS: u32 = 5;
const RESULT_TTL: Duration = Duration::from_secs(3600);
/// How long a confirmed read or enroll stays usable.
const GRANT_TTL: Duration = Duration::from_secs(5 * 60);
/// The longest a mandate may run.
const MANDATE_MAX: Duration = Duration::from_secs(7 * 24 * 3600);
const MANDATE_MAX_USES: u32 = 20;
/// How long the other card fields stay readable after the last use.
const MANDATE_TAIL: Duration = Duration::from_secs(2 * 60);
const DEFAULT_IDLE_EXIT: Duration = Duration::from_secs(30 * 60);

macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("{} agentpass[{}]: {}", humantime::format_rfc3339_seconds(std::time::SystemTime::now()), std::process::id(), format!($($arg)*))
    };
}
pub(crate) use log;

/// Preselected unlock duration (one of [`proto::UNLOCK_DURATIONS_SECS`]).
const DEFAULT_UNLOCK_SECS: u64 = 24 * 3600;
struct Unlocked {
    key: PrivateKey,
    public: [u8; KEY_LEN],
    path: PathBuf,
    name: String,
    unlocked_at: SystemTime,
    expires: Instant,
}

impl Unlocked {
    fn new(v: &Vault, key: PrivateKey, expires: Instant) -> Self {
        Self {
            public: key.public_key(),
            key,
            path: v.path.clone(),
            name: v.name(),
            unlocked_at: SystemTime::now(),
            expires,
        }
    }
}

/// The person's identity ([`crate::identity`]) while a passkey or paper key
/// of theirs has opened it: it opens every vault that lists it as a member,
/// until it expires like a vault.
struct HeldIdentity {
    key: PrivateKey,
    name: String,
    recipient: String,
    expires: Instant,
}

enum FlowKind {
    Setup {
        name: String,
        label: String,
        user_id: [u8; 16],
        prf_salt: [u8; 32],
    },
    /// `key` comes from the confirmation that allowed the enrollment.
    Enroll {
        vault_id: String,
        owner: Option<String>,
        label: String,
        user_id: [u8; 16],
        prf_salt: [u8; 32],
        key: PrivateKey,
    },
    Unlock {
        vault_id: String,
        suggest_secs: Option<u64>,
    },
    /// Secrets editor. `key` is set once the passkey check succeeded and is
    /// wiped when the session ends; it never unlocks the vault for agents.
    Edit {
        vault_id: String,
        key: Option<PrivateKey>,
        changes: usize,
    },
    Request {
        vault_id: String,
        key: String,
        description: Option<String>,
        reason: Option<String>,
    },
    Confirm {
        vault_id: String,
        action: ConfirmAction,
    },
}

/// A confirmed read or enroll: the key the person's passkey yielded, usable
/// by whoever holds the flow id until it expires.
struct Grant {
    vault_id: String,
    action: ConfirmAction,
    key: PrivateKey,
    expires: Instant,
    /// Reads of the card number a mandate still allows (0 for the rest).
    uses_left: u32,
}

/// Result of a successful flow step.
enum Step {
    /// The flow is finished (message, detail for the CLI).
    Finished(String, Option<String>),
    /// The flow continues (e.g. the editor after its passkey check).
    Continue(String),
}

struct Flow {
    id: String,
    vault_path: PathBuf,
    created: Instant,
    attempts: u32,
    challenge: [u8; 32],
    kind: FlowKind,
}

#[derive(Default)]
struct State {
    unlocked: HashMap<String, Unlocked>,
    /// Pending browser flows by secret token.
    flows: HashMap<String, Flow>,
    /// Finished flows by flow id.
    results: HashMap<String, (FlowState, Instant)>,
    /// Confirmed reads and enrolls by flow id.
    grants: HashMap<String, Grant>,
    identity: Option<HeldIdentity>,
}

pub struct Daemon {
    state: Mutex<State>,
    port: u16,
    last_activity: Mutex<Instant>,
    shutdown: tokio::sync::Notify,
    /// Directory of the source registry (`~/.config/agentpass`): the vaults
    /// the daemon has worked with join it and are offered on the `/vault`
    /// page (`None` in tests).
    known: Option<PathBuf>,
}

/// Error surfaced to the CLI or the web UI.
#[derive(Debug)]
pub struct Fail {
    pub code: ErrorCode,
    pub message: String,
}

impl Fail {
    fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, message)
    }
    fn internal(err: impl std::fmt::Display) -> Self {
        Self::new(ErrorCode::Internal, format!("{err:#}"))
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e)
    }
}

impl From<crypto::CryptoError> for Fail {
    fn from(e: crypto::CryptoError) -> Self {
        Self::internal(e)
    }
}

type Reply = std::result::Result<(Response, Option<SecureBuf>), Fail>;

fn token() -> Result<String, Fail> {
    Ok(crypto::b64url(&crypto::random_bytes::<32>()?))
}

fn sanitize_label(label: Option<String>, fallback: &str) -> String {
    let l: String = label
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let l = l.trim();
    if l.is_empty() {
        fallback.to_owned()
    } else {
        l.to_owned()
    }
}

impl Daemon {
    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn web_url(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// Records `event` in the audit log (not in tests).
    fn audit(&self, event: &audit::Event) {
        if let Some(dir) = &self.known {
            audit::record(dir, event);
        }
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
    }

    /// Wipes every unlocked key. Returns how many vaults were locked.
    pub fn lock_all(&self, reason: &str) -> usize {
        let mut st = self.lock_state();
        let n = st.unlocked.len();
        st.unlocked.clear();
        st.grants.clear();
        if let Some(id) = st.identity.take() {
            log!("locked identity {}: {reason}", id.name);
        }
        st.flows
            .retain(|_, f| !matches!(f.kind, FlowKind::Enroll { .. } | FlowKind::Edit { .. }));
        if n > 0 {
            log!("locked {n} vault(s): {reason}");
        }
        n
    }

    /// Removes expired keys and flows. Returns true if the daemon is idle.
    fn reap(&self) -> bool {
        let now = Instant::now();
        let mut st = self.lock_state();
        st.unlocked.retain(|_, u| {
            let keep = u.expires > now;
            if !keep {
                log!("auto-locked vault {} (time is up)", u.name);
            }
            keep
        });
        if st.identity.as_ref().is_some_and(|i| i.expires <= now) {
            st.identity = None;
            log!("auto-locked your identity (time is up)");
        }
        let expired: Vec<String> = st
            .flows
            .iter()
            .filter(|(_, f)| now.duration_since(f.created) > FLOW_TTL)
            .map(|(t, _)| t.clone())
            .collect();
        for t in expired {
            if let Some(f) = st.flows.remove(&t) {
                st.results.insert(f.id, (FlowState::Expired, now));
            }
        }
        st.results
            .retain(|_, (_, at)| now.duration_since(*at) < RESULT_TTL);
        st.grants.retain(|_, g| g.expires > now);
        st.unlocked.is_empty() && st.flows.is_empty()
    }

    fn statuses(&self) -> Vec<VaultStatus> {
        let now = Instant::now();
        let st = self.lock_state();
        let mut out: Vec<VaultStatus> = st
            .unlocked
            .iter()
            .filter(|(_, u)| u.expires > now)
            .map(|(id, u)| VaultStatus {
                vault_id: id.clone(),
                name: u.name.clone(),
                path: u.path.clone(),
                unlocked_at: u
                    .unlocked_at
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                expires_in_secs: Some(u.expires.duration_since(now).as_secs().max(1)),
            })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }

    fn start_flow(&self, vault_path: PathBuf, kind: FlowKind, page: &str) -> Reply {
        self.remember(&vault_path);
        let token = token()?;
        let id = token_short()?;
        let flow = Flow {
            id: id.clone(),
            vault_path,
            created: Instant::now(),
            attempts: 0,
            challenge: crypto::random_bytes()?,
            kind,
        };
        let mut st = self.lock_state();
        // Several links stay valid side by side (the user may open them in
        // any order or go back to an older tab); only the oldest beyond a
        // cap per vault file and kind are dropped.
        let same = |f: &Flow| {
            f.vault_path == flow.vault_path
                && std::mem::discriminant(&f.kind) == std::mem::discriminant(&flow.kind)
        };
        let mut open: Vec<(Instant, String)> = st
            .flows
            .iter()
            .filter(|(_, f)| same(f))
            .map(|(t, f)| (f.created, t.clone()))
            .collect();
        open.sort();
        let excess = (open.len() + 1).saturating_sub(MAX_OPEN_FLOWS);
        for (_, t) in open.into_iter().take(excess) {
            if let Some(old) = st.flows.remove(&t) {
                st.results.insert(
                    old.id,
                    (
                        FlowState::Failed {
                            message: "too many open links; this oldest one was dropped".into(),
                        },
                        Instant::now(),
                    ),
                );
            }
        }
        st.flows.insert(token.clone(), flow);
        Ok((
            Response::FlowStarted {
                flow_id: id,
                url: format!("{}/{page}#{token}", self.web_url()),
            },
            None,
        ))
    }

    #[cfg(test)]
    fn handle(&self, req: Request) -> Reply {
        self.handle_payload(req, None)
    }

    fn handle_payload(&self, req: Request, payload: Option<SecureBuf>) -> Reply {
        self.touch();
        match req {
            Request::Ping => Ok((
                Response::Pong {
                    pid: std::process::id(),
                    version: env!("CARGO_PKG_VERSION").into(),
                },
                None,
            )),
            Request::Status => {
                self.reap();
                Ok((
                    Response::Status {
                        vaults: self.statuses(),
                        web_url: self.web_url(),
                    },
                    None,
                ))
            }
            Request::Setup {
                vault_path,
                name,
                label,
            } => {
                let vault_path = vault::absolute(&vault_path)?;
                if vault_path.exists() {
                    return Err(Fail::invalid(format!(
                        "{} already exists",
                        vault_path.display()
                    )));
                }
                match vault_path.parent() {
                    Some(dir) if dir.is_dir() => {}
                    _ => return Err(Fail::invalid("the vault's directory does not exist")),
                }
                let name = match name.filter(|n| !n.trim().is_empty()) {
                    Some(n) => {
                        vault::validate_vault_name(&n).map_err(|e| Fail::invalid(e.to_string()))?
                    }
                    None => vault::default_name(&vault_path),
                };
                let kind = FlowKind::Setup {
                    name,
                    label: sanitize_label(label, "Passkey 1"),
                    user_id: crypto::random_bytes()?,
                    prf_salt: crypto::random_bytes()?,
                };
                self.start_flow(vault_path, kind, "setup")
            }
            Request::Enroll {
                vault_path,
                label,
                grant,
            } => {
                let v = load_vault(&vault_path)?;
                self.reap();
                let (key, action) = self
                    .take_grant(grant.as_deref(), v.id(), |a| {
                        matches!(a, ConfirmAction::Enroll { .. })
                    })?
                    .ok_or_else(|| confirm_fail("enrolling a passkey"))?;
                let ConfirmAction::Enroll { owner } = action else {
                    unreachable!("take_grant checked the action");
                };
                let kind = FlowKind::Enroll {
                    vault_id: v.id().to_owned(),
                    owner,
                    label: sanitize_label(label, &format!("Passkey {}", v.file.passkeys.len() + 1)),
                    user_id: crypto::random_bytes()?,
                    prf_salt: crypto::random_bytes()?,
                    key,
                };
                self.start_flow(v.path, kind, "enroll")
            }
            // The page always preselects 24 hours; an agent's suggestion
            // (older CLIs still send one) is ignored.
            Request::Unlock { vault_path, .. } => {
                let v = load_vault(&vault_path)?;
                if let Some(message) = self.unlock_as_member(&v) {
                    log!("{message}");
                    return Ok((Response::Ok, None));
                }
                if v.file.passkeys.is_empty() {
                    return Err(Fail::invalid("this vault has no passkeys"));
                }
                let kind = FlowKind::Unlock {
                    vault_id: v.id().to_owned(),
                    suggest_secs: Some(DEFAULT_UNLOCK_SECS),
                };
                self.start_flow(v.path, kind, "unlock")
            }
            Request::Edit { vault_path } => {
                let v = load_vault(&vault_path)?;
                if v.file.passkeys.is_empty() {
                    return Err(Fail::invalid("this vault has no passkeys"));
                }
                let kind = FlowKind::Edit {
                    vault_id: v.id().to_owned(),
                    key: None,
                    changes: 0,
                };
                self.start_flow(v.path, kind, "edit")
            }
            Request::RequestSecret {
                vault_path,
                key,
                description,
                reason,
            } => {
                let v = load_vault(&vault_path)?;
                vault::validate_key_name(&key).map_err(|e| Fail::invalid(e.to_string()))?;
                let clean = |s: Option<String>, max: usize| {
                    s.map(|s| {
                        s.chars()
                            .filter(|c| !c.is_control())
                            .take(max)
                            .collect::<String>()
                    })
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                };
                let kind = FlowKind::Request {
                    vault_id: v.id().to_owned(),
                    key,
                    description: clean(description, 200),
                    reason: clean(reason, 500),
                };
                self.start_flow(v.path, kind, "request")
            }
            Request::FlowStatus { flow_id } => {
                self.reap();
                let st = self.lock_state();
                let state = if st.flows.values().any(|f| f.id == flow_id) {
                    FlowState::Pending
                } else if let Some((s, _)) = st.results.get(&flow_id) {
                    s.clone()
                } else {
                    return Err(Fail::new(ErrorCode::NotFound, "unknown flow"));
                };
                Ok((Response::FlowState { state }, None))
            }
            Request::Get {
                vault_path,
                key,
                field,
                grant,
                url,
            } => {
                let v = load_vault(&vault_path)?;
                self.reap();
                let item = v.file.secrets.get(&key).ok_or_else(|| {
                    Fail::new(
                        ErrorCode::NotFound,
                        format!("no secret named {key:?} in {}", v.path.display()),
                    )
                })?;
                let field = field.unwrap_or_else(|| item.main_field().to_owned());
                if !item.fields.contains_key(&field) {
                    return Err(Fail::new(
                        ErrorCode::NotFound,
                        format!("{key} has no field {field:?}"),
                    ));
                }
                let mut event = audit::Event::new("get");
                event.vault = Some(v.name());
                event.key = Some(key.clone());
                event.field = Some(field.clone());
                event.site = url.as_deref().and_then(crate::site::origin).map(|(_, h)| h);
                let decline = |event: &mut audit::Event, message: String| {
                    event.event = "declined".into();
                    event.detail = Some(message.clone());
                    self.audit(event);
                    Fail::new(ErrorCode::Declined, message)
                };
                // A card goes into a page only under a mandate a person
                // confirmed for that site, whatever agents may do with it.
                if let (Some(page), vault::ItemType::Card, None) =
                    (url.as_deref(), item.kind, grant.as_deref())
                {
                    let mut st = self.lock_state();
                    let Some(id) = find_mandate(&st, v.id(), &key, page, &field) else {
                        drop(st);
                        return Err(decline(
                            &mut event,
                            format!(
                                "{key} is a card: filling it needs a mandate for this site; a \
                                 person grants one with `agentpass mandate {key} --site <site> \
                                 --max <amount>` and a passkey"
                            ),
                        ));
                    };
                    let opened = v
                        .open_field(&st.grants[&id].key, &key, &field)
                        .map_err(|e| Fail::internal(format!("{key}.{field}: {e}")))?;
                    event.event = "fill".into();
                    event.mandate = Some(id.clone());
                    if field == "number" {
                        let g = st.grants.get_mut(&id).expect("found above");
                        g.uses_left = g.uses_left.saturating_sub(1);
                        if g.uses_left == 0 {
                            // The other card fields stay for the rest of the
                            // checkout form.
                            g.expires = g.expires.min(Instant::now() + MANDATE_TAIL);
                        }
                        event.event = "mandate_used".into();
                        event.detail = Some(format!("{} use(s) left", g.uses_left));
                    }
                    drop(st);
                    self.audit(&event);
                    let plain = opened.value;
                    return Ok((Response::Secret { len: plain.len() }, Some(plain)));
                }
                let st = self.lock_state();
                // A confirmed read opens the item whatever agents may do
                // with it, and works while the vault is locked.
                let granted = match grant.as_deref() {
                    None => None,
                    Some(g) => Some(
                        st.grants
                            .get(g)
                            .filter(|g| {
                                g.vault_id == v.id()
                                    && match &g.action {
                                        ConfirmAction::Export => true,
                                        ConfirmAction::Reveal { key: k } => *k == key,
                                        _ => false,
                                    }
                            })
                            .ok_or_else(|| {
                                Fail::new(
                                    ErrorCode::Declined,
                                    "the confirmation does not cover this item or has expired",
                                )
                            })?,
                    ),
                };
                let is_granted = granted.is_some();
                let vault_key = match granted {
                    Some(g) => &g.key,
                    None => &st.unlocked.get(v.id()).ok_or_else(|| locked_fail(&v))?.key,
                };
                let opened = v
                    .open_field(vault_key, &key, &field)
                    .map_err(|e| Fail::internal(format!("{key}.{field}: {e}")))?;
                // The sealed binding decides, not the declaration in the
                // file: whoever can write it can narrow an item, not widen it.
                let access = opened.access;
                if let Some(page) = url.as_deref() {
                    if item.kind == vault::ItemType::Login
                        || (!is_granted && access != AgentAccess::Use)
                    {
                        if let Err(why) = url_signed_for(&v, vault_key, &key, item, page) {
                            drop(st);
                            return Err(decline(&mut event, why));
                        }
                    }
                }
                drop(st);
                let need = if url.is_some() {
                    AgentAccess::Fill
                } else {
                    AgentAccess::Use
                };
                if !is_granted && !access.allows(need) {
                    let message = if access == AgentAccess::Fill {
                        format!(
                            "{key} may only be filled into its site (agents = \"fill\"); agents \
                             never read it, the browser fills it"
                        )
                    } else {
                        format!(
                            "{key} is not available to agents (agents = \"none\"); a person can \
                             read it with `agentpass get --reveal` and a passkey"
                        )
                    };
                    return Err(decline(&mut event, message));
                }
                event.event = match (is_granted, url.is_some()) {
                    (true, _) => "reveal",
                    (false, true) => "fill",
                    (false, false) => "get",
                }
                .into();
                self.audit(&event);
                let plain = opened.value;
                Ok((Response::Secret { len: plain.len() }, Some(plain)))
            }
            Request::Logins { url } => {
                self.reap();
                let paths: Vec<PathBuf> = self.statuses().into_iter().map(|s| s.path).collect();
                let mut logins = Vec::new();
                for path in paths {
                    let Ok(v) = load_vault(&path) else { continue };
                    let st = self.lock_state();
                    let Some(u) = st.unlocked.get(v.id()) else {
                        continue;
                    };
                    logins.extend(matching_logins(&v, &u.key, &url));
                }
                Ok((Response::Logins { logins }, None))
            }
            Request::Rename {
                vault_path,
                renames,
            } => {
                let path = load_vault(&vault_path)?.path;
                self.reap();
                // Same order as the editor: state, then the vault file lock.
                let st = self.lock_state();
                let _guard = vault::lock_for_update(&path)?;
                let mut v = load_vault(&path)?;
                let u = st.unlocked.get(v.id()).ok_or_else(|| locked_fail(&v))?;
                let ops = renames
                    .into_iter()
                    .map(|(from, to)| proto::EditOp::Rename { from, to })
                    .collect();
                let n = edit::apply(&mut v, &u.key, ops)?;
                drop(st);
                v.save()?;
                log!("renamed {n} secret(s) in vault {}", v.name());
                Ok((Response::Ok, None))
            }
            Request::Narrow {
                vault_path,
                key: item,
                access,
            } => {
                let path = load_vault(&vault_path)?.path;
                self.reap();
                let st = self.lock_state();
                let _guard = vault::lock_for_update(&path)?;
                let mut v = load_vault(&path)?;
                if access == AgentAccess::None {
                    v.close_item(&item)
                        .map_err(|e| Fail::new(ErrorCode::NotFound, format!("{e:#}")))?;
                } else {
                    let u = st.unlocked.get(v.id()).ok_or_else(|| locked_fail(&v))?;
                    let status = v
                        .item_status(&u.key, &item)
                        .map_err(|e| Fail::new(ErrorCode::NotFound, format!("{e:#}")))?;
                    if status != vault::MetaCheck::Valid {
                        return Err(Fail::invalid(format!(
                            "{item} is not confirmed yet; accept it first (`agentpass verify`)"
                        )));
                    }
                    let now = v
                        .effective_access(&u.key, &item)
                        .map_err(|e| Fail::internal(format!("{e:#}")))?;
                    if !now.allows(access) {
                        return Err(Fail::new(
                            ErrorCode::Declined,
                            format!(
                                "agents may only {} {item}; widening it needs a passkey",
                                now.as_str()
                            ),
                        ));
                    }
                    v.reseal_item(&u.key, &item, access)
                        .map_err(|e| Fail::internal(format!("{e:#}")))?;
                }
                drop(st);
                v.save()?;
                let mut event = audit::Event::new("narrow");
                event.vault = Some(v.name());
                event.key = Some(item.clone());
                event.detail = Some(access.as_str().to_owned());
                self.audit(&event);
                log!(
                    "agents may {} {item} in vault {}",
                    access.as_str(),
                    v.name()
                );
                Ok((Response::Ok, None))
            }
            Request::Move {
                from_vault,
                from_key,
                to_vault,
                to_key,
                grant,
            } => {
                let from = load_vault(&from_vault)?;
                let to = load_vault(&to_vault)?;
                if from.path == to.path || from.id() == to.id() {
                    return Err(Fail::invalid(
                        "both are the same vault; use `agentpass mv` to rename within it",
                    ));
                }
                let (from_id, from_path, to_path) =
                    (from.id().to_owned(), from.path.clone(), to.path.clone());
                drop((from, to));
                self.reap();
                let granted = self.take_grant(
                    grant.as_deref(),
                    &from_id,
                    |a| matches!(a, ConfirmAction::Reveal { key } if *key == from_key),
                )?;
                let st = self.lock_state();
                // One lock per directory, always in the same order.
                let mut dirs = vec![from_path.clone(), to_path.clone()];
                dirs.sort_by(|a, b| a.parent().cmp(&b.parent()));
                dirs.dedup_by(|a, b| a.parent() == b.parent());
                let _guards = dirs
                    .iter()
                    .map(|d| vault::lock_for_update(d))
                    .collect::<Result<Vec<_>>>()?;
                let mut src = load_vault(&from_path)?;
                let mut dest = load_vault(&to_path)?;
                let src_key = &st
                    .unlocked
                    .get(src.id())
                    .ok_or_else(|| locked_fail(&src))?
                    .key;
                let dest_key = &st
                    .unlocked
                    .get(dest.id())
                    .ok_or_else(|| locked_fail(&dest))?
                    .key;
                let template = src.file.secrets.get(&from_key).cloned().ok_or_else(|| {
                    Fail::new(
                        ErrorCode::NotFound,
                        format!("no secret named {from_key:?} in vault {}", src.name()),
                    )
                })?;
                // An unconfirmed item arrives closed: its access is not signed.
                let access = if src
                    .item_status(src_key, &from_key)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?
                    == vault::MetaCheck::Valid
                {
                    src.effective_access(src_key, &from_key)
                        .map_err(|e| Fail::internal(format!("{e:#}")))?
                } else {
                    AgentAccess::None
                };
                if access != AgentAccess::Use && granted.is_none() {
                    return Err(Fail::new(
                        ErrorCode::Declined,
                        format!("agents may not read {from_key}; moving it needs a passkey"),
                    ));
                }
                let values = src
                    .open_values(src_key, &from_key)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?;
                dest.insert_item(dest_key, &to_key, &template, &values, access)
                    .map_err(|e| Fail::invalid(format!("{e:#}")))?;
                drop(st);
                // Destination first: a crash in between leaves a copy, never nothing.
                dest.save()?;
                src.file.secrets.remove(&from_key);
                src.save()?;
                let mut event = audit::Event::new("move");
                event.vault = Some(src.name());
                event.key = Some(from_key.clone());
                event.detail = Some(format!("to {}:{to_key}", dest.name()));
                self.audit(&event);
                log!(
                    "moved {from_key} from vault {} to {}:{to_key}",
                    src.name(),
                    dest.name()
                );
                Ok((Response::Ok, None))
            }
            Request::Mandates => {
                self.reap();
                let st = self.lock_state();
                let now = Instant::now();
                let mut mandates: Vec<_> = st
                    .grants
                    .iter()
                    .filter_map(|(id, g)| {
                        let ConfirmAction::Mandate {
                            key,
                            site,
                            max_amount,
                            purpose,
                            ..
                        } = &g.action
                        else {
                            return None;
                        };
                        Some(ipc::MandateInfo {
                            id: id.clone(),
                            vault: st
                                .unlocked
                                .get(&g.vault_id)
                                .map_or_else(|| g.vault_id.clone(), |u| u.name.clone()),
                            key: key.clone(),
                            site: site.clone(),
                            max_amount: max_amount.clone(),
                            purpose: purpose.clone(),
                            uses_left: g.uses_left,
                            expires_in_secs: g.expires.saturating_duration_since(now).as_secs(),
                        })
                    })
                    .collect();
                mandates.sort_by_key(|m| m.expires_in_secs);
                Ok((Response::Mandates { mandates }, None))
            }
            Request::Revoke { id } => {
                let mut st = self.lock_state();
                let Some(g) = st.grants.remove(&id) else {
                    return Err(Fail::new(
                        ErrorCode::NotFound,
                        format!("no confirmation {id:?} (expired, used or revoked)"),
                    ));
                };
                drop(st);
                let mut event = audit::Event::new("revoke");
                event.mandate = Some(id);
                if let ConfirmAction::Mandate { key, .. } = &g.action {
                    event.key = Some(key.clone());
                }
                self.audit(&event);
                Ok((Response::Ok, None))
            }
            Request::Verify { vault_path } => {
                let v = load_vault(&vault_path)?;
                self.reap();
                let st = self.lock_state();
                let u = st.unlocked.get(v.id()).ok_or_else(|| locked_fail(&v))?;
                let unverified = v
                    .unverified(&u.key)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?;
                Ok((
                    Response::Verified {
                        vault_signed: v.meta_state(&u.key) == vault::MetaCheck::Valid,
                        unverified,
                    },
                    None,
                ))
            }
            Request::BackupExport { vault_path, out } => {
                let v = load_vault(&vault_path)?;
                crate::backup::check_export_path(&out)
                    .map_err(|e| Fail::invalid(format!("{e:#}")))?;
                if v.file.recovery.is_empty() {
                    return Err(Fail::invalid(format!(
                        "vault {} has no paper key; add one with `agentpass recovery add` first",
                        v.name()
                    )));
                }
                self.reap();
                let st = self.lock_state();
                let u = st.unlocked.get(v.id()).ok_or_else(|| locked_fail(&v))?;
                // Only to paper keys signed into the vault key file: one
                // added by editing the file would get every value.
                require_verified(&v, &u.key)?;
                // Holds the state lock for the KDF of the KeePass file
                // (about a second); the key never leaves it.
                let items = crate::backup::write_emergency_export(&v, &u.key, &out)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?;
                drop(st);
                log!(
                    "wrote the emergency export of vault {} ({items} items)",
                    v.name()
                );
                Ok((Response::BackupExported { items }, None))
            }
            Request::Settle { vault_path } => {
                let path = load_vault(&vault_path)?.path;
                self.reap();
                let st = self.lock_state();
                let _guard = vault::lock_for_update(&path)?;
                let mut v = load_vault(&path)?;
                let Some(u) = st.unlocked.get(v.id()) else {
                    return Ok((Response::Ok, None));
                };
                if v.settle(&u.key)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?
                {
                    drop(st);
                    v.save()?;
                }
                Ok((Response::Ok, None))
            }
            Request::Confirm {
                vault_path,
                mut action,
            } => {
                let v = load_vault(&vault_path)?;
                if v.file.passkeys.is_empty() {
                    return Err(Fail::invalid("this vault has no passkeys"));
                }
                check_action(&v, &action)?;
                pin_sites(&v, &mut action);
                let kind = FlowKind::Confirm {
                    vault_id: v.id().to_owned(),
                    action,
                };
                self.start_flow(v.path, kind, "confirm")
            }
            Request::UnlockRecovery {
                vault_path,
                duration_secs,
                ..
            } => {
                let payload = payload.ok_or_else(|| Fail::invalid("the paper key is missing"))?;
                if !proto::UNLOCK_DURATIONS_SECS.contains(&duration_secs) {
                    return Err(Fail::invalid(
                                    "choose one of the offered durations (900, 3600, 28800, 86400, 172800 or 259200 seconds)",
                                ));
                }
                let identity = std::str::from_utf8(payload.as_slice())
                    .ok()
                    .and_then(|s| s.trim().parse::<age::x25519::Identity>().ok())
                    .ok_or_else(|| Fail::invalid("not a paper key (AGE-SECRET-KEY-1…)"))?;
                drop(payload);
                let path = load_vault(&vault_path)?.path;
                let mut st = self.lock_state();
                let _guard = vault::lock_for_update(&path)?;
                let mut v = load_vault(&path)?;
                let duration = Duration::from_secs(duration_secs);
                let key = match v.unlock_with_identity(&identity) {
                    Ok(key) => key,
                    Err(_) => {
                        // A paper key of the person's identity opens every
                        // vault the identity is a member of.
                        let expires = Instant::now() + duration;
                        let label = "paper key";
                        settle_identity(
                            &mut st,
                            self.known.as_deref(),
                            &identity,
                            KeyKind::Paper,
                            label,
                            None,
                            None,
                            expires,
                        );
                        let key = st
                            .identity
                            .as_ref()
                            .filter(|h| v.member(&h.recipient).is_some())
                            .and_then(|h| crypto::person_identity(&h.key).ok())
                            .and_then(|id| v.unlock_with_identity(&id).ok())
                            .ok_or_else(|| {
                                Fail::invalid("this paper key does not unlock the vault")
                            })?;
                        unlock_members(&mut st, self.known.as_deref());
                        key
                    }
                };
                match v.upgrade(&key, None) {
                    Ok(true) => {
                        v.save()?;
                        log!(
                            "upgraded vault {} to format version {}",
                            v.name(),
                            vault::VERSION
                        );
                    }
                    Ok(false) => {}
                    Err(e) => log!("upgrading vault {} failed: {e:#}", v.name()),
                }
                let name = v.name();
                st.unlocked.insert(
                    v.id().to_owned(),
                    Unlocked {
                        public: key.public_key(),
                        key,
                        path: v.path.clone(),
                        name: name.clone(),
                        unlocked_at: SystemTime::now(),
                        expires: Instant::now() + duration,
                    },
                );
                log!(
                    "unlocked vault {name} with a paper key for {}",
                    humantime::format_duration(duration)
                );
                backup_after_unlock(&v);
                Ok((Response::Ok, None))
            }
            Request::Lock { vault_path } => {
                let count = match vault_path {
                    None => self.lock_all("lock requested"),
                    Some(p) => {
                        let v = load_vault(&p)?;
                        let removed = self.lock_state().unlocked.remove(v.id());
                        if removed.is_some() {
                            log!("locked vault {} (lock requested)", v.name());
                        }
                        usize::from(removed.is_some())
                    }
                };
                Ok((Response::Locked { count }, None))
            }
            Request::IdentityAddKey { label, recipient } => {
                let dir = self
                    .known
                    .as_deref()
                    .ok_or_else(|| Fail::internal("no configuration directory"))?;
                let st = self.lock_state();
                let held = st.identity.as_ref().ok_or_else(|| {
                    Fail::new(
                        ErrorCode::Locked,
                        "your identity is locked; unlock a vault with your passkey first (`agentpass unlock`)",
                    )
                })?;
                let mut id = Identity::load_from(dir)?
                    .filter(|i| i.file.recipient == held.recipient)
                    .ok_or_else(|| Fail::invalid("the identity file changed; unlock again"))?;
                let label = sanitize_label(Some(label), "Paper key");
                id.add_key(
                    &held.key,
                    IdentityKey {
                        kind: KeyKind::Paper,
                        label: label.clone(),
                        recipient,
                        credential_id: None,
                        created: Some(now_rfc3339()),
                    },
                )
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
                id.save()?;
                log!("added paper key \"{label}\" to identity {}", id.file.name);
                Ok((Response::Ok, None))
            }
            Request::Shutdown => {
                self.lock_all("shutdown requested");
                self.shutdown.notify_one();
                Ok((Response::Ok, None))
            }
        }
    }

    /// Takes a single-use grant for `vault_id` whose action passes `fits`.
    /// `None` when no grant was given.
    fn take_grant(
        &self,
        grant: Option<&str>,
        vault_id: &str,
        fits: impl Fn(&ConfirmAction) -> bool,
    ) -> Result<Option<(PrivateKey, ConfirmAction)>, Fail> {
        let Some(id) = grant else {
            return Ok(None);
        };
        let mut st = self.lock_state();
        match st.grants.get(id) {
            Some(g) if g.vault_id == vault_id && fits(&g.action) => {}
            _ => {
                return Err(Fail::new(
                    ErrorCode::Declined,
                    "the confirmation does not cover this or has expired",
                ))
            }
        }
        Ok(st.grants.remove(id).map(|g| (g.key, g.action)))
    }

    // ---- web UI side -------------------------------------------------------

    pub fn flow_info(&self, token: &str) -> Result<proto::FlowInfo, Fail> {
        self.reap();
        let st = self.lock_state();
        let flow = st.flows.get(token).ok_or_else(|| {
            Fail::new(
                ErrorCode::NotFound,
                "this link has expired or was already used; ask for a new one",
            )
        })?;
        let challenge = crypto::b64url(&flow.challenge);
        let rp_id = proto::RP_ID.to_owned();
        Ok(match &flow.kind {
            FlowKind::Setup {
                name,
                label,
                user_id,
                prf_salt,
            } => {
                let vname = name.clone();
                proto::FlowInfo::Setup(proto::RegisterInfo {
                    vault: proto::VaultSummary {
                        name: vname.clone(),
                        path: flow.vault_path.display().to_string(),
                        vault_id: String::new(),
                        secret_count: 0,
                        secrets: vec![],
                    },
                    rp_id,
                    user_id: crypto::b64url(user_id),
                    user_name: format!("agentpass: {vname}"),
                    challenge,
                    prf_salt: crypto::b64url(prf_salt),
                    exclude_credentials: vec![],
                    suggested_label: label.clone(),
                })
            }
            FlowKind::Enroll {
                label,
                user_id,
                prf_salt,
                ..
            } => {
                let v = load_vault(&flow.vault_path)?;
                proto::FlowInfo::Enroll(proto::RegisterInfo {
                    vault: summary(&v),
                    rp_id,
                    user_id: crypto::b64url(user_id),
                    user_name: format!("agentpass: {}", v.name()),
                    challenge,
                    prf_salt: crypto::b64url(prf_salt),
                    exclude_credentials: v
                        .file
                        .passkeys
                        .iter()
                        .map(|p| p.credential_id.clone())
                        .collect(),
                    suggested_label: label.clone(),
                })
            }
            FlowKind::Unlock { suggest_secs, .. } => {
                let v = load_vault(&flow.vault_path)?;
                proto::FlowInfo::Unlock(proto::UnlockInfo {
                    vault: summary(&v),
                    rp_id,
                    challenge,
                    passkeys: v
                        .file
                        .passkeys
                        .iter()
                        .map(|p| proto::PasskeyDescriptor {
                            label: p.label.clone(),
                            credential_id: p.credential_id.clone(),
                            prf_salt: p.prf_salt.clone(),
                        })
                        .collect(),
                    suggested_duration_secs: *suggest_secs,
                })
            }
            FlowKind::Edit { key, .. } => {
                let v = load_vault(&flow.vault_path)?;
                proto::FlowInfo::Edit(proto::EditInfo {
                    vault: summary(&v),
                    rp_id,
                    challenge,
                    passkeys: passkey_descriptors(&v),
                    open: key.is_some(),
                })
            }
            FlowKind::Request {
                key,
                description,
                reason,
                ..
            } => {
                let v = load_vault(&flow.vault_path)?;
                proto::FlowInfo::Request(proto::RequestInfo {
                    vault: summary(&v),
                    key: key.clone(),
                    description: description.clone(),
                    reason: reason.clone(),
                })
            }
            FlowKind::Confirm { action, .. } => {
                let v = load_vault(&flow.vault_path)?;
                let (action, detail) = describe(&v, action);
                proto::FlowInfo::Confirm(proto::ConfirmInfo {
                    vault: summary(&v),
                    rp_id,
                    challenge,
                    passkeys: passkey_descriptors(&v),
                    action,
                    detail,
                })
            }
        })
    }

    /// Adds a vault file to the sources behind [`Daemon::known_vaults`].
    /// Unlocks `v` with the held identity if the vault lists it as a member
    /// (no passkey needed); the message says so.
    fn unlock_as_member(&self, v: &Vault) -> Option<String> {
        self.reap();
        let mut st = self.lock_state();
        let held = st.identity.as_ref()?;
        v.member(&held.recipient)?;
        let expires = held.expires;
        let key = crypto::person_identity(&held.key)
            .ok()
            .and_then(|with| v.unlock_with_identity(&with).ok())?;
        st.unlocked
            .insert(v.id().to_owned(), Unlocked::new(v, key, expires));
        Some(format!("unlocked vault {} with your identity", v.name()))
    }

    fn remember(&self, path: &Path) {
        let Some(dir) = &self.known else { return };
        let noted = crate::source::Registry::load_from(Some(dir.clone()))
            .and_then(|mut r| r.remember(path));
        if let Err(e) = noted {
            log!("could not note the vault {}: {e:#}", path.display());
        }
    }

    /// Vaults with passkeys the daemon has started a flow for: what the
    /// `/vault` page offers (names and paths only).
    pub fn known_vaults(&self) -> Vec<proto::KnownVault> {
        let Some(dir) = &self.known else {
            return vec![];
        };
        crate::source::Registry::load_from(Some(dir.clone()))
            .map(|r| r.sources().to_vec())
            .unwrap_or_default()
            .iter()
            .filter_map(|s| Some((s, s.load().ok()?)))
            .filter(|(_, v)| !v.file.passkeys.is_empty())
            .map(|(s, v)| {
                let summary = summary(&v);
                proto::KnownVault {
                    name: summary.name,
                    source: s.name.clone(),
                    kind: s.kind.as_str().to_owned(),
                    path: summary.path,
                    secret_count: summary.secret_count,
                    secrets: summary.secrets,
                }
            })
            .collect()
    }

    /// The canonical path of a known vault. Known paths are canonical (macOS:
    /// /var → /private/var); comparing the same form lets a page that sends
    /// the plain path still match.
    fn known_path(&self, path: &str) -> Result<PathBuf, Fail> {
        let canonical = vault::absolute(Path::new(path)).unwrap_or_else(|_| path.into());
        let shown = canonical.display().to_string();
        if !self.known_vaults().iter().any(|k| k.path == shown) {
            return Err(Fail::new(
                ErrorCode::NotFound,
                "unknown vault; open it once with `agentpass edit`",
            ));
        }
        Ok(canonical)
    }

    /// Adds a new item to a known vault, locked or not, without a session: the
    /// values are sealed to the vault's public key, and a taken name is
    /// refused, so this can neither read nor replace anything. An unlocked
    /// vault signs the item at once; a locked one does so at its next unlock
    /// (see [`Vault::settle_item`]).
    pub fn create_item(
        &self,
        path: &str,
        ops: Vec<proto::EditOp>,
    ) -> Result<proto::EditResult, Fail> {
        self.reap();
        self.touch();
        let path = self.known_path(path)?;
        let st = self.lock_state();
        let _guard = vault::lock_for_update(&path)?;
        let mut v = load_vault(&path)?;
        let name = edit::create(&mut v, ops)?;
        let closed = v.file.secrets[&name].agent_access() == vault::AgentAccess::None;
        let mut message = format!("Saved {name} to {}", v.name());
        match st.unlocked.get(v.id()) {
            Some(u) => v
                .accept_item(&u.key, &name)
                .map_err(|e| Fail::internal(format!("{e:#}")))?,
            None if closed => message.push_str(&format!(
                ". It is closed to agents; confirm it with `agentpass verify --accept {name}`"
            )),
            None => message.push_str(". Ready to use after the next unlock"),
        }
        drop(st);
        v.save()?;
        log!("{message}");
        let mut event = crate::audit::Event::new("create");
        event.vault = Some(v.name().to_owned());
        event.key = Some(name);
        self.audit(&event);
        Ok(proto::EditResult {
            message,
            vault: summary(&v),
        })
    }

    /// Starts an editor session for a known vault and returns its token; the
    /// page still needs the passkey before anything is shown.
    pub fn open_vault(&self, path: &str) -> Result<String, Fail> {
        self.touch();
        let v = load_vault(&self.known_path(path)?)?;
        let kind = FlowKind::Edit {
            vault_id: v.id().to_owned(),
            key: None,
            changes: 0,
        };
        let (resp, _) = self.start_flow(v.path, kind, "edit")?;
        match resp {
            Response::FlowStarted { url, .. } => url
                .split_once('#')
                .map(|(_, t)| t.to_owned())
                .ok_or_else(|| Fail::internal("flow URL without token")),
            _ => Err(Fail::internal("no flow started")),
        }
    }

    /// Decrypts one field for an open editor session. Every call needs its
    /// own passkey assertion: its PRF output must unlock the same vault key.
    /// (Like the other pages, the assertion signature itself is not checked;
    /// the PRF output is the proof.)
    pub fn reveal(
        &self,
        token: &str,
        req: proto::RevealRequest,
    ) -> Result<proto::RevealResult, Fail> {
        self.reap();
        self.touch();
        let prf = decode_prf(&req.prf_output)?;
        let mut st = self.lock_state();
        let flow = st.flows.get(token).ok_or_else(|| {
            Fail::new(
                ErrorCode::NotFound,
                "the session has ended; open the vault again",
            )
        })?;
        let FlowKind::Edit {
            vault_id,
            key: Some(session),
            ..
        } = &flow.kind
        else {
            return Err(Fail::invalid("confirm with your passkey first"));
        };
        let v = load_vault(&flow.vault_path)?;
        if v.id() != vault_id {
            return Err(Fail::internal("the vault file changed identity"));
        }
        if v.passkey(&req.credential_id).is_none() {
            return Err(Fail::invalid("this passkey is not enrolled in the vault"));
        }
        let fresh = v
            .unlock_with_passkey(&req.credential_id, &prf)
            .map_err(|_| Fail::invalid("the passkey did not confirm this (wrong passkey)"))?;
        if fresh.public_key() != session.public_key() {
            return Err(Fail::internal("the passkey unlocks a different vault key"));
        }
        let opened = v
            .open_field(&fresh, &req.key, &req.field)
            .map_err(|e| Fail::invalid(format!("{e:#}")))?;
        let (value, valid_secs) = if req.code {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(Fail::internal)?
                .as_secs();
            let (code, valid) = crate::totp::code_valid(opened.value.as_slice(), now)?;
            (code, Some(valid))
        } else {
            (
                String::from_utf8_lossy(opened.value.as_slice()).into_owned(),
                None,
            )
        };
        log!(
            "{} {}.{} of {} for the vault page",
            if req.code {
                "made a code from"
            } else {
                "showed"
            },
            req.key,
            req.field,
            v.name()
        );
        if let Some(f) = st.flows.get_mut(token) {
            f.created = Instant::now();
        }
        Ok(proto::RevealResult { value, valid_secs })
    }

    /// Applies editor changes atomically. Needs an editor session whose
    /// passkey check succeeded.
    pub fn apply_edit(
        &self,
        token: &str,
        ops: Vec<proto::EditOp>,
    ) -> Result<proto::EditResult, Fail> {
        self.reap();
        self.touch();
        let mut st = self.lock_state();
        let flow = st.flows.get_mut(token).ok_or_else(|| {
            Fail::new(
                ErrorCode::NotFound,
                "the editor session has ended; run `agentpass edit` again",
            )
        })?;
        let FlowKind::Edit {
            vault_id,
            key: Some(key),
            changes,
        } = &mut flow.kind
        else {
            return Err(Fail::invalid("confirm with your passkey first"));
        };
        let _guard = vault::lock_for_update(&flow.vault_path)?;
        let mut v = load_vault(&flow.vault_path)?;
        if v.id() != vault_id {
            return Err(Fail::internal("the vault file changed identity"));
        }
        let n = edit::apply(&mut v, key, ops)?;
        v.save()?;
        *changes += n;
        // Editing keeps the session alive.
        flow.created = Instant::now();
        let message = format!(
            "Saved {n} change{} to {}",
            if n == 1 { "" } else { "s" },
            v.name()
        );
        log!("{message}");
        Ok(proto::EditResult {
            message,
            vault: summary(&v),
        })
    }

    pub fn complete_flow(
        &self,
        token: &str,
        completion: proto::FlowCompletion,
    ) -> Result<String, Fail> {
        self.reap();
        self.touch();
        let mut st = self.lock_state();
        let flow = st.flows.get_mut(token).ok_or_else(|| {
            Fail::new(
                ErrorCode::NotFound,
                "this link has expired or was already used; ask for a new one",
            )
        })?;
        flow.attempts += 1;
        let attempts = flow.attempts;
        let result: Result<Step, Fail> = match completion {
            proto::FlowCompletion::Registered {
                credential_id,
                prf_output,
                label,
            } => {
                let prf = decode_prf(&prf_output)?;
                validate_credential_id(&credential_id)?;
                complete_registration(&mut st, token, &credential_id, &prf, label)
                    .map(|m| Step::Finished(m, None))
            }
            proto::FlowCompletion::Unlocked {
                credential_id,
                prf_output,
                duration_secs,
            } => {
                let prf = decode_prf(&prf_output)?;
                complete_unlock(
                    &mut st,
                    self.known.as_deref(),
                    token,
                    &credential_id,
                    &prf,
                    duration_secs,
                )
                .map(|m| Step::Finished(m, None))
            }
            proto::FlowCompletion::EditAuth {
                credential_id,
                prf_output,
            } => {
                let prf = decode_prf(&prf_output)?;
                edit_auth(&mut st, token, &credential_id, &prf)
            }
            proto::FlowCompletion::Confirmed {
                credential_id,
                prf_output,
            } => {
                let prf = decode_prf(&prf_output)?;
                confirm(&mut st, token, &credential_id, &prf)
            }
            proto::FlowCompletion::EditClosed => match &st.flows[token].kind {
                FlowKind::Edit { changes, .. } => Ok(Step::Finished(
                    format!(
                        "Editor closed ({changes} change{} saved)",
                        if *changes == 1 { "" } else { "s" }
                    ),
                    Some(changes.to_string()),
                )),
                _ => Err(Fail::invalid("this link is not an editor")),
            },
            proto::FlowCompletion::Provided {
                key,
                description,
                mut value,
                replace,
            } => {
                let r = provide_secret(&st, token, &key, description, &value, replace);
                zeroize::Zeroize::zeroize(&mut value);
                r
            }
            proto::FlowCompletion::Declined => match &st.flows[token].kind {
                FlowKind::Request { key, .. } => Err(Fail::new(
                    ErrorCode::Declined,
                    format!("the user declined to provide {key}"),
                )),
                FlowKind::Confirm { .. } => Err(Fail::new(
                    ErrorCode::Declined,
                    "the user declined the request",
                )),
                _ => Err(Fail::invalid("nothing to decline")),
            },
        };
        let flow_id = st.flows.get(token).map(|f| f.id.clone());
        match result {
            Ok(Step::Finished(message, detail)) => {
                if let Some(f) = st.flows.remove(token) {
                    // Other unlock links for this vault are answered too, so
                    // an agent waiting on any of them continues.
                    if let FlowKind::Unlock { vault_id, .. } = &f.kind {
                        let siblings: Vec<String> = st
                            .flows
                            .iter()
                            .filter(|(_, o)| {
                                matches!(&o.kind, FlowKind::Unlock { vault_id: v, .. } if v == vault_id)
                            })
                            .map(|(t, _)| t.clone())
                            .collect();
                        for t in siblings {
                            if let Some(o) = st.flows.remove(&t) {
                                st.results.insert(
                                    o.id,
                                    (
                                        FlowState::Done {
                                            message: message.clone(),
                                            detail: None,
                                        },
                                        Instant::now(),
                                    ),
                                );
                            }
                        }
                    }
                    st.results.insert(
                        f.id,
                        (
                            FlowState::Done {
                                message: message.clone(),
                                detail,
                            },
                            Instant::now(),
                        ),
                    );
                }
                log!("{message}");
                Ok(message)
            }
            Ok(Step::Continue(message)) => {
                if let Some(f) = st.flows.get_mut(token) {
                    f.attempts = 0;
                    f.created = Instant::now();
                }
                log!("{message}");
                Ok(message)
            }
            Err(e) => {
                let terminal = attempts >= FLOW_MAX_ATTEMPTS
                    || matches!(e.code, ErrorCode::Internal | ErrorCode::Declined);
                if terminal {
                    st.flows.remove(token);
                    if let Some(id) = flow_id {
                        st.results.insert(
                            id,
                            (
                                FlowState::Failed {
                                    message: e.message.clone(),
                                },
                                Instant::now(),
                            ),
                        );
                    }
                    log!("flow failed: {}", e.message);
                } else {
                    log!("flow attempt {attempts} rejected: {}", e.message);
                }
                Err(e)
            }
        }
    }
}

fn passkey_descriptors(v: &Vault) -> Vec<proto::PasskeyDescriptor> {
    v.file
        .passkeys
        .iter()
        .map(|p| proto::PasskeyDescriptor {
            label: p.label.clone(),
            credential_id: p.credential_id.clone(),
            prf_salt: p.prf_salt.clone(),
        })
        .collect()
}

/// Checks a passkey for an editor session and keeps the vault key in the
/// session (not in the unlocked set: agents gain nothing). A session that is
/// already open accepts it again: a page loaded before may still ask.
fn edit_auth(st: &mut State, token: &str, credential_id: &str, prf: &[u8]) -> Result<Step, Fail> {
    let flow = &st.flows[token];
    let FlowKind::Edit { vault_id, .. } = &flow.kind else {
        return Err(Fail::invalid("this link is not an editor"));
    };
    let v = load_vault(&flow.vault_path)?;
    if v.id() != vault_id {
        return Err(Fail::internal("the vault file changed identity"));
    }
    let label = v
        .passkey(credential_id)
        .ok_or_else(|| Fail::invalid("this passkey is not enrolled in the vault"))?
        .label
        .clone();
    let unwrapped = v.unlock_with_passkey(credential_id, prf).map_err(|_| {
        Fail::invalid("the passkey did not unlock this vault (wrong passkey or PRF output)")
    })?;
    upgrade_on_unlock(&v.path, vault_id, &unwrapped, credential_id, prf, None);
    if let Some(Flow {
        kind: FlowKind::Edit { key, .. },
        ..
    }) = st.flows.get_mut(token)
    {
        *key = Some(unwrapped);
    }
    Ok(Step::Continue(format!(
        "Editor opened for vault {} with \"{label}\"",
        v.name()
    )))
}

/// What a person is asked to confirm, written by the daemon (an agent's
/// wording never reaches the page).
fn describe(v: &Vault, action: &ConfirmAction) -> (String, Option<String>) {
    let name = v.name();
    match action {
        ConfirmAction::Reveal { key } => (
            format!("Show {key} from vault {name}"),
            Some(format!(
                "{key} is closed to agents. For five minutes the program that asked can read it."
            )),
        ),
        ConfirmAction::Export => (
            format!("Export every secret of vault {name}"),
            Some(
                "For five minutes the program that asked can read every item, including those \
                 closed to agents."
                    .into(),
            ),
        ),
        ConfirmAction::OpenItem { key, access } => match access.unwrap_or(AgentAccess::Use) {
            AgentAccess::Use => (
                format!("Let agents use {key} in vault {name}"),
                Some(
                    "Agents can then read it whenever the vault is unlocked, until someone closes it again."
                        .into(),
                ),
            ),
            AgentAccess::Fill => (
                format!("Let agents fill {key} into its site, vault {name}"),
                Some(format!(
                    "The browser can then fill it into {} whenever the vault is unlocked; agents never see it.",
                    v.file
                        .secrets
                        .get(key)
                        .and_then(|i| i.url.as_deref())
                        .unwrap_or("the site of its URL")
                )),
            ),
            AgentAccess::None => (format!("Close {key} in vault {name} to agents"), None),
        },
        ConfirmAction::Mandate {
            key,
            site,
            max_amount,
            uses,
            valid_secs,
            purpose,
        } => (
            format!("Let agents pay with {key} on {site}"),
            Some(format!(
                "{}{} {} for {}. Only on {site}; agents never see the card number, the browser fills it.{}",
                match max_amount {
                    Some(m) => format!("Up to {m}, "),
                    None => "No amount limit, ".into(),
                },
                if *uses == 1 { "one payment".to_owned() } else { format!("{uses} payments") },
                "allowed",
                humantime::format_duration(Duration::from_secs(*valid_secs).min(MANDATE_MAX)),
                purpose
                    .as_deref()
                    .map(|p| format!(" Purpose: {p}."))
                    .unwrap_or_default()
            )),
        ),
        ConfirmAction::VaultInfo { scope, owners } => (
            format!("Change who vault {name} belongs to"),
            Some(format!(
                "Scope: {}. Owners: {}.",
                scope.map_or("unchanged", |s| s.as_str()),
                if owners.is_empty() {
                    "unchanged".to_owned()
                } else {
                    owners.join(", ")
                }
            )),
        ),
        ConfirmAction::AddRecovery { label, recipient } => (
            format!("Add paper key \"{label}\" to vault {name}"),
            Some(format!(
                "Whoever holds the key for {recipient} can open every secret in this vault."
            )),
        ),
        ConfirmAction::RemoveKey { passkey, recovery } => (
            match (passkey, recovery) {
                (Some(p), _) => format!("Remove passkey \"{p}\" from vault {name}"),
                (_, Some(r)) => format!("Remove paper key \"{r}\" from vault {name}"),
                _ => format!("Remove a key from vault {name}"),
            },
            Some("Every secret is re-encrypted to a new vault key.".into()),
        ),
        ConfirmAction::AddMember {
            name: member,
            recipient,
        } => (
            format!("Add {member} as a member of vault {name}"),
            Some(format!(
                "The identity {recipient} can then open every secret in this vault, \
                 with any passkey or paper key of that identity."
            )),
        ),
        ConfirmAction::RemoveMember { member } => (
            format!("Remove member {member} from vault {name}"),
            Some("Every secret is re-encrypted to a new vault key.".into()),
        ),
        ConfirmAction::Enroll { owner } => (
            match owner {
                Some(o) => format!("Add a passkey for {o} to vault {name}"),
                None => format!("Add another passkey to vault {name}"),
            },
            Some("The next page registers it; it opens the vault like your own.".into()),
        ),
        ConfirmAction::AcceptVault => (
            format!("Accept who can open vault {name}"),
            Some(describe_vault(v)),
        ),
        ConfirmAction::AcceptItems { keys } => (
            if keys.is_empty() {
                format!("Accept the unverified items of vault {name}")
            } else {
                format!("Accept {} item(s) of vault {name}", keys.len())
            },
            Some(describe_items(v, keys)),
        ),
        ConfirmAction::SetAccess { items, access } => {
            let what = match items.as_slice() {
                [one] => one.key.clone(),
                many => format!("{} items", many.len()),
            };
            let (title, meaning) = match access {
                AgentAccess::Use => (
                    format!("Let agents use {what} in vault {name}"),
                    "Agents can then read these whenever the vault is unlocked:",
                ),
                AgentAccess::Fill => (
                    format!("Let agents fill {what} into their sites, vault {name}"),
                    "The browser can then fill each into its own site whenever the vault is \
                     unlocked; agents never see the values:",
                ),
                AgentAccess::None => (
                    format!("Close {what} in vault {name} to agents"),
                    "Agents can then neither read nor fill these:",
                ),
            };
            (title, Some(format!("{meaning}\n{}", describe_changes(v, items))))
        }
    }
}

/// One line per item, all of them: what is not listed is not confirmed.
fn describe_changes(v: &Vault, items: &[ipc::AccessChange]) -> String {
    let mut out = Vec::new();
    for change in items {
        let item = v.file.secrets.get(&change.key);
        let old = item.and_then(|i| i.url.as_deref());
        let url = change.url.as_deref().or(old);
        let mut line = format!("{}: {}", change.key, url.unwrap_or("no site"));
        if let Some(u) = item.and_then(|i| i.username.as_deref()) {
            line.push_str(&format!(", {u}"));
        }
        if url != old {
            line.push_str(&match old {
                Some(old) => format!(" (new site, was {old})"),
                None => " (new site)".to_owned(),
            });
        }
        if crate::site::is_finance(url.unwrap_or_default(), &change.key) {
            line.push_str(" (bank or payment)");
        }
        out.push(line);
    }
    out.join("\n")
}

/// Fixes the site each item is confirmed for, so that one changed in the file
/// while the page is open is not what gets signed.
fn pin_sites(v: &Vault, action: &mut ConfirmAction) {
    if let ConfirmAction::SetAccess { items, .. } = action {
        for change in items {
            if change.url.is_none() {
                change.url = v.file.secrets.get(&change.key).and_then(|i| i.url.clone());
            }
        }
    }
}

/// Everything the vault key file will vouch for after `AcceptVault`.
fn describe_vault(v: &Vault) -> String {
    let f = &v.file;
    let mut out = format!(
        "Scope: {}. Owners: {}.",
        f.scope.map_or("not set", |s| s.as_str()),
        if f.owners.is_empty() {
            "none".to_owned()
        } else {
            f.owners.join(", ")
        }
    );
    for p in &f.passkeys {
        out.push_str(&format!(
            " Passkey \"{}\" ({}…){}.",
            p.label,
            p.credential_id.chars().take(8).collect::<String>(),
            p.owner
                .as_deref()
                .map(|o| format!(" of {o}"))
                .unwrap_or_default()
        ));
    }
    for r in &f.recovery {
        out.push_str(&format!(
            " Paper key \"{}\" ({}…).",
            r.label,
            r.recipient.chars().take(16).collect::<String>()
        ));
    }
    for m in &f.members {
        out.push_str(&format!(
            " Member {} ({}…).",
            m.name,
            m.recipient.chars().take(16).collect::<String>()
        ));
    }
    out.push_str(" Each of these can open every secret in the vault.");
    out
}

/// The metadata `AcceptItems` signs; values are never shown.
fn describe_items(v: &Vault, keys: &[String]) -> String {
    if keys.is_empty() {
        return "Every item whose type, URL, user name or agent access is not signed yet is accepted \
                as it is now; those declared for agents can then be used by them. \
                `agentpass verify` lists them."
            .to_owned();
    }
    let mut parts = Vec::new();
    for k in keys.iter().take(20) {
        let Some(item) = v.file.secrets.get(k) else {
            continue;
        };
        let mut s = format!("{k} ({}", item.kind.as_str());
        if let Some(u) = &item.url {
            s.push_str(&format!(", {u}"));
        }
        if let Some(u) = &item.username {
            s.push_str(&format!(", {u}"));
        }
        match item.agent_access() {
            AgentAccess::Use => s.push_str(", agents can use it"),
            AgentAccess::Fill => s.push_str(", agents can fill it into its site"),
            AgentAccess::None => {}
        }
        s.push(')');
        parts.push(s);
    }
    let mut out = parts.join("; ");
    if keys.len() > 20 {
        out.push_str(&format!("; and {} more", keys.len() - 20));
    }
    out
}

/// Rejects an action that cannot succeed before a person is asked.
fn check_action(v: &Vault, action: &ConfirmAction) -> Result<(), Fail> {
    match action {
        ConfirmAction::Mandate {
            key,
            site,
            max_amount,
            uses,
            valid_secs,
            purpose,
        } => {
            let item = v.file.secrets.get(key).ok_or_else(|| {
                Fail::new(
                    ErrorCode::NotFound,
                    format!("no secret named {key:?} in {}", v.path.display()),
                )
            })?;
            if item.kind != vault::ItemType::Card {
                return Err(Fail::invalid(format!(
                    "{key} is not a card; mandates are for paying with cards"
                )));
            }
            if crate::site::origin(site).is_none() || site.chars().any(char::is_control) {
                return Err(Fail::invalid(format!(
                    "{site:?} is not a site (shop.example)"
                )));
            }
            if !(1..=MANDATE_MAX_USES).contains(uses) {
                return Err(Fail::invalid(format!("uses: 1 to {MANDATE_MAX_USES}")));
            }
            if *valid_secs == 0 {
                return Err(Fail::invalid("a mandate needs a validity"));
            }
            let printable = |t: &Option<String>| {
                t.as_deref()
                    .is_none_or(|t| t.len() <= 200 && !t.chars().any(char::is_control))
            };
            if !printable(max_amount) || !printable(purpose) {
                return Err(Fail::invalid(
                    "amount and purpose: at most 200 printable characters",
                ));
            }
        }
        ConfirmAction::Reveal { key } | ConfirmAction::OpenItem { key, .. } => {
            if !v.file.secrets.contains_key(key) {
                return Err(Fail::new(
                    ErrorCode::NotFound,
                    format!("no secret named {key:?} in {}", v.path.display()),
                ));
            }
        }
        ConfirmAction::VaultInfo { owners, .. } => {
            if owners
                .iter()
                .any(|o| o.is_empty() || o.len() > 64 || o.chars().any(char::is_control))
            {
                return Err(Fail::invalid(
                    "owners: at most 64 printable characters each",
                ));
            }
        }
        ConfirmAction::AddRecovery { recipient, .. } => {
            crypto::parse_recipient(recipient)
                .map_err(|_| Fail::invalid("not an age X25519 recipient (age1…)"))?;
            if v.recipients().contains(recipient) {
                return Err(Fail::invalid(
                    "this key is already a recipient of the vault",
                ));
            }
        }
        ConfirmAction::RemoveKey { passkey, recovery } => {
            find_key(v, passkey.as_deref(), recovery.as_deref())?;
        }
        ConfirmAction::AddMember { name, recipient } => {
            v.check_member(name, recipient)
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
        }
        ConfirmAction::RemoveMember { member } => {
            v.find_member(member)
                .map_err(|e| Fail::new(ErrorCode::NotFound, format!("{e:#}")))?;
        }
        ConfirmAction::Enroll { owner } => {
            if let Some(o) = owner {
                if !vault::valid_owner(o) {
                    return Err(Fail::invalid("owner: at most 64 printable characters"));
                }
                if !v.file.owners.contains(o) {
                    return Err(Fail::invalid(format!(
                        "{o} is not an owner of vault {}; add them with `agentpass name --owner` first",
                        v.name()
                    )));
                }
            }
        }
        ConfirmAction::AcceptItems { keys } => {
            for k in keys {
                if !v.file.secrets.contains_key(k) {
                    return Err(Fail::new(
                        ErrorCode::NotFound,
                        format!("no secret named {k:?} in {}", v.path.display()),
                    ));
                }
            }
        }
        ConfirmAction::SetAccess { items, access } => {
            if !(1..=SET_ACCESS_MAX).contains(&items.len()) {
                return Err(Fail::invalid(format!(
                    "name 1 to {SET_ACCESS_MAX} items at once"
                )));
            }
            for (i, change) in items.iter().enumerate() {
                let key = &change.key;
                let item = v.file.secrets.get(key).ok_or_else(|| {
                    Fail::new(
                        ErrorCode::NotFound,
                        format!("no secret named {key:?} in {}", v.path.display()),
                    )
                })?;
                if items[..i].iter().any(|c| c.key == *key) {
                    return Err(Fail::invalid(format!("{key} is listed twice")));
                }
                if let Some(url) = &change.url {
                    if url.chars().count() > 2048
                        || url.chars().any(char::is_control)
                        || crate::site::origin(url).is_none()
                    {
                        return Err(Fail::invalid(format!(
                            "{key}: {url:?} is not a site (https://example.com)"
                        )));
                    }
                } else if *access == AgentAccess::Fill && item.url.is_none() {
                    return Err(Fail::invalid(format!(
                        "{key} has no URL, so there is no site to fill it into"
                    )));
                }
            }
        }
        ConfirmAction::Export | ConfirmAction::AcceptVault => {}
    }
    Ok(())
}

/// Index of the passkey (`Ok((Some(i), None))`) or paper key to remove.
fn find_key(
    v: &Vault,
    passkey: Option<&str>,
    recovery: Option<&str>,
) -> Result<(Option<usize>, Option<usize>), Fail> {
    match (passkey, recovery) {
        (Some(q), None) => {
            let i = find_one(
                v.file.passkeys.iter().map(|p| (&p.label, &p.credential_id)),
                q,
                "passkey",
            )?;
            if v.file.passkeys.len() == 1 {
                return Err(Fail::invalid(
                    "this is the vault's only passkey; enroll another one before removing it",
                ));
            }
            Ok((Some(i), None))
        }
        (None, Some(q)) => {
            let i = find_one(
                v.file.recovery.iter().map(|r| (&r.label, &r.recipient)),
                q,
                "paper key",
            )?;
            Ok((None, Some(i)))
        }
        _ => Err(Fail::invalid("name exactly one passkey or paper key")),
    }
}

/// Checks the passkey of a confirmation and carries out its action: vault
/// changes right away, reads and enrolls as a grant for the flow id.
fn confirm(st: &mut State, token: &str, credential_id: &str, prf: &[u8]) -> Result<Step, Fail> {
    let flow = &st.flows[token];
    let FlowKind::Confirm { vault_id, action } = &flow.kind else {
        return Err(Fail::invalid("this link does not ask for a confirmation"));
    };
    let (vault_id, action, flow_id) = (vault_id.clone(), action.clone(), flow.id.clone());
    let path = flow.vault_path.clone();
    let _guard = vault::lock_for_update(&path)?;
    let mut v = load_vault(&path)?;
    if v.id() != vault_id {
        return Err(Fail::internal("the vault file changed identity"));
    }
    let label = v
        .passkey(credential_id)
        .ok_or_else(|| Fail::invalid("this passkey is not enrolled in the vault"))?
        .label
        .clone();
    let key = v.unlock_with_passkey(credential_id, prf).map_err(|_| {
        Fail::invalid("the passkey did not unlock this vault (wrong passkey or PRF output)")
    })?;
    let name = v.name();
    let message = match &action {
        ConfirmAction::Reveal { .. } | ConfirmAction::Export | ConfirmAction::Enroll { .. } => {
            if matches!(action, ConfirmAction::Enroll { .. }) {
                require_verified(&v, &key)?;
            }
            st.grants.insert(
                flow_id,
                Grant {
                    vault_id,
                    action: action.clone(),
                    key,
                    expires: Instant::now() + GRANT_TTL,
                    uses_left: 0,
                },
            );
            format!("Confirmed with \"{label}\"")
        }
        ConfirmAction::Mandate {
            key: item,
            site,
            uses,
            valid_secs,
            ..
        } => {
            check_action(&v, &action)?;
            let valid = Duration::from_secs(*valid_secs).min(MANDATE_MAX);
            let message = format!(
                "Agents may pay with {item} on {site} ({uses} time(s), for {}; confirmed with \"{label}\")",
                humantime::format_duration(valid)
            );
            st.grants.insert(
                flow_id,
                Grant {
                    vault_id,
                    action: action.clone(),
                    key,
                    expires: Instant::now() + valid,
                    uses_left: *uses,
                },
            );
            message
        }
        ConfirmAction::OpenItem { key: item, access } => {
            let access = access.unwrap_or(AgentAccess::Use);
            v.reseal_item(&key, item, access)
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.save()?;
            match access {
                AgentAccess::Use => {
                    format!("Agents can use {item} in vault {name} (confirmed with \"{label}\")")
                }
                AgentAccess::Fill => format!(
                    "Agents can fill {item} into its site, vault {name} (confirmed with \"{label}\")"
                ),
                AgentAccess::None => format!("Closed {item} in vault {name} to agents"),
            }
        }
        ConfirmAction::SetAccess { items, access } => {
            check_action(&v, &action)?;
            for change in items {
                let invalid = |e: anyhow::Error| Fail::invalid(format!("{}: {e:#}", change.key));
                if change.url.is_some() {
                    let site = vault::ItemMeta {
                        url: change.url.clone(),
                        ..Default::default()
                    };
                    v.set_meta(&change.key, site).map_err(invalid)?;
                }
                v.reseal_item(&key, &change.key, *access).map_err(invalid)?;
            }
            v.save()?;
            let n = items.len();
            match access {
                AgentAccess::Use => {
                    format!("Agents can use {n} item(s) in vault {name} (confirmed with \"{label}\")")
                }
                AgentAccess::Fill => format!(
                    "Agents can fill {n} item(s) into their sites, vault {name} (confirmed with \"{label}\")"
                ),
                AgentAccess::None => format!("Closed {n} item(s) in vault {name} to agents"),
            }
        }
        ConfirmAction::VaultInfo { scope, owners } => {
            require_verified(&v, &key)?;
            if let Some(s) = scope {
                v.file.scope = Some(*s);
            }
            if !owners.is_empty() {
                v.file.owners = owners.clone();
            }
            v.check_owners()
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.reseal_vault_key(&key)?;
            v.save()?;
            format!("Updated who vault {name} belongs to")
        }
        ConfirmAction::AcceptVault => {
            v.check_owners()
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.settle(&key)
                .map_err(|e| Fail::internal(format!("{e:#}")))?;
            v.reseal_vault_key(&key)?;
            v.save()?;
            format!("Accepted who can open vault {name} (confirmed with \"{label}\")")
        }
        ConfirmAction::AcceptItems { keys } => {
            let keys = if keys.is_empty() {
                v.unverified(&key)
                    .map_err(|e| Fail::internal(format!("{e:#}")))?
            } else {
                keys.clone()
            };
            for item in &keys {
                v.accept_item(&key, item)
                    .map_err(|e| Fail::invalid(format!("{item}: {e:#}")))?;
            }
            v.save()?;
            format!(
                "Accepted {} item(s) in vault {name} (confirmed with \"{label}\")",
                keys.len()
            )
        }
        ConfirmAction::AddRecovery {
            label: l,
            recipient,
        } => {
            check_action(&v, &action)?;
            require_verified(&v, &key)?;
            let l = sanitize_label(
                Some(l.clone()),
                &format!("Paper key {}", v.file.recovery.len() + 1),
            );
            v.file.recovery.push(RecoveryEntry {
                label: l.clone(),
                recipient: recipient.clone(),
                created: Some(now_rfc3339()),
            });
            v.reseal_vault_key(&key)?;
            v.save()?;
            format!("Added paper key \"{l}\" to vault {name}")
        }
        ConfirmAction::RemoveKey { passkey, recovery } => {
            require_verified(&v, &key)?;
            let removed = match find_key(&v, passkey.as_deref(), recovery.as_deref())? {
                (Some(i), _) => format!("passkey \"{}\"", v.file.passkeys.remove(i).label),
                (_, Some(i)) => format!("paper key \"{}\"", v.file.recovery.remove(i).label),
                _ => unreachable!("find_key names one key"),
            };
            // A removed key may have copied the vault key while it was
            // enrolled, so every value moves to a new key pair.
            let new = v
                .rotate(&key)
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.save()?;
            if let Some(u) = st.unlocked.get_mut(&vault_id) {
                u.public = new.public_key();
                u.key = new;
            }
            format!("Removed {removed} from vault {name} and rotated its key")
        }
        ConfirmAction::AddMember {
            name: member,
            recipient,
        } => {
            require_verified(&v, &key)?;
            v.add_member(&key, member, recipient, Some(now_rfc3339()))
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.save()?;
            format!("Added {member} as a member of vault {name}")
        }
        ConfirmAction::RemoveMember { member } => {
            require_verified(&v, &key)?;
            let i = v
                .find_member(member)
                .map_err(|e| Fail::new(ErrorCode::NotFound, format!("{e:#}")))?;
            let removed = v.file.members.remove(i).name;
            let new = v
                .rotate(&key)
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.save()?;
            if let Some(u) = st.unlocked.get_mut(&vault_id) {
                u.public = new.public_key();
                u.key = new;
            }
            format!("Removed member {removed} from vault {name} and rotated its key")
        }
    };
    Ok(Step::Finished(message, None))
}

/// Refuses to re-encrypt the vault key while the keys and owners in the
/// file are not the ones signed into it: a recipient added by editing the
/// file would otherwise get the vault key with the next change.
fn require_verified(v: &Vault, key: &PrivateKey) -> Result<(), Fail> {
    match v.meta_state(key) {
        vault::MetaCheck::Valid => Ok(()),
        vault::MetaCheck::Missing => Err(Fail::invalid(format!(
            "vault {} has not been accepted with signed metadata yet; run `agentpass verify --accept` first",
            v.name()
        ))),
        vault::MetaCheck::Invalid => Err(Fail::invalid(format!(
            "the keys, scope or owners of vault {} were changed outside agentpass; \
             check them with `agentpass verify` and accept them with `agentpass verify --accept`",
            v.name()
        ))),
    }
}

fn confirm_fail(what: &str) -> Fail {
    Fail::new(
        ErrorCode::Declined,
        format!("{what} needs a person's confirmation with a passkey; the agentpass command for it asks in the browser"),
    )
}

fn provide_secret(
    st: &State,
    token: &str,
    key: &str,
    description: Option<String>,
    value: &str,
    replace: bool,
) -> Result<Step, Fail> {
    let flow = &st.flows[token];
    let FlowKind::Request { vault_id, .. } = &flow.kind else {
        return Err(Fail::invalid("this link does not request a secret"));
    };
    vault::validate_key_name(key).map_err(|e| Fail::invalid(e.to_string()))?;
    if value.is_empty() {
        return Err(Fail::invalid("the value is empty"));
    }
    let _guard = vault::lock_for_update(&flow.vault_path)?;
    let mut v = load_vault(&flow.vault_path)?;
    if v.id() != vault_id {
        return Err(Fail::internal("the vault file changed identity"));
    }
    let existed = v.file.secrets.contains_key(key);
    if existed && !replace {
        return Err(Fail::invalid(format!(
            "{key} already exists; tick \"replace\" to overwrite it"
        )));
    }
    v.set_secret(key, value.as_bytes(), Some(description.unwrap_or_default()))?;
    if let Some(u) = st.unlocked.get(vault_id) {
        v.settle(&u.key)
            .map_err(|e| Fail::internal(format!("{e:#}")))?;
    }
    v.save()?;
    Ok(Step::Finished(
        format!(
            "{} {key} in vault {}",
            if existed { "Replaced" } else { "Stored" },
            v.name()
        ),
        Some(key.to_owned()),
    ))
}

/// Hex, not base64url: a flow ID starting with `-` would read as an option
/// in `agentpass wait <ID>`.
fn token_short() -> Result<String, Fail> {
    Ok(crypto::random_bytes::<12>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn locked_fail(v: &Vault) -> Fail {
    Fail::new(
        ErrorCode::Locked,
        format!(
            "vault {} is locked; run `agentpass unlock` and ask the user to open the link",
            v.name()
        ),
    )
}

fn load_vault(path: &Path) -> Result<Vault, Fail> {
    Vault::load(path).map_err(|e| Fail::new(ErrorCode::NotFound, format!("{e:#}")))
}

fn summary(v: &Vault) -> proto::VaultSummary {
    proto::VaultSummary {
        name: v.name(),
        path: v.path.display().to_string(),
        vault_id: v.id().to_owned(),
        secret_count: v.file.secrets.len(),
        secrets: v
            .file
            .secrets
            .iter()
            .map(|(key, s)| proto::SecretSummary {
                key: key.clone(),
                description: s.description.clone(),
                kind: Some(s.kind.as_str().to_owned()),
                url: s.url.clone(),
                username: s.username.clone(),
                labels: s.labels.clone(),
                fields: s.fields.keys().cloned().collect(),
                agents: Some(s.agent_access().as_str().to_owned()),
            })
            .collect(),
    }
}

fn decode_prf(b64: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
    let prf = Zeroizing::new(
        crypto::from_b64url(b64).ok_or_else(|| Fail::invalid("malformed PRF output"))?,
    );
    if prf.len() != PRF_LEN {
        return Err(Fail::invalid("PRF output must be 32 bytes"));
    }
    Ok(prf)
}

fn validate_credential_id(id: &str) -> Result<(), Fail> {
    match crypto::from_b64url(id) {
        Some(raw) if !raw.is_empty() && raw.len() <= 1023 => Ok(()),
        _ => Err(Fail::invalid("malformed credential id")),
    }
}

fn now_rfc3339() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

fn complete_registration(
    st: &mut State,
    token: &str,
    credential_id: &str,
    prf: &[u8],
    label: String,
) -> Result<String, Fail> {
    let flow = &st.flows[token];
    let recipient = crypto::passkey_identity(prf, credential_id)?
        .to_public()
        .to_string();
    match &flow.kind {
        FlowKind::Setup {
            name,
            label: default_label,
            prf_salt,
            ..
        } => {
            if flow.vault_path.exists() {
                return Err(Fail::internal(format!(
                    "{} was created by someone else in the meantime",
                    flow.vault_path.display()
                )));
            }
            let key = PrivateKey::generate()?;
            let label = sanitize_label(Some(label), default_label);
            let mut v = Vault {
                path: flow.vault_path.clone(),
                file: VaultFile::new(ulid::Ulid::new().to_string(), name.clone(), &key),
            };
            v.file.passkeys.push(PasskeyEntry {
                label: label.clone(),
                credential_id: credential_id.to_owned(),
                prf_salt: crypto::b64url(prf_salt),
                recipient: Some(recipient),
                wrapped_private_key: None,
                created: Some(now_rfc3339()),
                owner: None,
            });
            v.reseal_vault_key(&key)?;
            // Sanity check: the passkey must open what was just written.
            v.unlock_with_passkey(credential_id, prf)?;
            v.save()?;
            Ok(format!(
                "Created vault {} with passkey \"{label}\"",
                flow.vault_path.display()
            ))
        }
        FlowKind::Enroll {
            vault_id,
            owner,
            label: default_label,
            prf_salt,
            key,
            ..
        } => {
            let _guard = vault::lock_for_update(&flow.vault_path)?;
            let mut v = load_vault(&flow.vault_path)?;
            if v.id() != vault_id {
                return Err(Fail::internal("the vault file changed identity"));
            }
            if v.passkey(credential_id).is_some() {
                return Err(Fail::invalid("this passkey is already enrolled"));
            }
            if key.public_key() != v.public_key()? {
                return Err(Fail::internal(
                    "the vault key changed since the enrollment was confirmed",
                ));
            }
            require_verified(&v, key)?;
            let label = sanitize_label(Some(label), default_label);
            v.file.passkeys.push(PasskeyEntry {
                label: label.clone(),
                credential_id: credential_id.to_owned(),
                prf_salt: crypto::b64url(prf_salt),
                recipient: Some(recipient),
                wrapped_private_key: None,
                created: Some(now_rfc3339()),
                owner: owner.clone(),
            });
            v.check_owners()
                .map_err(|e| Fail::invalid(format!("{e:#}")))?;
            v.reseal_vault_key(key)?;
            v.unlock_with_passkey(credential_id, prf)?;
            v.save()?;
            Ok(format!("Added passkey \"{label}\" to vault {}", v.name()))
        }
        FlowKind::Unlock { .. }
        | FlowKind::Edit { .. }
        | FlowKind::Request { .. }
        | FlowKind::Confirm { .. } => {
            Err(Fail::invalid("this link is not for registering a passkey"))
        }
    }
}
fn complete_unlock(
    st: &mut State,
    dir: Option<&Path>,
    token: &str,
    credential_id: &str,
    prf: &[u8],
    duration_secs: u64,
) -> Result<String, Fail> {
    let flow = &st.flows[token];
    let FlowKind::Unlock { vault_id, .. } = &flow.kind else {
        return Err(Fail::invalid("this link is for registering a passkey"));
    };
    if !proto::UNLOCK_DURATIONS_SECS.contains(&duration_secs) {
        return Err(Fail::invalid(
            "choose one of the offered durations (15 min, 1, 8, 24, 48 or 72 hours)",
        ));
    }
    let duration = Duration::from_secs(duration_secs);
    let vault_id = vault_id.clone();
    let v = load_vault(&flow.vault_path)?;
    if v.id() != vault_id {
        return Err(Fail::internal("the vault file changed identity"));
    }
    let entry = v
        .passkey(credential_id)
        .ok_or_else(|| Fail::invalid("this passkey is not enrolled in the vault"))?;
    let label = entry.label.clone();
    let owner = entry.owner.clone();
    let key = v.unlock_with_passkey(credential_id, prf).map_err(|_| {
        Fail::invalid("the passkey did not unlock this vault (wrong passkey or PRF output)")
    })?;
    let expires = Instant::now() + duration;
    let member = crypto::passkey_identity(prf, credential_id)
        .ok()
        .and_then(|with| {
            settle_identity(
                st,
                dir,
                &with,
                KeyKind::Passkey,
                &label,
                Some(credential_id),
                owner.as_deref(),
                expires,
            )
        });
    upgrade_on_unlock(&v.path, &vault_id, &key, credential_id, prf, member);
    let name = v.name();
    st.unlocked
        .insert(vault_id, Unlocked::new(&v, key, expires));
    backup_after_unlock(&v);
    let others = unlock_members(st, dir);
    Ok(format!(
        "Unlocked vault {name} with \"{label}\" for {}{}",
        humantime::format_duration(duration),
        match others {
            0 => String::new(),
            1 => ", and one more vault with your identity".to_owned(),
            n => format!(", and {n} more vaults with your identity"),
        }
    ))
}

/// After `with` (a passkey's or paper key's age identity; the passkey of
/// `owner`, if it names one) opened a vault: opens the person's identity
/// with it, creates the identity on first use (passkeys only), or adds the
/// passkey to the identity already held. Returns the identity's name and
/// recipient when it belongs to the same person, so the vault can take it
/// as a member. Failures are logged and only cost the identity.
#[allow(clippy::too_many_arguments)]
fn settle_identity(
    st: &mut State,
    dir: Option<&Path>,
    with: &age::x25519::Identity,
    kind: KeyKind,
    label: &str,
    credential_id: Option<&str>,
    owner: Option<&str>,
    expires: Instant,
) -> Option<(String, String)> {
    let dir = dir?;
    let result = (|| -> Result<Option<(String, String)>> {
        let recipient = with.to_public().to_string();
        let entry = IdentityKey {
            kind,
            label: label.to_owned(),
            recipient: recipient.clone(),
            credential_id: credential_id.map(str::to_owned),
            created: Some(now_rfc3339()),
        };
        let id = match Identity::load_from(dir)? {
            None if kind == KeyKind::Passkey => {
                let (id, key) = Identity::create(dir, &identity::default_name(owner), entry)?;
                id.save()?;
                log!(
                    "created identity {} ({}) with passkey \"{label}\"",
                    id.file.name,
                    id.file.recipient
                );
                hold_identity(st, key, &id, expires);
                id
            }
            None => return Ok(None),
            // Someone else's passkey (this machine's identity is not theirs).
            Some(id) if matches!(owner, Some(o) if o != id.file.name) => return Ok(None),
            Some(id) if id.has_key(&recipient) => {
                let key = id.open(with)?;
                hold_identity(st, key, &id, expires);
                id
            }
            Some(mut id) => {
                let Some(held) = st
                    .identity
                    .as_ref()
                    .filter(|h| h.recipient == id.file.recipient)
                else {
                    return Ok(None);
                };
                id.add_key(&held.key, entry)?;
                id.save()?;
                log!("added passkey \"{label}\" to identity {}", id.file.name);
                id
            }
        };
        Ok(Some((id.file.name.clone(), id.file.recipient.clone())))
    })();
    result.unwrap_or_else(|e| {
        log!("identity: {e:#}");
        None
    })
}

fn hold_identity(st: &mut State, key: PrivateKey, id: &Identity, expires: Instant) {
    let expires = match &st.identity {
        Some(h) if h.recipient == id.file.recipient => h.expires.max(expires),
        _ => expires,
    };
    st.identity = Some(HeldIdentity {
        key,
        name: id.file.name.clone(),
        recipient: id.file.recipient.clone(),
        expires,
    });
}

/// Unlocks every source in the registry that lists the held identity as a
/// member, until the identity expires. Returns how many it unlocked.
fn unlock_members(st: &mut State, dir: Option<&Path>) -> usize {
    let (Some(dir), Some(held)) = (dir, st.identity.as_ref()) else {
        return 0;
    };
    let Ok(with) = crypto::person_identity(&held.key) else {
        return 0;
    };
    let (recipient, expires) = (held.recipient.clone(), held.expires);
    let sources = crate::source::Registry::load_from(Some(dir.to_owned()))
        .map(|r| r.sources().to_vec())
        .unwrap_or_default();
    let mut count = 0;
    for s in sources {
        let Ok(v) = s.load() else { continue };
        if v.member(&recipient).is_none()
            || st
                .unlocked
                .get(v.id())
                .is_some_and(|u| u.expires >= expires)
        {
            continue;
        }
        match v.unlock_with_identity(&with) {
            Ok(key) => {
                log!("unlocked vault {} with your identity", v.name());
                st.unlocked
                    .insert(v.id().to_owned(), Unlocked::new(&v, key, expires));
                count += 1;
            }
            Err(e) => log!("vault {} lists you but did not open: {e:#}", v.name()),
        }
    }
    count
}

/// Runs `agentpass backup` in every backup directory where the emergency
/// export of the vault just unlocked is due, so it gets written while the
/// vault is open instead of waiting for a daily run that meets an unlocked
/// vault. The run asks this daemon for the export over the socket, so it
/// is a child process; its result lands in that directory's status.json.
fn backup_after_unlock(v: &Vault) {
    if cfg!(test) {
        return;
    }
    let due = crate::backup::exports_due(v);
    if due.is_empty() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let name = v.name();
    std::thread::spawn(move || {
        for (dir, every) in due {
            let days = (every.as_secs() / (24 * 3600)).max(1);
            let run = std::process::Command::new(&exe)
                .arg("backup")
                .arg("--dir")
                .arg(&dir)
                .arg("--export-days")
                .arg(days.to_string())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            match run {
                Ok(s) => log!(
                    "backup of {} after unlocking vault {name}: {}",
                    dir.display(),
                    if s.success() {
                        "ok"
                    } else {
                        "failed, see status.json there"
                    }
                ),
                Err(e) => log!("starting the backup of {} failed: {e}", dir.display()),
            }
        }
    });
}

/// Moves a vault to format version 2 with the key that just unlocked it. A
/// failure leaves the file as it was and only costs the upgrade.
fn upgrade_on_unlock(
    path: &Path,
    vault_id: &str,
    key: &PrivateKey,
    credential_id: &str,
    prf: &[u8],
    member: Option<(String, String)>,
) {
    let result = (|| -> Result<Option<String>> {
        let _guard = vault::lock_for_update(path)?;
        let mut v = Vault::load(path)?;
        if v.id() != vault_id {
            bail!("the vault file changed identity");
        }
        let mut changed = v.upgrade(key, Some((credential_id, prf)))?;
        if let Some((name, recipient)) = &member {
            if v.adopt_member(key, name, recipient, Some(now_rfc3339()))? {
                log!("vault {} now opens with the identity of {name}", v.name());
                changed = true;
            }
        }
        if !changed {
            return Ok(None);
        }
        v.save()?;
        Ok(Some(v.name()))
    })();
    match result {
        Ok(Some(name)) => log!("upgraded vault {name} to format version {}", vault::VERSION),
        Ok(None) => {}
        Err(e) => log!("upgrading vault {} failed: {e:#}", path.display()),
    }
}

/// Index of the one entry whose label or id is `query` (ids also by a
/// prefix of at least 8 characters).
fn find_one<'a>(
    entries: impl Iterator<Item = (&'a String, &'a String)>,
    query: &str,
    what: &str,
) -> Result<usize, Fail> {
    let hits: Vec<usize> = entries
        .enumerate()
        .filter(|(_, (label, id))| {
            *label == query || *id == query || (query.len() >= 8 && id.starts_with(query))
        })
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Ok(*i),
        [] => Err(Fail::new(
            ErrorCode::NotFound,
            format!("no {what} {query:?}"),
        )),
        _ => Err(Fail::invalid(format!(
            "{query:?} matches several {what}s; use the id"
        ))),
    }
}

// ---- process / server plumbing ---------------------------------------------

pub fn run() -> Result<()> {
    secmem::harden_daemon().context("hardening the daemon process")?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(serve())
}

fn acquire_lock(dir: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("agent.lock"))?;
    // SAFETY: valid fd owned by `f`.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another agentpass daemon is already running");
    }
    Ok(f)
}

/// This user's fallback web port when another user's daemon holds
/// [`DEFAULT_PORT`]: 47200 + uid % 700, the same after every restart.
pub fn user_port() -> u16 {
    // SAFETY: getuid never fails.
    let uid = unsafe { libc::getuid() };
    47200 + (uid % 700) as u16
}

async fn bind_web() -> Result<tokio::net::TcpListener> {
    let port = match std::env::var("AGENTPASS_PORT") {
        Ok(p) => p
            .parse::<u16>()
            .context("AGENTPASS_PORT must be a port number")?,
        Err(_) => DEFAULT_PORT,
    };
    match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => Ok(l),
        Err(e) if port != 0 => {
            // On a shared machine another user's daemon holds the default port. A
            // port derived from the uid stays the same across restarts, so a
            // forwarded port (ssh -L, Werk Desktop's password popup) keeps working.
            let own = user_port();
            if port == DEFAULT_PORT {
                if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", own)).await {
                    log!("port {port} unavailable ({e}); using this user's port {own}");
                    return Ok(l);
                }
            }
            log!("port {port} unavailable ({e}); using a random port");
            Ok(tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?)
        }
        Err(e) => Err(e.into()),
    }
}

async fn serve() -> Result<()> {
    let dir = ipc::ensure_runtime_dir()?;
    let _lock = acquire_lock(&dir)?;
    let sock_path = ipc::socket_path();
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("binding {}", sock_path.display()))?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
    let web = bind_web().await?;
    let port = web.local_addr()?.port();
    let d = Arc::new(Daemon {
        state: Mutex::new(State::default()),
        port,
        last_activity: Mutex::new(Instant::now()),
        shutdown: tokio::sync::Notify::new(),
        known: crate::source::default_dir(),
    });
    log!(
        "started (version {}), socket {}, web UI {}",
        env!("CARGO_PKG_VERSION"),
        sock_path.display(),
        d.web_url()
    );

    tokio::spawn(web::serve(d.clone(), web));
    tokio::spawn(reaper(d.clone()));
    watch::spawn(d.clone());

    // SAFETY: geteuid never fails.
    let euid = unsafe { libc::geteuid() };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        tokio::select! {
            conn = listener.accept() => {
                let (stream, _) = match conn {
                    Ok(c) => c,
                    Err(e) => { log!("accept failed: {e}"); continue; }
                };
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == euid => {
                        let d = d.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_conn(&d, stream).await {
                                log!("client error: {e:#}");
                            }
                        });
                    }
                    Ok(cred) => log!("rejected connection from uid {}", cred.uid()),
                    Err(e) => log!("rejected connection: no peer credentials ({e})"),
                }
            }
            _ = d.shutdown.notified() => break,
            _ = term.recv() => { d.lock_all("SIGTERM"); break; }
            _ = int.recv() => { d.lock_all("SIGINT"); break; }
            _ = hup.recv() => { d.lock_all("SIGHUP"); break; }
        }
    }
    d.lock_all("daemon exiting");
    let _ = std::fs::remove_file(&sock_path);
    log!("stopped");
    Ok(())
}

async fn reaper(d: Arc<Daemon>) {
    let idle_exit = std::env::var("AGENTPASS_IDLE_EXIT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE_EXIT);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tick.tick().await;
        let idle = d.reap();
        let last = *d.last_activity.lock().unwrap_or_else(|p| p.into_inner());
        if idle && !idle_exit.is_zero() && last.elapsed() > idle_exit {
            log!("idle with nothing unlocked; exiting");
            d.shutdown.notify_one();
            return;
        }
    }
}

async fn handle_conn(d: &Daemon, mut stream: UnixStream) -> Result<()> {
    let (read, mut write) = stream.split();
    let mut line = Vec::new();
    let mut reader = BufReader::new(read.take(ipc::MAX_HEADER as u64));
    tokio::time::timeout(Duration::from_secs(10), reader.read_until(b'\n', &mut line))
        .await
        .context("request timed out")??;
    if line.is_empty() {
        // A liveness probe (`Client::existing`) that connected and left.
        return Ok(());
    }
    let req: Request = serde_json::from_slice(&line).context("malformed request")?;
    // Requests that carry a secret (a paper key) send it as raw bytes after
    // the header, read straight into locked memory.
    let payload = match &req {
        Request::UnlockRecovery { len, .. } => {
            if *len == 0 || *len > ipc::MAX_PAYLOAD {
                bail!("invalid payload length");
            }
            let mut buf = SecureBuf::new(*len)?;
            tokio::time::timeout(
                Duration::from_secs(10),
                reader.read_exact(buf.as_mut_slice()),
            )
            .await
            .context("request timed out")??;
            Some(buf)
        }
        _ => None,
    };
    let (resp, secret) = match d.handle_payload(req, payload) {
        Ok(r) => r,
        Err(f) => (
            Response::Error {
                code: f.code,
                message: f.message,
            },
            None,
        ),
    };
    let mut header = serde_json::to_vec(&resp)?;
    header.push(b'\n');
    write.write_all(&header).await?;
    if let Some(secret) = secret {
        write.write_all(secret.as_slice()).await?;
        // `secret` is wiped and unmapped when dropped here.
    }
    write.flush().await?;
    Ok(())
}

/// Filling into a page needs the item's URL, as signed with the vault key,
/// to name the page's site: a page (or an agent on it) cannot ask for the
/// password of another site, and editing the file cannot redirect it.
fn url_signed_for(
    v: &Vault,
    key: &PrivateKey,
    name: &str,
    item: &vault::Item,
    page: &str,
) -> Result<(), String> {
    let declined = |why: &str| Err(format!("{name}: {why}"));
    let Some(item_url) = item.url.as_deref().filter(|u| !u.trim().is_empty()) else {
        return declined("it has no URL, so it is filled into no page");
    };
    if !crate::site::matches(item_url, page) {
        return declined("it is for another site");
    }
    match v.item_status(key, name) {
        Ok(vault::MetaCheck::Valid) => Ok(()),
        _ => declined("its URL is not signed; accept it with `agentpass verify --accept`"),
    }
}

/// A valid mandate for card `key` that covers `page`; reading the number
/// needs a use left.
fn find_mandate(st: &State, vault_id: &str, key: &str, page: &str, field: &str) -> Option<String> {
    let now = Instant::now();
    st.grants
        .iter()
        .filter(|(_, g)| g.vault_id == vault_id && g.expires > now)
        .filter(|(_, g)| field != "number" || g.uses_left > 0)
        .filter(|(_, g)| {
            matches!(&g.action, ConfirmAction::Mandate { key: k, site, .. }
                if k == key && crate::site::matches(site, page))
        })
        .min_by_key(|(_, g)| g.expires)
        .map(|(id, _)| id.clone())
}

/// The signed logins of an unlocked vault that fit `page`.
fn matching_logins(v: &Vault, key: &PrivateKey, page: &str) -> Vec<ipc::LoginMatch> {
    let mut out: Vec<ipc::LoginMatch> = v
        .file
        .secrets
        .iter()
        .filter(|(_, item)| item.kind == vault::ItemType::Login)
        .filter_map(|(name, item)| {
            let url = item.url.clone().filter(|u| crate::site::matches(u, page))?;
            (v.item_status(key, name).ok()? == vault::MetaCheck::Valid).then(|| ipc::LoginMatch {
                vault: v.name(),
                vault_path: v.path.clone(),
                key: name.clone(),
                description: item.description.clone(),
                url,
                username: item.username.clone(),
                password: item.fields.contains_key("password"),
                totp: item.fields.contains_key("totp"),
                agents: v
                    .effective_access(key, name)
                    .is_ok_and(|a| a.allows(AgentAccess::Fill)),
            })
        })
        .collect();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

#[cfg(test)]
mod tests;
