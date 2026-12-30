//! JSON types exchanged between the agentpass daemon's localhost web server
//! and the Yew web UI.
//!
//! Binary values are encoded as unpadded base64url strings.

use serde::{Deserialize, Serialize};

/// Header carrying the one-time flow token taken from the URL fragment.
pub const TOKEN_HEADER: &str = "x-agentpass-token";

/// Relying party id used for every passkey.
pub const RP_ID: &str = "localhost";

/// The only unlock durations offered, in seconds (15 min to 72 hours). A
/// vault always locks again on its own; there is no open-ended unlock.
pub const UNLOCK_DURATIONS_SECS: [u64; 6] =
    [15 * 60, 3600, 8 * 3600, 24 * 3600, 48 * 3600, 72 * 3600];

/// The shortest offered duration that covers `secs` (the longest if none does).
pub fn snap_unlock_duration(secs: u64) -> u64 {
    UNLOCK_DURATIONS_SECS
        .iter()
        .copied()
        .find(|&d| d >= secs)
        .unwrap_or(UNLOCK_DURATIONS_SECS[UNLOCK_DURATIONS_SECS.len() - 1])
}

/// Description of the pending browser flow, returned by `GET /api/flow`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowInfo {
    /// Create a new vault by registering its first passkey.
    Setup(RegisterInfo),
    /// Add another passkey to an unlocked vault.
    Enroll(RegisterInfo),
    /// Unlock a vault with one of its passkeys.
    Unlock(UnlockInfo),
    /// Open the secrets editor (after a passkey check).
    Edit(EditInfo),
    /// The agent asks the user to provide one secret.
    Request(RequestInfo),
    /// A person confirms one sensitive action with a passkey.
    Confirm(ConfirmInfo),
}

/// An action that needs a person: the daemon writes `action` and `detail`
/// (never the agent), and a passkey assertion with PRF proves the person.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfirmInfo {
    pub vault: VaultSummary,
    pub rp_id: String,
    pub challenge: String,
    pub passkeys: Vec<PasskeyDescriptor>,
    /// What happens on confirmation, one sentence.
    pub action: String,
    /// Consequences worth knowing before confirming.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Parameters for opening the editor: a passkey assertion (PRF) proves the
/// user and yields the key needed to re-encrypt renamed secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditInfo {
    pub vault: VaultSummary,
    pub rp_id: String,
    pub challenge: String,
    pub passkeys: Vec<PasskeyDescriptor>,
    /// A passkey already opened this session: a reload or going back leads
    /// straight into the vault.
    #[serde(default)]
    pub open: bool,
}

/// A secret the agent wants the user to provide. Every field is a
/// suggestion the user can change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestInfo {
    pub vault: VaultSummary,
    /// Suggested full key, e.g. `production/STRIPE_KEY`.
    pub key: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Why the agent needs it.
    #[serde(default)]
    pub reason: Option<String>,
}

/// One change made in the editor. Folders are key prefixes, so folder
/// operations are expressed as operations on the keys inside them.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EditOp {
    /// Create or update a secret. `value: None` keeps the stored value
    /// (only valid for existing secrets).
    Put {
        key: String,
        #[serde(default)]
        value: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    Delete {
        key: String,
    },
    /// Rename a secret (re-encrypts it under the new name).
    Rename {
        from: String,
        to: String,
    },
    /// Type and plain-text metadata of an item, created if needed. `None`
    /// keeps a value, an empty string clears it.
    Meta {
        key: String,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        labels: Option<Vec<String>>,
    },
    /// Sets one encrypted field of an item (`value: None` removes it). An
    /// item must keep at least one field.
    Field {
        key: String,
        field: String,
        #[serde(default)]
        value: Option<String>,
    },
}

impl std::fmt::Debug for EditOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EditOp::Put { key, value, .. } => write!(
                f,
                "Put({key}, value: {})",
                if value.is_some() {
                    "[REDACTED]"
                } else {
                    "unchanged"
                }
            ),
            EditOp::Delete { key } => write!(f, "Delete({key})"),
            EditOp::Rename { from, to } => write!(f, "Rename({from} -> {to})"),
            EditOp::Meta { key, .. } => write!(f, "Meta({key})"),
            EditOp::Field { key, field, value } => write!(
                f,
                "Field({key}.{field}, {})",
                if value.is_some() {
                    "[REDACTED]"
                } else {
                    "removed"
                }
            ),
        }
    }
}

/// Body of `POST /api/edit`. Applied atomically: all or nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditRequest {
    pub ops: Vec<EditOp>,
}

/// Response of `POST /api/edit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditResult {
    pub message: String,
    pub vault: VaultSummary,
}

/// Body of `POST /api/reveal`: shows one field of an item in the editor.
/// Every reveal needs a fresh passkey assertion; its PRF output must open
/// the vault the editor session belongs to.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RevealRequest {
    pub key: String,
    pub field: String,
    pub credential_id: String,
    pub prf_output: String,
    /// For a TOTP secret: return the current one-time code instead.
    #[serde(default)]
    pub code: bool,
}

impl std::fmt::Debug for RevealRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RevealRequest({}.{}, [REDACTED])", self.key, self.field)
    }
}

/// Response of `POST /api/reveal`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RevealResult {
    pub value: String,
    /// Seconds the one-time code stays valid (codes only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_secs: Option<u64>,
}

impl std::fmt::Debug for RevealResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RevealResult([REDACTED])")
    }
}

/// A vault the daemon has worked with, offered on the `/vault` page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownVault {
    pub name: String,
    /// The source's short name (`kajo`, `werk-traum-ventures`): what the
    /// page offers as a save target, since vault names repeat across copies.
    #[serde(default)]
    pub source: String,
    /// How the vault travels: `git` or `local`.
    #[serde(default)]
    pub kind: String,
    pub path: String,
    pub secret_count: usize,
    /// The items' plain-text metadata, so the page can list every source's
    /// items before any vault is opened. Never a value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSummary>,
}

/// Body of `POST /api/vaults/open`: starts an editor session for a known
/// vault (the page then asks for the passkey).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenVault {
    pub path: String,
}

/// Body of `POST /api/vaults/create`: adds one new item to a known vault.
/// Needs no session and no passkey, since it can neither read nor replace
/// anything: `ops` are `Meta` and `Field` with a value, all for one key that
/// is not taken yet. Answered with an [`EditResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateItem {
    pub path: String,
    pub ops: Vec<EditOp>,
}

/// Response of `POST /api/vaults/open`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenedVault {
    pub token: String,
}

impl std::fmt::Debug for OpenedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedVault([REDACTED])")
    }
}
/// Parameters for registering a passkey with the PRF extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterInfo {
    pub vault: VaultSummary,
    pub rp_id: String,
    /// WebAuthn user handle (base64url).
    pub user_id: String,
    pub user_name: String,
    /// Random challenge (base64url).
    pub challenge: String,
    /// PRF salt for the new passkey (base64url).
    pub prf_salt: String,
    /// Credential ids already enrolled, to be excluded (base64url).
    pub exclude_credentials: Vec<String>,
    /// Default label proposed for the new passkey.
    pub suggested_label: String,
}

/// Parameters for unlocking a vault.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnlockInfo {
    pub vault: VaultSummary,
    pub rp_id: String,
    /// Random challenge (base64url).
    pub challenge: String,
    pub passkeys: Vec<PasskeyDescriptor>,
    /// Unlock duration suggested by the agent, in seconds (one of
    /// [`UNLOCK_DURATIONS_SECS`]). `None` means no suggestion was made.
    pub suggested_duration_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultSummary {
    pub name: String,
    pub path: String,
    pub vault_id: String,
    pub secret_count: usize,
    /// Every secret (names and descriptions only, never values), sorted by
    /// key. `/` in a key separates folders.
    #[serde(default)]
    pub secrets: Vec<SecretSummary>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SecretSummary {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Item type: secret, login, card, note or totp (missing: secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Names of the encrypted fields (never their values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// What agents may do with the item: "use" (read it), "fill" (only into
    /// the page of its URL) or "none".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyDescriptor {
    pub label: String,
    /// Credential id (base64url).
    pub credential_id: String,
    /// PRF salt (base64url).
    pub prf_salt: String,
}

/// Body of `POST /api/flow/complete`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowCompletion {
    /// A passkey was registered (setup or enroll).
    Registered {
        credential_id: String,
        prf_output: String,
        label: String,
    },
    /// A passkey produced a PRF output for unlocking.
    Unlocked {
        credential_id: String,
        prf_output: String,
        /// How long the vault stays unlocked; one of [`UNLOCK_DURATIONS_SECS`].
        duration_secs: u64,
    },
    /// Passkey check that opens the editor.
    EditAuth {
        credential_id: String,
        prf_output: String,
    },
    /// Passkey check that confirms a [`FlowInfo::Confirm`] action.
    Confirmed {
        credential_id: String,
        prf_output: String,
    },
    /// The user provided the requested secret (possibly under another name).
    Provided {
        key: String,
        #[serde(default)]
        description: Option<String>,
        value: String,
        /// Allow replacing an existing secret with this name.
        #[serde(default)]
        replace: bool,
    },
    /// The user declined the request.
    Declined,
    /// The user closed the editor.
    EditClosed,
}

impl std::fmt::Debug for FlowCompletion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print PRF outputs or secret values.
        let kind = match self {
            FlowCompletion::Registered { .. } => "Registered",
            FlowCompletion::Unlocked { .. } => "Unlocked",
            FlowCompletion::EditAuth { .. } => "EditAuth",
            FlowCompletion::Confirmed { .. } => "Confirmed",
            FlowCompletion::Provided { .. } => "Provided",
            FlowCompletion::Declined => "Declined",
            FlowCompletion::EditClosed => "EditClosed",
        };
        write!(f, "FlowCompletion::{kind}([REDACTED])")
    }
}

/// Response of `POST /api/flow/complete`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowResult {
    pub message: String,
}

/// Error body returned by every API endpoint on failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_is_tagged_by_kind() {
        let c = FlowCompletion::Unlocked {
            credential_id: "abc".into(),
            prf_output: "def".into(),
            duration_secs: 3600,
        };
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["kind"], "unlocked");
        assert_eq!(json["duration_secs"], 3600);
        let back: FlowCompletion = serde_json::from_value(json).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn durations_snap_to_the_next_tier() {
        assert_eq!(snap_unlock_duration(1), 900);
        assert_eq!(snap_unlock_duration(900), 900);
        assert_eq!(snap_unlock_duration(901), 3600);
        assert_eq!(snap_unlock_duration(2 * 3600), 8 * 3600);
        assert_eq!(snap_unlock_duration(30 * 86400), 72 * 3600);
    }

    #[test]
    fn secret_values_are_never_debug_printed() {
        let p = FlowCompletion::Provided {
            key: "K".into(),
            description: None,
            value: "hunter2".into(),
            replace: false,
        };
        assert!(!format!("{p:?}").contains("hunter2"));
        let op = EditOp::Put {
            key: "K".into(),
            value: Some("hunter2".into()),
            description: None,
        };
        assert!(!format!("{op:?}").contains("hunter2"));
        let field = EditOp::Field {
            key: "K".into(),
            field: "password".into(),
            value: Some("hunter2".into()),
        };
        assert!(!format!("{field:?}").contains("hunter2"));
        let shown = RevealResult {
            value: "hunter2".into(),
            valid_secs: None,
        };
        assert!(!format!("{shown:?}").contains("hunter2"));
    }

    #[test]
    fn flow_info_is_tagged_by_kind() {
        let info = FlowInfo::Unlock(UnlockInfo {
            vault: VaultSummary {
                name: "v".into(),
                path: "/v/agentpass.toml".into(),
                vault_id: "id".into(),
                secret_count: 2,
                secrets: vec![],
            },
            rp_id: RP_ID.into(),
            challenge: "c".into(),
            passkeys: vec![],
            suggested_duration_secs: Some(3600),
        });
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["kind"], "unlock");
        assert_eq!(json["vault"]["secret_count"], 2);
    }
}
