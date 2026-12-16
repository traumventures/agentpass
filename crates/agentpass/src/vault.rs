//! Vault files (`<name>.agentpass.toml`, by default `secrets.agentpass.toml`). Only secret values (and wrapped private
//! keys) are encrypted; everything else is plain text so the file can be
//! reviewed and committed to git.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, PrivateKey, KEY_LEN};
use crate::secmem::SecureBuf;

/// Every vault file name ends with this suffix.
pub const SUFFIX: &str = ".agentpass.toml";
/// File name used by `agentpass setup` unless told otherwise.
pub const DEFAULT_FILE: &str = "secrets.agentpass.toml";
/// File name used by agentpass 0.1.0; still found for compatibility.
const LEGACY_FILE: &str = "agentpass.toml";
/// Format written by this agentpass. Version 1 files are read and upgraded
/// (in memory on load, on disk with the next save).
pub const VERSION: u32 = 2;

const HEADER: &str = "# agentpass vault: https://github.com/traumventures/agentpass\n\
# Secret fields are encrypted; names, URLs, usernames, labels and descriptions are plain text.\n\
# Don't publish it (the metadata is readable). Edit it with the `agentpass` CLI.\n\n";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub vault_id: String,
    /// Human-readable vault name, shown on the unlock page and in the CLI.
    /// (Optional when reading files written by agentpass 0.1.0.)
    #[serde(default)]
    pub name: String,
    /// `shared` (a team vault) or `private` (one person's business logins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Who the vault belongs to (free text, e.g. handles).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// X25519 public key (base64). Every field is sealed to it.
    pub public_key: String,
    /// The vault's private key as an ASCII-armored age file, encrypted to
    /// every v2 passkey and paper key (see [`Vault::recipients`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_key: Option<String>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyEntry>,
    /// Paper keys: age recipients whose secret half is printed, not stored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery: Vec<RecoveryEntry>,
    /// Items by name (`secrets` in version 1 files).
    #[serde(default, rename = "items", alias = "secrets")]
    pub secrets: BTreeMap<String, Item>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Shared,
    Private,
}

impl VaultFile {
    /// An empty version 2 vault for `key` (no passkeys yet).
    pub fn new(vault_id: String, name: String, key: &PrivateKey) -> Self {
        Self {
            version: VERSION,
            vault_id,
            name,
            scope: None,
            owners: Vec::new(),
            public_key: crypto::b64(&key.public_key()),
            vault_key: None,
            passkeys: Vec::new(),
            recovery: Vec::new(),
            secrets: BTreeMap::new(),
        }
    }
}
impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Shared => "shared",
            Scope::Private => "private",
        }
    }
}

impl std::str::FromStr for Scope {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "shared" => Ok(Scope::Shared),
            "private" => Ok(Scope::Private),
            _ => bail!("unknown scope {s:?} (shared or private)"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyEntry {
    pub label: String,
    /// WebAuthn credential id (base64url).
    pub credential_id: String,
    /// PRF input for this passkey (base64url).
    pub prf_salt: String,
    /// age recipient derived from this passkey's PRF output
    /// ([`crypto::passkey_identity`]); it opens [`VaultFile::vault_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// Version 1: the vault private key wrapped with this passkey's PRF
    /// output. Replaced by `recipient` the first time the passkey unlocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryEntry {
    pub label: String,
    /// age recipient (`age1…`) of the paper key.
    pub recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemType {
    #[default]
    Secret,
    Login,
    Card,
    Note,
    Totp,
}

impl ItemType {
    pub const ALL: [ItemType; 5] = [
        ItemType::Secret,
        ItemType::Login,
        ItemType::Card,
        ItemType::Note,
        ItemType::Totp,
    ];

    /// The field `agentpass get NAME` returns.
    pub fn primary_field(self) -> &'static str {
        match self {
            ItemType::Secret => "value",
            ItemType::Login => "password",
            ItemType::Card => "number",
            ItemType::Note => "note",
            ItemType::Totp => "totp",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ItemType::Secret => "secret",
            ItemType::Login => "login",
            ItemType::Card => "card",
            ItemType::Note => "note",
            ItemType::Totp => "totp",
        }
    }

    /// Cards are for people only unless allowed explicitly.
    pub fn default_agents(self) -> AgentAccess {
        match self {
            ItemType::Card => AgentAccess::None,
            _ => AgentAccess::Use,
        }
    }

    fn is_secret(&self) -> bool {
        *self == ItemType::Secret
    }
}

impl std::str::FromStr for ItemType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        ItemType::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| anyhow!("unknown type {s:?} (secret, login, card, note or totp)"))
    }
}

/// Whether agents may read an item's fields through the daemon. Bound into
/// every `ap3:` field, so editing the declaration in the file can close an
/// item but never open one (see [`Opened::access`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentAccess {
    Use,
    None,
}

impl AgentAccess {
    /// The other value: what a field sealed for one access is tried with
    /// when the declared access does not open it.
    fn other(self) -> Self {
        match self {
            AgentAccess::Use => AgentAccess::None,
            AgentAccess::None => AgentAccess::Use,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AgentAccess::Use => "use",
            AgentAccess::None => "none",
        }
    }
}

impl std::str::FromStr for AgentAccess {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "use" => Ok(AgentAccess::Use),
            "none" => Ok(AgentAccess::None),
            _ => bail!("unknown agent access {s:?} (use or none)"),
        }
    }
}

/// One entry: plain-text metadata plus encrypted fields.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Item {
    /// Stable id the fields are bound to, so renaming needs no key. Empty
    /// for items from version 1 files until the vault is unlocked once.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(rename = "type", default, skip_serializing_if = "ItemType::is_secret")]
    pub kind: ItemType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// `None`: the type's default ([`ItemType::default_agents`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<AgentAccess>,
    /// Sealed fields by name (`ap3:`; `ap2:` or `ap1:` until the next unlock).
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Version 1 only: the sealed value (moved to `fields.value` on load).
    #[serde(default, skip_serializing)]
    value: Option<String>,
}

impl Item {
    pub fn new(kind: ItemType) -> Self {
        Self {
            id: new_item_id(),
            kind,
            ..Self::default()
        }
    }

    pub fn agent_access(&self) -> AgentAccess {
        self.agents.unwrap_or(self.kind.default_agents())
    }

    pub fn primary_field(&self) -> &'static str {
        self.kind.primary_field()
    }

    /// The field `get` reads by default: the type's main field, or `value`
    /// for an item whose type changed after its value was stored (fields are
    /// bound to their name, so changing the type cannot rename them).
    pub fn main_field(&self) -> &str {
        let primary = self.primary_field();
        if !self.fields.contains_key(primary) && self.fields.contains_key("value") {
            "value"
        } else {
            primary
        }
    }
}

pub fn new_item_id() -> String {
    ulid::Ulid::new().to_string()
}

/// What changes the metadata of an item (`None` keeps the current value,
/// an empty string clears it).
#[derive(Debug, Clone, Default)]
pub struct ItemMeta {
    pub kind: Option<ItemType>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub labels: Option<Vec<String>>,
    pub agents: Option<AgentAccess>,
}

impl ItemMeta {
    pub fn is_empty(&self) -> bool {
        self.kind.is_none()
            && self.description.is_none()
            && self.url.is_none()
            && self.username.is_none()
            && self.labels.is_none()
            && self.agents.is_none()
    }

    fn apply(self, item: &mut Item) -> Result<()> {
        let text = |s: String, what: &str, max: usize| -> Result<Option<String>> {
            let s = s.trim().to_owned();
            if s.chars().count() > max || s.chars().any(char::is_control) {
                bail!("{what}: use at most {max} printable characters");
            }
            Ok((!s.is_empty()).then_some(s))
        };
        if let Some(k) = self.kind {
            item.kind = k;
        }
        if let Some(d) = self.description {
            item.description = text(d, "description", 200)?;
        }
        if let Some(u) = self.url {
            item.url = text(u, "url", 2048)?;
        }
        if let Some(u) = self.username {
            item.username = text(u, "username", 256)?;
        }
        if let Some(labels) = self.labels {
            let mut out = Vec::new();
            for l in labels {
                if let Some(l) = text(l, "label", 64)? {
                    if !out.contains(&l) {
                        out.push(l);
                    }
                }
            }
            item.labels = out;
        }
        if let Some(a) = self.agents {
            item.agents = (a != item.kind.default_agents()).then_some(a);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Vault {
    pub path: PathBuf,
    pub file: VaultFile,
}

impl Vault {
    pub fn load(path: &Path) -> Result<Self> {
        let path = absolute(path)?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading vault {}", path.display()))?;
        let file = parse(&text).with_context(|| format!("parsing vault {}", path.display()))?;
        let mut v = Self { path, file };
        if v.file.name.trim().is_empty() {
            v.file.name = default_name(&v.path);
        }
        v.public_key()?;
        Ok(v)
    }

    pub fn public_key(&self) -> Result<[u8; KEY_LEN]> {
        crypto::from_b64(&self.file.public_key)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| anyhow!("{}: invalid public_key", self.path.display()))
    }

    pub fn name(&self) -> String {
        self.file.name.clone()
    }

    pub fn id(&self) -> &str {
        &self.file.vault_id
    }

    /// Writes the vault atomically (temp file + rename in the same directory).
    pub fn save(&self) -> Result<()> {
        write_atomic(&self.path, &self.file)
    }

    /// Sets the item's main field (creates a `secret` item if needed).
    pub fn set_secret(
        &mut self,
        key: &str,
        value: &[u8],
        description: Option<String>,
    ) -> Result<()> {
        let field = self
            .file
            .secrets
            .get(key)
            .map_or("value", Item::primary_field);
        self.set_field(key, field, value)?;
        if let Some(d) = description {
            self.set_meta(
                key,
                ItemMeta {
                    description: Some(d),
                    ..Default::default()
                },
            )?;
        }
        Ok(())
    }

    /// Seals one field of an item (creates a `secret` item if needed). Needs
    /// only the public key.
    pub fn set_field(&mut self, key: &str, field: &str, value: &[u8]) -> Result<()> {
        validate_key_name(key)?;
        validate_field_name(field)?;
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let item = self
            .file
            .secrets
            .entry(key.to_owned())
            .or_insert_with(|| Item::new(ItemType::Secret));
        if item.id.is_empty() {
            item.id = new_item_id();
        }
        let access = item.agent_access().as_str();
        let sealed = crypto::seal_field(&public, &vault_id, &item.id, field, access, value)?;
        item.fields.insert(field.to_owned(), sealed);
        Ok(())
    }

    /// Changes an item's metadata (creates an empty item if needed).
    pub fn set_meta(&mut self, key: &str, meta: ItemMeta) -> Result<()> {
        validate_key_name(key)?;
        let item = self
            .file
            .secrets
            .entry(key.to_owned())
            .or_insert_with(|| Item::new(ItemType::Secret));
        let mut next = item.clone();
        meta.apply(&mut next)?;
        *item = next;
        Ok(())
    }

    /// Decrypts one field of an item, with the access agents have to it:
    /// the declared access only if the field was sealed with it (see
    /// [`Opened::access`]).
    pub fn open_field(&self, key: &PrivateKey, name: &str, field: &str) -> Result<Opened> {
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        let sealed = item
            .fields
            .get(field)
            .ok_or_else(|| anyhow!("{name} has no field {field:?}"))?;
        Ok(open_sealed(
            key,
            &self.public_key()?,
            self.id(),
            name,
            item,
            field,
            sealed,
        )?)
    }

    /// What agents may do with an item: [`AgentAccess::Use`] only if it is
    /// declared and every field was sealed with it.
    pub fn effective_access(&self, key: &PrivateKey, name: &str) -> Result<AgentAccess> {
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        effective_access(key, &self.public_key()?, self.id(), name, item)
    }

    /// Sets an item's agent access and reseals every field with it. Opening
    /// an item to agents needs the private key, so it cannot be done by
    /// editing the file; the daemon does it only after a person confirmed
    /// it with a passkey.
    pub fn reseal_item(&mut self, key: &PrivateKey, name: &str, access: AgentAccess) -> Result<()> {
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let item = self
            .file
            .secrets
            .get_mut(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        if item.id.is_empty() {
            item.id = new_item_id();
        }
        let mut fields = BTreeMap::new();
        for (field, sealed) in &item.fields {
            let opened = open_sealed(key, &public, &vault_id, name, item, field, sealed)
                .with_context(|| format!("{name}.{field}"))?;
            fields.insert(
                field.clone(),
                crypto::seal_field(
                    &public,
                    &vault_id,
                    &item.id,
                    field,
                    access.as_str(),
                    opened.value.as_slice(),
                )?,
            );
        }
        item.fields = fields;
        item.agents = (access != item.kind.default_agents()).then_some(access);
        Ok(())
    }

    pub fn passkey(&self, credential_id: &str) -> Option<&PasskeyEntry> {
        self.file
            .passkeys
            .iter()
            .find(|p| p.credential_id == credential_id)
    }

    /// Passkeys that still hold a version 1 wrapped key (no recipient).
    pub fn legacy_passkeys(&self) -> impl Iterator<Item = &PasskeyEntry> {
        self.file.passkeys.iter().filter(|p| p.recipient.is_none())
    }

    /// Everyone the vault key file is encrypted to: v2 passkeys, paper keys.
    pub fn recipients(&self) -> Vec<String> {
        self.file
            .passkeys
            .iter()
            .filter_map(|p| p.recipient.clone())
            .chain(self.file.recovery.iter().map(|r| r.recipient.clone()))
            .collect()
    }

    /// Re-encrypts the vault key file to the current recipients.
    pub fn reseal_vault_key(&mut self, key: &PrivateKey) -> Result<()> {
        let recipients = self.recipients();
        self.file.vault_key = if recipients.is_empty() {
            None
        } else {
            Some(crypto::seal_vault_key(key, &recipients)?)
        };
        Ok(())
    }

    /// Unlocks with a passkey's PRF output (v2 recipient or v1 wrapped key).
    pub fn unlock_with_passkey(&self, credential_id: &str, prf: &[u8]) -> Result<PrivateKey> {
        let pk = self
            .passkey(credential_id)
            .ok_or_else(|| anyhow!("this passkey is not enrolled in the vault"))?;
        let public = self.public_key()?;
        match (&pk.recipient, &pk.wrapped_private_key) {
            (Some(recipient), _) => {
                let identity = crypto::passkey_identity(prf, credential_id)?;
                if &identity.to_public().to_string() != recipient {
                    bail!("the passkey did not unlock this vault (wrong passkey or PRF output)");
                }
                self.unlock_with_identity(&identity)
            }
            (None, Some(wrapped)) => Ok(crypto::unwrap_private_key(
                wrapped,
                prf,
                self.id(),
                credential_id,
                &public,
            )?),
            (None, None) => bail!("passkey {} has no key material", pk.label),
        }
    }

    /// Unlocks with an age identity (a passkey's or a paper key).
    pub fn unlock_with_identity(&self, identity: &dyn age::Identity) -> Result<PrivateKey> {
        let file = self
            .file
            .vault_key
            .as_deref()
            .ok_or_else(|| anyhow!("the vault has no vault_key"))?;
        Ok(crypto::open_vault_key(file, identity, &self.public_key()?)?)
    }

    /// Brings everything the unlocked `key` can reach up to date: item ids,
    /// `ap3:` fields, the passkey `credential_id` (just used with `prf`)
    /// from a wrapped key to a recipient, and the vault key file. Returns
    /// whether anything changed.
    ///
    /// `ap1:`/`ap2:` fields are resealed with the declared agent access:
    /// the one time the plain-text declaration is trusted. `ap3:` fields
    /// declared closed but sealed open are closed; the reverse never happens
    /// here (see [`Vault::reseal_item`]).
    pub fn upgrade(&mut self, key: &PrivateKey, passkey: Option<(&str, &[u8])>) -> Result<bool> {
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let mut changed = false;
        for (name, item) in self.file.secrets.iter_mut() {
            if item.id.is_empty() {
                item.id = new_item_id();
                changed = true;
            }
            let declared = item.agent_access();
            let mut resealed = Vec::new();
            for (field, sealed) in &item.fields {
                let stale = !crypto::is_v3_field(sealed)
                    || (declared == AgentAccess::None
                        && crypto::open_field(
                            key, &public, &vault_id, &item.id, field, "none", sealed,
                        )
                        .is_err());
                if !stale {
                    continue;
                }
                let opened = open_sealed(key, &public, &vault_id, name, item, field, sealed)
                    .with_context(|| format!("{name}.{field}"))?;
                resealed.push((
                    field.clone(),
                    crypto::seal_field(
                        &public,
                        &vault_id,
                        &item.id,
                        field,
                        declared.as_str(),
                        opened.value.as_slice(),
                    )?,
                ));
            }
            for (field, sealed) in resealed {
                item.fields.insert(field, sealed);
                changed = true;
            }
        }
        let mut recipients_changed = false;
        if let Some((credential_id, prf)) = passkey {
            if let Some(pk) = self
                .file
                .passkeys
                .iter_mut()
                .find(|p| p.credential_id == credential_id && p.recipient.is_none())
            {
                let identity = crypto::passkey_identity(prf, credential_id)?;
                pk.recipient = Some(identity.to_public().to_string());
                pk.wrapped_private_key = None;
                recipients_changed = true;
            }
        }
        if recipients_changed || (self.file.vault_key.is_none() && !self.recipients().is_empty()) {
            self.reseal_vault_key(key)?;
            changed = true;
        }
        if self.file.version != VERSION {
            self.file.version = VERSION;
            changed = true;
        }
        Ok(changed)
    }

    /// Replaces the vault key pair: every field is re-encrypted to a new key
    /// and the vault key file to the current recipients. Run after removing
    /// a passkey or paper key so it cannot open new versions of the file.
    /// Older copies (e.g. in git history) stay readable with the old key.
    pub fn rotate(&mut self, old: &PrivateKey) -> Result<PrivateKey> {
        if let Some(pk) = self.legacy_passkeys().next() {
            bail!(
                "passkey \"{}\" has not unlocked the vault since the upgrade to version 2; \
                 unlock once with it (or remove it) first",
                pk.label
            );
        }
        if self.recipients().is_empty() {
            bail!("the vault would have no passkey or paper key left");
        }
        let old_public = self.public_key()?;
        let new = PrivateKey::generate()?;
        let new_public = new.public_key();
        let vault_id = self.file.vault_id.clone();
        let mut items = self.file.secrets.clone();
        for (name, item) in items.iter_mut() {
            if item.id.is_empty() {
                item.id = new_item_id();
            }
            let access = effective_access(old, &old_public, &vault_id, name, item)?;
            let mut fields = BTreeMap::new();
            for (field, sealed) in &item.fields {
                let opened = open_sealed(old, &old_public, &vault_id, name, item, field, sealed)
                    .with_context(|| format!("{name}.{field}"))?;
                fields.insert(
                    field.clone(),
                    crypto::seal_field(
                        &new_public,
                        &vault_id,
                        &item.id,
                        field,
                        access.as_str(),
                        opened.value.as_slice(),
                    )?,
                );
            }
            item.fields = fields;
        }
        self.file.secrets = items;
        self.file.public_key = crypto::b64(&new_public);
        self.reseal_vault_key(&new)?;
        self.file.version = VERSION;
        Ok(new)
    }
}

/// A decrypted field and what agents may do with it.
pub struct Opened {
    pub value: SecureBuf,
    /// The declared access if the field was sealed with it, otherwise
    /// [`AgentAccess::None`]: whoever can write the file can change the
    /// declaration, not the sealed binding. `ap1:`/`ap2:` fields carry no
    /// binding and count as closed until the next unlock reseals them.
    pub access: AgentAccess,
}

pub(crate) fn open_sealed(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    name: &str,
    item: &Item,
    field: &str,
    sealed: &str,
) -> Result<Opened, crypto::CryptoError> {
    let closed = |value| Opened {
        value,
        access: AgentAccess::None,
    };
    if crypto::is_v1_value(sealed) {
        return crypto::open_value(key, public, vault_id, name, sealed).map(closed);
    }
    if !crypto::is_v3_field(sealed) {
        return crypto::open_field_v2(key, public, vault_id, &item.id, field, sealed).map(closed);
    }
    let declared = item.agent_access();
    match crypto::open_field(
        key,
        public,
        vault_id,
        &item.id,
        field,
        declared.as_str(),
        sealed,
    ) {
        Ok(value) => Ok(Opened {
            value,
            access: declared,
        }),
        Err(first) => {
            let other = declared.other().as_str();
            crypto::open_field(key, public, vault_id, &item.id, field, other, sealed)
                .map(closed)
                .map_err(|_| first)
        }
    }
}

/// [`AgentAccess::Use`] only if `item` declares it and every field opens
/// with it.
pub(crate) fn effective_access(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    name: &str,
    item: &Item,
) -> Result<AgentAccess> {
    for (field, sealed) in &item.fields {
        let opened = open_sealed(key, public, vault_id, name, item, field, sealed)
            .with_context(|| format!("{name}.{field}"))?;
        if opened.access == AgentAccess::None {
            return Ok(AgentAccess::None);
        }
    }
    Ok(item.agent_access())
}

/// Parses a vault file of any supported version into the version 2 model.
pub fn parse(text: &str) -> Result<VaultFile> {
    let mut file: VaultFile = toml::from_str(text)?;
    match file.version {
        1 => {
            for item in file.secrets.values_mut() {
                let value = item
                    .value
                    .take()
                    .ok_or_else(|| anyhow!("version 1 secret without a value"))?;
                *item = Item {
                    description: item.description.take(),
                    fields: BTreeMap::from([("value".to_owned(), value)]),
                    ..Item::default()
                };
            }
            if file
                .passkeys
                .iter()
                .any(|p| p.wrapped_private_key.is_none())
            {
                bail!("version 1 passkey without a wrapped key");
            }
            // From here on it is a v2 vault with `ap1:` values in it; they
            // are read as they are and resealed on the next unlock.
            file.version = VERSION;
        }
        VERSION => {
            for (name, item) in &file.secrets {
                if item.value.is_some() {
                    bail!("{name}: `value` belongs in `fields`");
                }
                for field in item.fields.keys() {
                    validate_field_name(field)?;
                }
            }
        }
        v => {
            bail!("vault version {v} is not supported by this agentpass (it reads 1 and {VERSION})")
        }
    }
    Ok(file)
}

/// Field names: letters, digits, `_`, `.` and `-`, at most 64 characters.
pub fn validate_field_name(field: &str) -> Result<()> {
    if field.is_empty()
        || field.len() > 64
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        bail!("invalid field name {field:?}: use letters, digits, `_`, `.` and `-`");
    }
    Ok(())
}

pub fn write_atomic(path: &Path, file: &VaultFile) -> Result<()> {
    let body = toml::to_string(file).context("serialising vault")?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(DEFAULT_FILE),
        std::process::id()
    ));
    let result = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(HEADER.as_bytes())?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing vault {}", path.display()))
}

/// Exclusive lock for a load-modify-save of the vault at `path`, held until
/// the returned guard is dropped. Locks the vault's directory: the file
/// itself is replaced by rename on every save, so a lock on it would not
/// serialise writers.
pub fn lock_for_update(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let dir = path.parent().unwrap_or(Path::new("."));
    let f = std::fs::File::open(dir)
        .with_context(|| format!("opening {} to lock the vault", dir.display()))?;
    // SAFETY: valid fd owned by `f`.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("locking {}", dir.display()));
    }
    Ok(f)
}

/// Default vault name: the directory name, plus the file's prefix unless it
/// is the default `secrets` (`my-project`, `my-project/prod`).
pub fn default_name(path: &Path) -> String {
    let dir = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("agentpass");
    let file = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    match file.strip_suffix(SUFFIX) {
        Some(prefix) if !prefix.is_empty() && prefix != "secrets" => format!("{dir}/{prefix}"),
        _ => dir.to_owned(),
    }
}

/// Validates a vault name given by the user.
pub fn validate_vault_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        bail!("invalid vault name {name:?}: use 1 to 64 printable characters");
    }
    Ok(name.to_owned())
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Canonicalise the directory (the file itself may not exist yet).
    match (abs.parent(), abs.file_name()) {
        (Some(dir), Some(name)) if dir.exists() => Ok(dir.canonicalize()?.join(name)),
        _ => Ok(abs),
    }
}

/// `prod` → `prod.agentpass.toml`; paths ending in `.toml` are kept.
fn with_suffix(p: &Path) -> PathBuf {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.ends_with(".toml") {
        p.to_owned()
    } else {
        p.with_file_name(format!("{name}{SUFFIX}"))
    }
}

/// Several vaults in one directory: the user has to pick one with `--file`.
#[derive(Debug, thiserror::Error)]
#[error(
    "found {} vaults in {}: {}. Choose one with --file <path>, e.g. `agentpass --file {} …`",
    .files.len(),
    .dir.display(),
    .files.join(", "),
    .files[0]
)]
pub struct AmbiguousVault {
    pub dir: PathBuf,
    pub files: Vec<String>,
}

/// The vault in `dir`: its only `*.agentpass.toml` (or a legacy
/// `agentpass.toml`). Several vaults are an error, never a guess.
pub fn find_in_dir(dir: &Path) -> Result<Option<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("listing {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(SUFFIX) && n.len() > SUFFIX.len())
        })
        .collect();
    found.sort();
    match found.len() {
        0 => {
            let legacy = dir.join(LEGACY_FILE);
            Ok(legacy.is_file().then_some(legacy))
        }
        1 => Ok(found.pop()),
        _ => Err(AmbiguousVault {
            dir: dir.to_owned(),
            files: found
                .iter()
                .filter_map(|p| p.file_name()?.to_str().map(str::to_owned))
                .collect(),
        }
        .into()),
    }
}

/// Finds the vault.
///
/// * `--file` (or `AGENTPASS_FILE`): a path (relative to the current
///   directory), a directory containing exactly one vault, or a bare name
///   (`prod` → `prod.agentpass.toml`).
/// * Otherwise the `*.agentpass.toml` in the current directory, or in the
///   nearest parent that has one. More than one in that directory is an error
///   listing them.
pub fn locate(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_dir() {
            return match find_in_dir(p)? {
                Some(f) => absolute(&f),
                None => bail!("no *{SUFFIX} vault in {}", p.display()),
            };
        }
        let p = if p.is_file() {
            p.to_owned()
        } else {
            with_suffix(p)
        };
        if !p.is_file() {
            bail!("vault file {} does not exist", p.display());
        }
        return absolute(&p);
    }
    let cwd = std::env::current_dir()?;
    for dir in cwd.ancestors() {
        if let Some(f) = find_in_dir(dir)? {
            return absolute(&f);
        }
    }
    bail!(
        "no *{SUFFIX} vault found in {} or its parents; run `agentpass setup` or pass --file",
        cwd.display()
    )
}

/// Path for a new vault: `./secrets.agentpass.toml`, a directory (gets
/// `secrets.agentpass.toml`), a name (`prod` → `prod.agentpass.toml`) or a
/// full `<name>.agentpass.toml` path.
pub fn new_vault_path(explicit: Option<&Path>) -> Result<PathBuf> {
    let p = match explicit {
        None => PathBuf::from(DEFAULT_FILE),
        Some(p) if p.is_dir() => p.join(DEFAULT_FILE),
        Some(p) => with_suffix(p),
    };
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !name.ends_with(SUFFIX) || name.len() == SUFFIX.len() {
        bail!("vault files must be named <name>{SUFFIX} (got {name:?})");
    }
    absolute(&p)
}

/// Secret names: `/`-separated segments (folders), e.g. `production/DB_PASSWORD`.
/// Each segment uses letters, digits, `_`, `.` and `-` and must not start
/// with `.` or `-`.
pub fn validate_key_name(key: &str) -> Result<()> {
    let segment_ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            && !s.starts_with(['.', '-'])
    };
    if key.len() <= 128 && key.split('/').all(segment_ok) {
        Ok(())
    } else {
        bail!(
            "invalid secret name {key:?}: use letters, digits, '_', '.', '-', and '/' for folders \
             (e.g. production/DB_PASSWORD; max 128 chars)"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PrivateKey;

    const PRF: [u8; 32] = [1; 32];

    /// A version 2 vault with one passkey (`cred`, PRF all ones).
    fn new_vault(dir: &Path) -> (Vault, PrivateKey) {
        let key = PrivateKey::generate().unwrap();
        let recipient = crypto::passkey_identity(&PRF, "cred")
            .unwrap()
            .to_public()
            .to_string();
        let mut file = VaultFile::new("01TEST".into(), "test".into(), &key);
        file.passkeys.push(PasskeyEntry {
            label: "test".into(),
            credential_id: "cred".into(),
            prf_salt: "salt".into(),
            recipient: Some(recipient),
            wrapped_private_key: None,
            created: None,
        });
        let path = dir.join(DEFAULT_FILE);
        let mut v = Vault {
            path: absolute(&path).unwrap(),
            file,
        };
        v.reseal_vault_key(&key).unwrap();
        v.save().unwrap();
        (Vault::load(&path).unwrap(), key)
    }

    /// A version 1 file as agentpass 0.5 wrote it, with two passkeys.
    fn v1_vault(dir: &Path) -> (PathBuf, PrivateKey) {
        let key = PrivateKey::generate().unwrap();
        let public = key.public_key();
        let wrap =
            |cred: &str, prf: &[u8]| crypto::wrap_private_key(&key, prf, "01OLD", cred).unwrap();
        let seal = |name: &str, v: &[u8]| crypto::seal_value(&public, "01OLD", name, v).unwrap();
        let text = format!(
            "version = 1\nvault_id = \"01OLD\"\nname = \"old\"\npublic_key = \"{}\"\n\n\
             [[passkeys]]\nlabel = \"one\"\ncredential_id = \"c1\"\nprf_salt = \"s1\"\nwrapped_private_key = \"{}\"\n\n\
             [[passkeys]]\nlabel = \"two\"\ncredential_id = \"c2\"\nprf_salt = \"s2\"\nwrapped_private_key = \"{}\"\n\n\
             [secrets.API_TOKEN]\ndescription = \"the token\"\nvalue = \"{}\"\n\n\
             [secrets.\"prod/DB\"]\nvalue = \"{}\"\n",
            crypto::b64(&public),
            wrap("c1", &[1; 32]),
            wrap("c2", &[2; 32]),
            seal("API_TOKEN", b"tok"),
            seal("prod/DB", b"db-pass"),
        );
        let path = dir.join(DEFAULT_FILE);
        std::fs::write(&path, text).unwrap();
        (path, key)
    }

    fn open(v: &Vault, key: &PrivateKey, name: &str, field: &str) -> Vec<u8> {
        v.open_field(key, name, field)
            .unwrap()
            .value
            .as_slice()
            .to_vec()
    }

    #[test]
    fn file_is_readable_toml_with_only_fields_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_secret("GITHUB_TOKEN", b"ghp_supersecret", Some("CI token".into()))
            .unwrap();
        v.set_field("github", "password", b"pw-secret").unwrap();
        v.set_meta(
            "github",
            ItemMeta {
                kind: Some(ItemType::Login),
                url: Some("https://github.com".into()),
                username: Some("ops@example.com".into()),
                labels: Some(vec!["dev".into(), "dev".into(), " ci ".into()]),
                ..Default::default()
            },
        )
        .unwrap();
        v.save().unwrap();
        let text = std::fs::read_to_string(&v.path).unwrap();
        assert!(text.starts_with("# agentpass vault"));
        assert!(text.contains("version = 2"));
        assert!(text.contains("[items.GITHUB_TOKEN]"));
        assert!(text.contains("description = \"CI token\""));
        assert!(text.contains("url = \"https://github.com\""));
        assert!(text.contains("username = \"ops@example.com\""));
        assert!(text.contains("type = \"login\""));
        for secret in ["ghp_supersecret", "pw-secret"] {
            assert!(!text.contains(secret));
        }
        let v2 = Vault::load(&v.path).unwrap();
        assert_eq!(v2.file.secrets["github"].labels, vec!["dev", "ci"]);
        assert_eq!(open(&v2, &key, "GITHUB_TOKEN", "value"), b"ghp_supersecret");
        assert_eq!(open(&v2, &key, "github", "password"), b"pw-secret");
        assert_eq!(v2.file.secrets["github"].primary_field(), "password");
    }

    #[test]
    fn set_keeps_description_unless_given() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, _) = new_vault(dir.path());
        v.set_secret("A", b"1", Some("first".into())).unwrap();
        v.set_secret("A", b"2", None).unwrap();
        assert_eq!(v.file.secrets["A"].description.as_deref(), Some("first"));
        v.set_secret("A", b"3", Some(String::new())).unwrap();
        assert_eq!(v.file.secrets["A"].description, None);
    }

    #[test]
    fn set_secret_writes_the_items_main_field() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_meta(
            "card",
            ItemMeta {
                kind: Some(ItemType::Card),
                ..Default::default()
            },
        )
        .unwrap();
        v.set_secret("card", b"4111", None).unwrap();
        assert_eq!(open(&v, &key, "card", "number"), b"4111");
        assert_eq!(v.file.secrets["card"].agent_access(), AgentAccess::None);
        v.set_meta(
            "card",
            ItemMeta {
                agents: Some(AgentAccess::Use),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(v.file.secrets["card"].agent_access(), AgentAccess::Use);
    }

    #[test]
    fn renaming_keeps_fields_readable_without_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_secret("A", b"x", None).unwrap();
        let item = v.file.secrets.remove("A").unwrap();
        v.file.secrets.insert("B".into(), item);
        assert_eq!(open(&v, &key, "B", "value"), b"x");
        // Moving a field to another item or field is detected.
        let sealed = v.file.secrets["B"].fields["value"].clone();
        v.set_secret("C", b"y", None).unwrap();
        v.file
            .secrets
            .get_mut("C")
            .unwrap()
            .fields
            .insert("value".into(), sealed.clone());
        assert!(v.open_field(&key, "C", "value").is_err());
        v.file
            .secrets
            .get_mut("B")
            .unwrap()
            .fields
            .insert("other".into(), sealed);
        assert!(v.open_field(&key, "B", "other").is_err());
    }

    #[test]
    fn passkeys_and_paper_keys_unlock_and_others_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        assert_eq!(
            v.unlock_with_passkey("cred", &PRF).unwrap().expose(),
            key.expose()
        );
        assert!(v.unlock_with_passkey("cred", &[9; 32]).is_err());
        assert!(v.unlock_with_passkey("nope", &PRF).is_err());
        let paper = age::x25519::Identity::generate();
        v.file.recovery.push(RecoveryEntry {
            label: "safe".into(),
            recipient: paper.to_public().to_string(),
            created: None,
        });
        assert!(v.unlock_with_identity(&paper).is_err(), "not yet resealed");
        v.reseal_vault_key(&key).unwrap();
        assert_eq!(
            v.unlock_with_identity(&paper).unwrap().expose(),
            key.expose()
        );
        assert_eq!(
            v.unlock_with_passkey("cred", &PRF).unwrap().expose(),
            key.expose()
        );
    }

    #[test]
    fn version_1_loads_and_upgrades_without_data_loss() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = v1_vault(dir.path());
        let mut v = Vault::load(&path).unwrap();
        // In memory: items with the v1 value as `fields.value`.
        assert_eq!(v.file.secrets.len(), 2);
        let api = &v.file.secrets["API_TOKEN"];
        assert!(api.id.is_empty());
        assert_eq!(api.kind, ItemType::Secret);
        assert_eq!(api.description.as_deref(), Some("the token"));
        assert_eq!(open(&v, &key, "API_TOKEN", "value"), b"tok");
        // Both v1 passkeys still unlock.
        let unlocked = v.unlock_with_passkey("c1", &[1; 32]).unwrap();
        assert_eq!(unlocked.expose(), key.expose());
        assert!(v.unlock_with_passkey("c2", &[2; 32]).is_ok());
        // Writing while locked works on the v1 data.
        v.set_secret("NEW", b"added-locked", None).unwrap();
        v.save().unwrap();
        let mut v = Vault::load(&path).unwrap();
        assert_eq!(v.file.version, VERSION);
        assert_eq!(open(&v, &key, "API_TOKEN", "value"), b"tok");
        assert_eq!(open(&v, &key, "NEW", "value"), b"added-locked");
        // Values from before the access was sealed in stay closed to agents
        // until an unlock reseals them with what the file declares.
        let access = |v: &Vault, name: &str| v.open_field(&key, name, "value").unwrap().access;
        assert_eq!(access(&v, "API_TOKEN"), AgentAccess::None);
        assert_eq!(access(&v, "NEW"), AgentAccess::Use);

        // Unlocking with passkey one upgrades it and every value.
        assert!(v.upgrade(&unlocked, Some(("c1", &[1; 32]))).unwrap());
        v.save().unwrap();
        let mut v = Vault::load(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("ap1:"));
        assert!(text.contains("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(v.file.secrets.values().all(|i| !i.id.is_empty()));
        let one = v.passkey("c1").unwrap();
        assert!(one.recipient.is_some() && one.wrapped_private_key.is_none());
        let two = v.passkey("c2").unwrap();
        assert!(two.recipient.is_none() && two.wrapped_private_key.is_some());
        for (name, plain) in [
            ("API_TOKEN", &b"tok"[..]),
            ("prod/DB", b"db-pass"),
            ("NEW", b"added-locked"),
        ] {
            assert_eq!(open(&v, &key, name, "value"), plain);
            assert_eq!(access(&v, name), AgentAccess::Use);
        }
        assert!(v.unlock_with_passkey("c1", &[1; 32]).is_ok());
        assert!(v.unlock_with_passkey("c2", &[2; 32]).is_ok());
        // Nothing left to do for passkey one; passkey two upgrades later.
        assert!(!v.upgrade(&key, Some(("c1", &[1; 32]))).unwrap());
        // Rotation waits for every v1 passkey.
        assert!(v.clone().rotate(&key).is_err());
        assert!(v.upgrade(&key, Some(("c2", &[2; 32]))).unwrap());
        assert_eq!(v.legacy_passkeys().count(), 0);
        assert!(v.unlock_with_passkey("c2", &[2; 32]).is_ok());
    }

    #[test]
    fn rotation_locks_out_removed_recipients() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_secret("A", b"a", None).unwrap();
        v.set_field("A", "extra", b"e").unwrap();
        let paper = age::x25519::Identity::generate();
        v.file.recovery.push(RecoveryEntry {
            label: "safe".into(),
            recipient: paper.to_public().to_string(),
            created: None,
        });
        v.reseal_vault_key(&key).unwrap();
        let old_public = v.public_key().unwrap();
        // Remove the passkey: only the paper key is left.
        v.file.passkeys.clear();
        let new = v.rotate(&key).unwrap();
        assert_ne!(v.public_key().unwrap(), old_public);
        assert_eq!(new.public_key(), v.public_key().unwrap());
        assert!(v.unlock_with_passkey("cred", &PRF).is_err());
        let identity = crypto::passkey_identity(&PRF, "cred").unwrap();
        assert!(v.unlock_with_identity(&identity).is_err());
        assert_eq!(
            v.unlock_with_identity(&paper).unwrap().expose(),
            new.expose()
        );
        assert_eq!(open(&v, &new, "A", "value"), b"a");
        assert_eq!(open(&v, &new, "A", "extra"), b"e");
        assert!(v.open_field(&key, "A", "value").is_err());
        // The last recipient cannot be removed.
        v.file.recovery.clear();
        assert!(v.rotate(&new).is_err());
    }

    #[test]
    fn rejects_unknown_versions_and_bad_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, _) = new_vault(dir.path());
        v.set_secret("A", b"x", None).unwrap();
        v.save().unwrap();
        let text = std::fs::read_to_string(&v.path).unwrap();
        std::fs::write(&v.path, text.replace("version = 2", "version = 3")).unwrap();
        assert!(Vault::load(&v.path).is_err());
        std::fs::write(
            &v.path,
            text.replace("[items.A.fields]\nvalue", "[items.A.fields]\n\"a b\""),
        )
        .unwrap();
        assert!(Vault::load(&v.path).is_err());
        assert!(validate_field_name("password").is_ok());
        assert!(validate_field_name("").is_err());
        assert!(validate_field_name("a/b").is_err());
    }

    #[test]
    fn locate_walks_up() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = new_vault(dir.path());
        let sub = dir.path().join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&sub).unwrap();
        let found = locate(None);
        std::env::set_current_dir(prev).unwrap();
        assert_eq!(found.unwrap(), v.path);
        assert_eq!(locate(Some(dir.path())).unwrap(), v.path);
    }

    #[test]
    fn several_vaults_in_one_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = new_vault(dir.path());
        let prod = dir.path().join("prod.agentpass.toml");
        std::fs::copy(&v.path, &prod).unwrap();
        // Several vaults: never guess, list them.
        let err = locate(Some(dir.path())).unwrap_err();
        let amb = err
            .downcast_ref::<AmbiguousVault>()
            .expect("ambiguous error");
        assert_eq!(
            amb.files,
            vec!["prod.agentpass.toml", "secrets.agentpass.toml"]
        );
        assert!(err.to_string().contains("--file"));
        // A bare name selects <name>.agentpass.toml.
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        let by_name = locate(Some(Path::new("prod")));
        std::env::set_current_dir(prev).unwrap();
        assert_eq!(by_name.unwrap(), absolute(&prod).unwrap());
        std::fs::remove_file(&v.path).unwrap();
        let other = dir.path().join("dev.agentpass.toml");
        std::fs::copy(&prod, &other).unwrap();
        assert!(
            locate(Some(dir.path())).is_err(),
            "ambiguous without a default"
        );
    }

    #[test]
    fn names_and_new_paths() {
        assert_eq!(
            default_name(Path::new("/x/proj/secrets.agentpass.toml")),
            "proj"
        );
        assert_eq!(
            default_name(Path::new("/x/proj/prod.agentpass.toml")),
            "proj/prod"
        );
        let dir = tempfile::tempdir().unwrap();
        let base = absolute(dir.path()).unwrap();
        assert_eq!(
            new_vault_path(Some(dir.path())).unwrap(),
            base.join(DEFAULT_FILE)
        );
        assert_eq!(
            new_vault_path(Some(&dir.path().join("prod"))).unwrap(),
            base.join("prod.agentpass.toml")
        );
        assert!(new_vault_path(Some(&dir.path().join("x.toml"))).is_err());
        assert!(new_vault_path(Some(&dir.path().join(".agentpass.toml"))).is_err());
        assert!(validate_vault_name("  my vault ").unwrap() == "my vault");
        assert!(validate_vault_name("").is_err());
    }

    #[test]
    fn legacy_files_without_name_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = new_vault(dir.path());
        let legacy = dir.path().join("agentpass.toml");
        let text = std::fs::read_to_string(&v.path)
            .unwrap()
            .replace("name = \"test\"\n", "");
        std::fs::write(&legacy, text).unwrap();
        std::fs::remove_file(&v.path).unwrap();
        let found = locate(Some(dir.path())).unwrap();
        assert_eq!(found, absolute(&legacy).unwrap());
        let loaded = Vault::load(&found).unwrap();
        assert!(!loaded.name().is_empty());
    }

    #[test]
    fn key_names() {
        for ok in [
            "A",
            "GITHUB_TOKEN",
            "db.password",
            "x-1",
            "production/DB",
            "a/b/c",
        ] {
            validate_key_name(ok).unwrap();
        }
        for bad in [
            "",
            ".a",
            "-a",
            "a b",
            "a=b",
            "ä",
            "/a",
            "a/",
            "a//b",
            "a/.b",
            &"x".repeat(129),
        ] {
            assert!(validate_key_name(bad).is_err(), "{bad}");
        }
    }
}
