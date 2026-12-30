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
    /// People whose identity ([`crate::identity`]) opens the vault: the
    /// vault key file is encrypted to their recipients as well.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberEntry>,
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
            members: Vec::new(),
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
    /// Whose passkey this is (one of the vault's `owners`). In a private
    /// vault every passkey belongs to its one owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryEntry {
    pub label: String,
    /// age recipient (`age1…`) of the paper key.
    pub recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberEntry {
    /// Who it is (the name of their identity, like an owner handle).
    pub name: String,
    /// age recipient (`age1…`) of their identity.
    pub recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<String>,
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

    /// What an item without an `agents` line means: cards are for people only
    /// unless allowed explicitly. Part of the file format; what a new item
    /// gets is [`ItemType::new_item_agents`].
    pub fn default_agents(self) -> AgentAccess {
        match self {
            ItemType::Card => AgentAccess::None,
            _ => AgentAccess::Use,
        }
    }

    /// What agents may do with a new item called `name` unless told
    /// otherwise: a website login fills into its own site but is never read,
    /// and banks, payment services and logins without a site stay closed.
    pub fn new_item_agents(self, name: &str, url: Option<&str>) -> AgentAccess {
        use crate::site;
        match (self, url) {
            (ItemType::Login, Some(url))
                if site::origin(url).is_some() && !site::is_finance(url, name) =>
            {
                AgentAccess::Fill
            }
            (ItemType::Login, _) => AgentAccess::None,
            _ => self.default_agents(),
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

/// What agents may do with an item's fields through the daemon. Bound into
/// every `ap3:` field, so editing the declaration in the file can narrow an
/// item's access but never widen it (see [`Opened::access`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentAccess {
    /// Read the values (`get`, `run`).
    Use,
    /// Only have the daemon fill them into a page whose address matches the
    /// item's signed URL; agents never see the values.
    Fill,
    None,
}

impl AgentAccess {
    pub const ALL: [AgentAccess; 3] = [AgentAccess::Use, AgentAccess::Fill, AgentAccess::None];

    fn rank(self) -> u8 {
        match self {
            AgentAccess::None => 0,
            AgentAccess::Fill => 1,
            AgentAccess::Use => 2,
        }
    }

    /// Whether this access includes `need` (`Use` includes `Fill`).
    pub fn allows(self, need: AgentAccess) -> bool {
        self.rank() >= need.rank()
    }

    /// The narrower of the two.
    pub fn min(self, other: AgentAccess) -> AgentAccess {
        if self.rank() <= other.rank() {
            self
        } else {
            other
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AgentAccess::Use => "use",
            AgentAccess::Fill => "fill",
            AgentAccess::None => "none",
        }
    }
}

impl std::str::FromStr for AgentAccess {
    type Err = anyhow::Error;
    /// `get`/`run` and `deny` are the names the CLI uses for `use` and `none`.
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "use" | "get" | "run" => Ok(AgentAccess::Use),
            "fill" => Ok(AgentAccess::Fill),
            "none" | "deny" => Ok(AgentAccess::None),
            _ => bail!("unknown agent access {s:?} (use, fill or none)"),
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
    /// Signature over the metadata that matters for access (type, URL,
    /// username, agent access), made with the vault key
    /// ([`crypto::meta_mac`]). Missing or not matching: the item counts as
    /// unverified (see [`Vault::settle_item`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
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

    /// [`ItemType::new_item_agents`] for this item under `name`.
    pub fn new_item_agents(&self, name: &str) -> AgentAccess {
        self.kind.new_item_agents(name, self.url.as_deref())
    }

    /// Declares what agents may do; values are not resealed.
    pub fn declare_agents(&mut self, access: AgentAccess) {
        self.agents = (access != self.kind.default_agents()).then_some(access);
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
            item.declare_agents(a);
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
        // Sealed with the declared access even if the declaration was forged:
        // the value is the writer's own, and reading other fields still needs
        // a valid signature (see `open_sealed`).
        let access = item.agent_access();
        let sealed =
            crypto::seal_field(&public, &vault_id, &item.id, field, access.as_str(), value)?;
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

    /// Adds a new item. Needs no private key, so it works while the vault is
    /// locked: the values are sealed to the vault's public key. It never
    /// replaces anything: a taken name is refused, and nothing is changed on
    /// an error.
    pub fn create_item(
        &mut self,
        name: &str,
        meta: ItemMeta,
        values: &[(&str, &[u8])],
    ) -> Result<()> {
        validate_key_name(name)?;
        if self.file.secrets.contains_key(name) {
            bail!("{name} already exists in vault {}", self.name());
        }
        if values.is_empty() {
            bail!("{name}: a new item needs a value");
        }
        let given = meta.agents.is_some();
        // The access the values are sealed with comes from the metadata, so
        // that goes first.
        let made = self.set_meta(name, meta).and_then(|()| {
            if let Some(item) = self.file.secrets.get_mut(name).filter(|_| !given) {
                item.declare_agents(item.new_item_agents(name));
            }
            values.iter().try_for_each(|(field, value)| {
                if value.is_empty() {
                    bail!("{name}.{field}: the value is empty");
                }
                self.set_field(name, field, value)
            })
        });
        if made.is_err() {
            self.file.secrets.remove(name);
        }
        made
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

    /// What agents may do with an item: the declared access, narrowed to
    /// what every field was sealed with.
    pub fn effective_access(&self, key: &PrivateKey, name: &str) -> Result<AgentAccess> {
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        effective_access(key, &self.public_key()?, self.id(), name, item)
    }

    /// Sets an item's agent access, reseals every field with it and signs
    /// the item. Opening an item to agents needs the private key, so it
    /// cannot be done by editing the file; the daemon does it only after a
    /// person confirmed it with a passkey (this also accepts the item's
    /// metadata as it is).
    pub fn reseal_item(&mut self, key: &PrivateKey, name: &str, access: AgentAccess) -> Result<()> {
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        let opened = open_all(key, &public, &vault_id, name, item)?;
        let mut next = item.clone();
        let fresh = next.id.is_empty();
        if fresh {
            next.id = new_item_id();
        }
        reseal_fields(&public, &vault_id, &mut next, &opened, access, fresh)?;
        sign_item(key, &vault_id, &mut next);
        self.file.secrets.insert(name.to_owned(), next);
        Ok(())
    }

    /// Every field of an item, decrypted (for moving it to another vault).
    pub fn open_values(&self, key: &PrivateKey, name: &str) -> Result<Vec<(String, SecureBuf)>> {
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        let opened = open_all(key, &self.public_key()?, self.id(), name, item)?;
        Ok(opened.into_iter().map(|(f, v, _)| (f, v)).collect())
    }

    /// Adds an item with `template`'s metadata and `values` under a new id,
    /// sealed for `access` and signed. Fails if `name` is taken.
    pub fn insert_item(
        &mut self,
        key: &PrivateKey,
        name: &str,
        template: &Item,
        values: &[(String, SecureBuf)],
        access: AgentAccess,
    ) -> Result<()> {
        validate_key_name(name)?;
        if self.file.secrets.contains_key(name) {
            bail!("{name} already exists in vault {}", self.name());
        }
        let mut item = template.clone();
        item.id = new_item_id();
        item.fields.clear();
        item.sig = None;
        item.agents = Some(access);
        self.file.secrets.insert(name.to_owned(), item);
        for (field, value) in values {
            self.set_field(name, field, value.as_slice())?;
        }
        self.reseal_item(key, name, access)
    }

    /// Accepts an item's metadata as it is (after a person confirmed it):
    /// reseals its fields with the declared access and signs it.
    pub fn accept_item(&mut self, key: &PrivateKey, name: &str) -> Result<()> {
        let access = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?
            .agent_access();
        self.reseal_item(key, name, access)
    }

    /// Whether an item's metadata is signed with the vault key.
    pub fn item_status(&self, key: &PrivateKey, name: &str) -> Result<MetaCheck> {
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        let opened = open_all(key, &self.public_key()?, self.id(), name, item)?;
        let seals: Vec<Seal> = opened.into_iter().map(|(_, _, s)| s).collect();
        Ok(item_check(key, self.id(), item, &seals))
    }

    /// Items whose metadata is not signed with the vault key.
    pub fn unverified(&self, key: &PrivateKey) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for name in self.file.secrets.keys() {
            if self.item_status(key, name)? != MetaCheck::Valid {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    /// Brings one item in line with what its signature proves, and signs it
    /// where that is safe. Returns whether it changed.
    ///
    /// - Signed: the declared access, closed if a field was closed while
    ///   locked; fields sealed otherwise (a value stored without the key is
    ///   sealed closed) are resealed.
    /// - Not signed, but `trust_declared` (the vault was never signed, see
    ///   [`Vault::meta_state`]): the declaration, narrowed to the narrowest
    ///   access a field is sealed with. Signed.
    /// - Never signed (stored without the key): the declared access only if
    ///   every field is sealed with it (nothing an agent could not already
    ///   do), then signed.
    /// - Otherwise (a signature that does not match): closed and left
    ///   unverified until a person accepts it.
    pub fn settle_item(
        &mut self,
        key: &PrivateKey,
        name: &str,
        trust_declared: bool,
    ) -> Result<bool> {
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let item = self
            .file
            .secrets
            .get(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        let opened = open_all(key, &public, &vault_id, name, item)?;
        let seals: Vec<Seal> = opened.iter().map(|(_, _, s)| s.clone()).collect();
        let check = item_check(key, &vault_id, item, &seals);
        let declared = item.agent_access();
        let any_closed = seals.iter().any(|s| matches!(s, Seal::Closed { .. }));
        let (target, sign) = match check {
            MetaCheck::Valid if any_closed => (AgentAccess::None, true),
            MetaCheck::Valid => (declared, true),
            MetaCheck::Missing if trust_declared => {
                let target = if any_closed {
                    AgentAccess::None
                } else {
                    seals.iter().fold(declared, |acc, s| match s {
                        Seal::Sealed(a) => acc.min(*a),
                        _ => acc,
                    })
                };
                (target, true)
            }
            MetaCheck::Missing
                if declared != AgentAccess::None
                    && seals.iter().all(|s| *s == Seal::Sealed(declared)) =>
            {
                (declared, true)
            }
            _ => (AgentAccess::None, false),
        };
        let mut next = item.clone();
        let fresh = next.id.is_empty();
        if fresh {
            next.id = new_item_id();
        }
        reseal_fields(&public, &vault_id, &mut next, &opened, target, fresh)?;
        if sign {
            sign_item(key, &vault_id, &mut next);
        }
        let changed = next != *item;
        if changed {
            self.file.secrets.insert(name.to_owned(), next);
        }
        Ok(changed)
    }

    /// [`Vault::settle_item`] for every item. Returns whether anything changed.
    pub fn settle(&mut self, key: &PrivateKey) -> Result<bool> {
        let trust = self.trusts_declared(key);
        let names: Vec<String> = self.file.secrets.keys().cloned().collect();
        let mut changed = false;
        for name in names {
            changed |= self.settle_item(key, &name, trust)?;
        }
        Ok(changed)
    }

    /// Whether unsigned items keep their declared access when settled: only
    /// in a vault that was never signed (no metadata digest, no item
    /// signature), i.e. one from before signed metadata.
    pub fn trusts_declared(&self, key: &PrivateKey) -> bool {
        self.meta_state(key) == MetaCheck::Missing
            && self.file.secrets.values().all(|i| i.sig.is_none())
    }

    /// Closes an item to agents without the vault key: every field is
    /// wrapped once more ([`crypto::close_field`]) under a new item id, so
    /// restoring the old `agents` line (or signature) does not reopen it.
    /// The next unlock reseals the fields as closed.
    pub fn close_item(&mut self, name: &str) -> Result<()> {
        let public = self.public_key()?;
        let vault_id = self.file.vault_id.clone();
        let item = self
            .file
            .secrets
            .get_mut(name)
            .ok_or_else(|| anyhow!("no item named {name:?}"))?;
        // Closed fields stay closed whatever is declared.
        if !item.fields.values().all(|s| crypto::is_closed_field(s)) {
            let new_id = new_item_id();
            for (field, sealed) in item.fields.iter_mut() {
                *sealed =
                    crypto::close_field(&public, &vault_id, &new_id, field, &item.id, sealed)?;
            }
            item.id = new_id;
        }
        item.agents =
            (item.kind.default_agents() != AgentAccess::None).then_some(AgentAccess::None);
        Ok(())
    }

    /// The vault metadata the vault key file vouches for: key, scope,
    /// owners and everyone who can open it. Labels and the name are left
    /// out (they change nothing about access).
    fn meta_parts(&self) -> Vec<String> {
        let f = &self.file;
        let mut parts = vec![
            "vault".to_owned(),
            f.vault_id.clone(),
            f.public_key.clone(),
            f.scope.map_or("", Scope::as_str).to_owned(),
            format!("owners {}", f.owners.len()),
        ];
        parts.extend(f.owners.iter().cloned());
        let mut passkeys: Vec<&PasskeyEntry> = f.passkeys.iter().collect();
        passkeys.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
        parts.push(format!("passkeys {}", passkeys.len()));
        for p in passkeys {
            parts.push(p.credential_id.clone());
            parts.push(p.prf_salt.clone());
            parts.push(p.recipient.clone().unwrap_or_default());
            parts.push(p.owner.clone().unwrap_or_default());
        }
        let mut recovery: Vec<&str> = f.recovery.iter().map(|r| r.recipient.as_str()).collect();
        recovery.sort_unstable();
        parts.push(format!("recovery {}", recovery.len()));
        parts.extend(recovery.into_iter().map(str::to_owned));
        // Only when there are members, so the digests of vaults written
        // before members existed stay valid.
        if !f.members.is_empty() {
            let mut members: Vec<&MemberEntry> = f.members.iter().collect();
            members.sort_by(|a, b| a.recipient.cmp(&b.recipient));
            parts.push(format!("members {}", members.len()));
            for m in members {
                parts.push(m.name.clone());
                parts.push(m.recipient.clone());
            }
        }
        parts
    }

    fn meta_digest(&self) -> [u8; crypto::DIGEST_LEN] {
        let parts = self.meta_parts();
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        crypto::meta_digest(&refs)
    }

    /// Whether the vault metadata matches the digest in the vault key file.
    /// Only `Valid` lets the daemon re-encrypt the vault key on its own: a
    /// recipient added by editing the file would otherwise get the key.
    pub fn meta_state(&self, key: &PrivateKey) -> MetaCheck {
        let Some(armored) = self.file.vault_key.as_deref() else {
            return MetaCheck::Missing;
        };
        match crypto::vault_key_digest(armored, key) {
            None => MetaCheck::Missing,
            Some(d) if d == self.meta_digest() => MetaCheck::Valid,
            Some(_) => MetaCheck::Invalid,
        }
    }

    /// Scope and owners hold: a private vault has one owner and opens only
    /// with that owner's passkeys; in a shared vault with owners, every
    /// passkey with an owner belongs to one of them.
    pub fn check_owners(&self) -> Result<()> {
        let f = &self.file;
        for o in &f.owners {
            if !valid_owner(o) {
                bail!("owners: at most 64 printable characters each");
            }
        }
        if f.scope == Some(Scope::Private) && f.owners.len() != 1 {
            bail!("a private vault has exactly one owner");
        }
        if f.owners.is_empty() {
            return Ok(());
        }
        for p in &f.passkeys {
            if let Some(o) = &p.owner {
                if !f.owners.contains(o) {
                    bail!(
                        "passkey \"{}\" belongs to {o}, who is not an owner of vault {}",
                        p.label,
                        f.name
                    );
                }
            }
        }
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

    /// Everyone the vault key file is encrypted to: v2 passkeys, paper keys
    /// and members' identities.
    pub fn recipients(&self) -> Vec<String> {
        self.file
            .passkeys
            .iter()
            .filter_map(|p| p.recipient.clone())
            .chain(self.file.recovery.iter().map(|r| r.recipient.clone()))
            .chain(self.file.members.iter().map(|m| m.recipient.clone()))
            .collect()
    }

    /// The member whose identity has `recipient`.
    pub fn member(&self, recipient: &str) -> Option<&MemberEntry> {
        self.file.members.iter().find(|m| m.recipient == recipient)
    }

    /// Checks a new member: a valid name (an owner when the vault has
    /// owners), an age recipient not already in the vault.
    pub fn check_member(&self, name: &str, recipient: &str) -> Result<()> {
        if !valid_owner(name) {
            bail!("member name: at most 64 printable characters");
        }
        crypto::parse_recipient(recipient)
            .map_err(|_| anyhow!("not an age X25519 recipient (age1…)"))?;
        if self.recipients().iter().any(|r| r == recipient) {
            bail!("this identity already opens vault {}", self.name());
        }
        if self.file.members.iter().any(|m| m.name == name) {
            bail!("vault {} already has a member called {name}", self.name());
        }
        if !self.file.owners.is_empty() && !self.file.owners.iter().any(|o| o == name) {
            bail!(
                "{name} is not an owner of vault {}; add them with `agentpass name --owner` first",
                self.name()
            );
        }
        Ok(())
    }

    /// Adds a member and re-encrypts the vault key file to it. Only after a
    /// person confirmed it or [`Vault::meta_state`] was `Valid`.
    pub fn add_member(
        &mut self,
        key: &PrivateKey,
        name: &str,
        recipient: &str,
        added: Option<String>,
    ) -> Result<()> {
        self.check_member(name, recipient)?;
        self.file.members.push(MemberEntry {
            name: name.to_owned(),
            recipient: recipient.to_owned(),
            added,
        });
        self.reseal_vault_key(key)
    }

    /// Makes the identity `recipient` of `name` a member of a vault that is
    /// open with `key`, if the vault's keys are signed (`Valid`) and it fits
    /// ([`Vault::check_member`]). This is how vaults move to identities: the
    /// first unlock with a person's passkey adds their identity. Returns
    /// whether it was added.
    pub fn adopt_member(
        &mut self,
        key: &PrivateKey,
        name: &str,
        recipient: &str,
        added: Option<String>,
    ) -> Result<bool> {
        if self.member(recipient).is_some()
            || self.meta_state(key) != MetaCheck::Valid
            || self.check_member(name, recipient).is_err()
        {
            return Ok(false);
        }
        self.add_member(key, name, recipient, added)?;
        Ok(true)
    }

    /// Index of the member called `query` (or with that recipient).
    pub fn find_member(&self, query: &str) -> Result<usize> {
        self.file
            .members
            .iter()
            .position(|m| m.name == query || m.recipient == query)
            .ok_or_else(|| anyhow!("vault {} has no member {query:?}", self.name()))
    }

    /// Re-encrypts the vault key file to the current recipients, with the
    /// digest of the current metadata. Only after a person confirmed it or
    /// [`Vault::meta_state`] was `Valid` before the change.
    pub fn reseal_vault_key(&mut self, key: &PrivateKey) -> Result<()> {
        let recipients = self.recipients();
        let digest = self.meta_digest();
        self.file.vault_key = if recipients.is_empty() {
            None
        } else {
            Some(crypto::seal_vault_key(key, &recipients, &digest)?)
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
    /// `ap3:` fields and signatures ([`Vault::settle_item`]), the passkey
    /// `credential_id` (just used with `prf`) from a wrapped key to a
    /// recipient, and the vault key file. Returns whether anything changed.
    ///
    /// The vault key file is only re-encrypted when its metadata digest is
    /// valid (or for a version 1 file that has nothing but wrapped keys):
    /// otherwise the recipients in the file are unverified and a person
    /// accepts them first (`agentpass verify --accept`).
    pub fn upgrade(&mut self, key: &PrivateKey, passkey: Option<(&str, &[u8])>) -> Result<bool> {
        let state = self.meta_state(key);
        let mut changed = self.settle(key)?;
        if let Some((credential_id, prf)) = passkey {
            let only_wrapped = self.file.vault_key.is_none()
                && self.file.recovery.is_empty()
                && self.file.passkeys.iter().all(|p| p.recipient.is_none());
            let legacy = self
                .file
                .passkeys
                .iter()
                .position(|p| p.credential_id == credential_id && p.recipient.is_none());
            if let (Some(i), true) = (legacy, state == MetaCheck::Valid || only_wrapped) {
                let identity = crypto::passkey_identity(prf, credential_id)?;
                let pk = &mut self.file.passkeys[i];
                pk.recipient = Some(identity.to_public().to_string());
                pk.wrapped_private_key = None;
                self.reseal_vault_key(key)?;
                changed = true;
            }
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
    /// Signed items are signed again with the new key.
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
            let opened = open_all(old, &old_public, &vault_id, name, item)?;
            let seals: Vec<Seal> = opened.iter().map(|(_, _, s)| s.clone()).collect();
            let check = item_check(old, &vault_id, item, &seals);
            let declared = item.agent_access();
            let keep =
                check != MetaCheck::Invalid && seals.iter().all(|s| *s == Seal::Sealed(declared));
            let access = if keep { declared } else { AgentAccess::None };
            if item.id.is_empty() {
                item.id = new_item_id();
            }
            reseal_fields(&new_public, &vault_id, item, &opened, access, true)?;
            item.sig = None;
            if check == MetaCheck::Valid {
                sign_item(&new, &vault_id, item);
            }
        }
        self.file.secrets = items;
        self.file.public_key = crypto::b64(&new_public);
        self.reseal_vault_key(&new)?;
        self.file.version = VERSION;
        Ok(new)
    }
}

/// How a field is sealed: what it says about agent access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seal {
    /// `ap1:`/`ap2:`: no access bound in (version 1 and early version 2).
    Legacy,
    /// `ap3:` with the access bound in.
    Sealed(AgentAccess),
    /// Closed while the vault was locked ([`Vault::close_item`]);
    /// `signed_id` is the item id its signature was made for.
    Closed { signed_id: String },
}

/// Whether metadata carries a signature made with the vault key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaCheck {
    Valid,
    /// Never signed: written before signatures existed, or (for an item)
    /// created without the vault key.
    Missing,
    /// Changed without the vault key since it was signed.
    Invalid,
}

/// How often an item may be closed while locked before it has to be
/// unlocked once (each close wraps its fields again).
const MAX_CLOSED_DEPTH: usize = 8;

/// The parts of an item its signature covers. The name is not among them:
/// fields are bound to the item id, so renaming needs no key.
fn item_parts<'a>(
    vault_id: &'a str,
    item_id: &'a str,
    item: &'a Item,
    agents: AgentAccess,
) -> [&'a str; 7] {
    [
        "item",
        vault_id,
        item_id,
        item.kind.as_str(),
        item.url.as_deref().unwrap_or(""),
        item.username.as_deref().unwrap_or(""),
        agents.as_str(),
    ]
}

/// Checks an item's signature against its current id.
fn item_sig(key: &PrivateKey, vault_id: &str, item: &Item) -> MetaCheck {
    match &item.sig {
        None => MetaCheck::Missing,
        Some(sig) => {
            let parts = item_parts(vault_id, &item.id, item, item.agent_access());
            if crypto::verify_meta_mac(key, &parts, sig) {
                MetaCheck::Valid
            } else {
                MetaCheck::Invalid
            }
        }
    }
}

/// Like [`item_sig`], and for an item closed while locked (every field
/// [`Seal::Closed`]) also against the id it had when it was signed: closing
/// gives an item a new id but leaves its signature.
fn item_check(key: &PrivateKey, vault_id: &str, item: &Item, seals: &[Seal]) -> MetaCheck {
    let check = item_sig(key, vault_id, item);
    if check == MetaCheck::Valid || seals.is_empty() {
        return check;
    }
    let Seal::Closed { signed_id } = &seals[0] else {
        return check;
    };
    let Some(sig) = &item.sig else {
        return check;
    };
    let same = seals
        .iter()
        .all(|s| matches!(s, Seal::Closed { signed_id: i } if i == signed_id));
    let signed = same
        && AgentAccess::ALL
            .into_iter()
            .any(|a| crypto::verify_meta_mac(key, &item_parts(vault_id, signed_id, item, a), sig));
    if signed {
        MetaCheck::Valid
    } else {
        check
    }
}

fn sign_item(key: &PrivateKey, vault_id: &str, item: &mut Item) {
    let parts = item_parts(vault_id, &item.id, item, item.agent_access());
    item.sig = Some(crypto::meta_mac(key, &parts));
}

/// Decrypts a sealed field and tells how it is sealed. `item_id` and
/// `declared` are the item's; a closed field carries its earlier id inside.
#[allow(clippy::too_many_arguments)]
fn open_raw(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    name: &str,
    item_id: &str,
    declared: AgentAccess,
    field: &str,
    sealed: &str,
    depth: usize,
) -> Result<(SecureBuf, Seal), crypto::CryptoError> {
    if crypto::is_closed_field(sealed) {
        if depth >= MAX_CLOSED_DEPTH {
            return Err(crypto::CryptoError::Malformed);
        }
        let (old_id, inner) =
            crypto::open_closed_field(key, public, vault_id, item_id, field, sealed)?;
        let (value, seal) = open_raw(
            key,
            public,
            vault_id,
            name,
            &old_id,
            declared,
            field,
            &inner,
            depth + 1,
        )?;
        let signed_id = match seal {
            Seal::Closed { signed_id } => signed_id,
            _ => old_id,
        };
        return Ok((value, Seal::Closed { signed_id }));
    }
    if crypto::is_v1_value(sealed) {
        return crypto::open_value(key, public, vault_id, name, sealed).map(|v| (v, Seal::Legacy));
    }
    if !crypto::is_v3_field(sealed) {
        return crypto::open_field_v2(key, public, vault_id, item_id, field, sealed)
            .map(|v| (v, Seal::Legacy));
    }
    match crypto::open_field(
        key,
        public,
        vault_id,
        item_id,
        field,
        declared.as_str(),
        sealed,
    ) {
        Ok(value) => Ok((value, Seal::Sealed(declared))),
        Err(first) => AgentAccess::ALL
            .into_iter()
            .filter(|a| *a != declared)
            .find_map(|other| {
                crypto::open_field(
                    key,
                    public,
                    vault_id,
                    item_id,
                    field,
                    other.as_str(),
                    sealed,
                )
                .ok()
                .map(|v| (v, Seal::Sealed(other)))
            })
            .ok_or(first),
    }
}

/// Every field of `item`, decrypted, with how it is sealed.
fn open_all(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    name: &str,
    item: &Item,
) -> Result<Vec<(String, SecureBuf, Seal)>> {
    let declared = item.agent_access();
    item.fields
        .iter()
        .map(|(field, sealed)| {
            let (value, seal) = open_raw(
                key, public, vault_id, name, &item.id, declared, field, sealed, 0,
            )
            .with_context(|| format!("{name}.{field}"))?;
            Ok((field.clone(), value, seal))
        })
        .collect()
}

/// Seals every field again for `access` under `item.id` (where it is not
/// sealed like that already) and declares `access`.
fn reseal_fields(
    public: &[u8; KEY_LEN],
    vault_id: &str,
    item: &mut Item,
    opened: &[(String, SecureBuf, Seal)],
    access: AgentAccess,
    force: bool,
) -> Result<()> {
    for (field, value, seal) in opened {
        if !force && *seal == Seal::Sealed(access) {
            continue;
        }
        let sealed = crypto::seal_field(
            public,
            vault_id,
            &item.id,
            field,
            access.as_str(),
            value.as_slice(),
        )?;
        item.fields.insert(field.clone(), sealed);
    }
    item.declare_agents(access);
    Ok(())
}
/// A decrypted field and what agents may do with it.
pub struct Opened {
    pub value: SecureBuf,
    /// The narrower of the declared access and the one the field was sealed
    /// with ([`AgentAccess::None`] if the signature does not match): whoever
    /// can write the file can change the declaration, not the sealed binding. `ap1:`/`ap2:` fields carry no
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
    let declared = item.agent_access();
    let (value, seal) = open_raw(
        key, public, vault_id, name, &item.id, declared, field, sealed, 0,
    )?;
    let access = match seal {
        _ if item_sig(key, vault_id, item) == MetaCheck::Invalid => AgentAccess::None,
        Seal::Sealed(sealed) => declared.min(sealed),
        Seal::Legacy | Seal::Closed { .. } => AgentAccess::None,
    };
    Ok(Opened { value, access })
}

/// The declared access, narrowed to what every field opens with.
pub(crate) fn effective_access(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    name: &str,
    item: &Item,
) -> Result<AgentAccess> {
    let mut access = item.agent_access();
    for (field, sealed) in &item.fields {
        let opened = open_sealed(key, public, vault_id, name, item, field, sealed)
            .with_context(|| format!("{name}.{field}"))?;
        access = access.min(opened.access);
    }
    Ok(access)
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

/// Owner handles: 1 to 64 characters, no control characters.
pub fn valid_owner(owner: &str) -> bool {
    !owner.is_empty() && owner.chars().count() <= 64 && !owner.chars().any(char::is_control)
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
            owner: None,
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

    fn person() -> (PrivateKey, age::x25519::Identity, String) {
        let key = PrivateKey::generate().unwrap();
        let id = crypto::person_identity(&key).unwrap();
        let recipient = id.to_public().to_string();
        (key, id, recipient)
    }

    #[test]
    fn a_member_opens_the_vault_with_the_identity_and_loses_it_on_removal() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_secret("A", b"a", None).unwrap();
        // The digest of a vault without members is what older versions wrote.
        let before = v.meta_parts();
        assert!(!before.iter().any(|p| p.starts_with("members")));
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);

        let (_, philipp, philipp_r) = person();
        assert!(v.check_member("philipp", "nope").is_err());
        v.add_member(&key, "philipp", &philipp_r, None).unwrap();
        assert!(v.add_member(&key, "philipp", &philipp_r, None).is_err());
        v.save().unwrap();
        let mut v = Vault::load(&v.path).unwrap();
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);
        assert_eq!(
            v.unlock_with_identity(&philipp).unwrap().expose(),
            key.expose()
        );

        // A member written into the file by hand gets nothing and breaks
        // the signature, so nothing re-encrypts to it on its own.
        let (_, _, mallory_r) = person();
        let mut edited = Vault::load(&v.path).unwrap();
        edited.file.members.push(MemberEntry {
            name: "mallory".into(),
            recipient: mallory_r.clone(),
            added: None,
        });
        assert_eq!(edited.meta_state(&key), MetaCheck::Invalid);
        assert!(!edited.adopt_member(&key, "eve", &person().2, None).unwrap());

        // Removing a member rotates the key: the identity opens no more.
        let i = v.find_member("philipp").unwrap();
        v.file.members.remove(i);
        let new = v.rotate(&key).unwrap();
        assert!(v.unlock_with_identity(&philipp).is_err());
        assert_eq!(open(&v, &new, "A", "value"), b"a");
        assert!(v.find_member("philipp").is_err());
    }

    #[test]
    fn unlocking_adopts_the_identity_only_into_signed_vaults_and_owners() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        let (_, me, me_r) = person();
        assert!(v.adopt_member(&key, "leonard", &me_r, None).unwrap());
        assert!(
            !v.adopt_member(&key, "leonard", &me_r, None).unwrap(),
            "once"
        );
        assert_eq!(v.unlock_with_identity(&me).unwrap().expose(), key.expose());
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);

        // With owners, only an owner's identity joins.
        let dir2 = tempfile::tempdir().unwrap();
        let (mut owned, key2) = new_vault(dir2.path());
        owned.file.owners = vec!["philipp".into()];
        owned.reseal_vault_key(&key2).unwrap();
        assert!(!owned.adopt_member(&key2, "leonard", &me_r, None).unwrap());
        assert!(owned.adopt_member(&key2, "philipp", &me_r, None).unwrap());

        // A vault whose signature does not match its keys is left alone.
        let dir3 = tempfile::tempdir().unwrap();
        let (mut unsigned, key3) = new_vault(dir3.path());
        let recipients = unsigned.recipients();
        unsigned.file.vault_key =
            Some(crypto::seal_vault_key(&key3, &recipients, &[0; crypto::DIGEST_LEN]).unwrap());
        assert_eq!(unsigned.meta_state(&key3), MetaCheck::Invalid);
        assert!(!unsigned
            .adopt_member(&key3, "leonard", &me_r, None)
            .unwrap());
    }

    #[test]
    fn vaults_with_members_stay_readable_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        v.set_secret("A", b"a", None).unwrap();
        v.save().unwrap();
        // No members: the file has no `members` and keeps version 2.
        let text = std::fs::read_to_string(&v.path).unwrap();
        assert!(!text.contains("members"));
        assert!(text.contains("version = 2"));
        let (_, _, r) = person();
        v.add_member(&key, "philipp", &r, Some("2026-12-18T00:00:00Z".into()))
            .unwrap();
        v.save().unwrap();
        let text = std::fs::read_to_string(&v.path).unwrap();
        assert!(text.contains("[[members]]"));
        assert!(text.contains("version = 2"));
        // The passkey still opens it, and so do the fields.
        let v = Vault::load(&v.path).unwrap();
        let k = v.unlock_with_passkey("cred", &PRF).unwrap();
        assert_eq!(open(&v, &k, "A", "value"), b"a");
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

    fn access(v: &Vault, key: &PrivateKey, name: &str, field: &str) -> AgentAccess {
        v.open_field(key, name, field).unwrap().access
    }

    fn login(v: &mut Vault, name: &str) {
        v.set_meta(
            name,
            ItemMeta {
                kind: Some(ItemType::Login),
                url: Some("https://example.com".into()),
                username: Some("me".into()),
                ..Default::default()
            },
        )
        .unwrap();
        v.set_field(name, "password", b"pw").unwrap();
    }

    #[test]
    fn item_metadata_is_signed_and_edits_by_hand_close_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        login(&mut v, "site");
        // Stored without the key: open as declared, signed at the next unlock.
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::Use);
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Missing);
        assert!(!v.trusts_declared(&key));
        v.settle(&key).unwrap();
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Valid);
        assert!(v.unverified(&key).unwrap().is_empty());
        assert!(!v.settle(&key).unwrap(), "settling twice changes nothing");

        // Pointing the login at another site by editing the file.
        let signed = v.file.secrets["site"].clone();
        v.file.secrets.get_mut("site").unwrap().url = Some("https://evil.example".into());
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Invalid);
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        v.settle(&key).unwrap();
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        assert_eq!(v.unverified(&key).unwrap(), vec!["site".to_owned()]);
        // Restoring the old URL does not reopen it: the fields are closed now.
        v.file.secrets.get_mut("site").unwrap().url = signed.url.clone();
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        // A person accepts it as it is now (closed), then opens it again.
        v.accept_item(&key, "site").unwrap();
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Valid);
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        v.reseal_item(&key, "site", AgentAccess::Use).unwrap();
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::Use);
        assert_eq!(open(&v, &key, "site", "password"), b"pw");
    }

    #[test]
    fn values_stored_without_the_key_get_the_signed_access() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        login(&mut v, "site");
        v.settle(&key).unwrap();
        v.set_field("site", "otp", b"123").unwrap();
        v.set_secret("site", b"pw2", None).unwrap();
        assert_eq!(access(&v, &key, "site", "otp"), AgentAccess::Use);
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::Use);
        assert!(!v.settle(&key).unwrap());
        // A card stays closed; declaring it open by hand opens nothing.
        v.set_meta(
            "card",
            ItemMeta {
                kind: Some(ItemType::Card),
                ..Default::default()
            },
        )
        .unwrap();
        v.set_field("card", "number", b"4111").unwrap();
        // A closed item stored without the key waits for a person: its URL
        // and user name decide where a person's browser fills it in.
        v.settle(&key).unwrap();
        assert_eq!(v.unverified(&key).unwrap(), vec!["card".to_owned()]);
        v.accept_item(&key, "card").unwrap();
        assert_eq!(access(&v, &key, "card", "number"), AgentAccess::None);
        v.file.secrets.get_mut("card").unwrap().agents = Some(AgentAccess::Use);
        v.set_field("card", "cvc", b"123").unwrap();
        assert_eq!(access(&v, &key, "card", "number"), AgentAccess::None);
        assert_eq!(access(&v, &key, "card", "cvc"), AgentAccess::None);
        // The unlock puts back what was signed.
        v.settle(&key).unwrap();
        assert_eq!(access(&v, &key, "card", "cvc"), AgentAccess::None);
        assert!(v.unverified(&key).unwrap().is_empty());
    }

    #[test]
    fn closing_while_locked_cannot_be_undone_by_editing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        login(&mut v, "site");
        v.settle(&key).unwrap();
        let open_item = v.file.secrets["site"].clone();
        v.set_meta(
            "site",
            ItemMeta {
                agents: Some(AgentAccess::None),
                ..Default::default()
            },
        )
        .unwrap();
        v.close_item("site").unwrap();
        let closed = v.file.secrets["site"].clone();
        assert_ne!(closed.id, open_item.id);
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        // Restoring the `agents` line and the signature by hand.
        v.file.secrets.get_mut("site").unwrap().agents = open_item.agents;
        assert_eq!(access(&v, &key, "site", "password"), AgentAccess::None);
        // ... and the old id: the fields no longer open under it.
        v.file.secrets.get_mut("site").unwrap().id = open_item.id.clone();
        assert!(v.open_field(&key, "site", "password").is_err());
        // The unlock reseals it as closed and keeps it signed.
        v.file.secrets.insert("site".into(), closed);
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Valid);
        v.settle(&key).unwrap();
        assert_eq!(v.item_status(&key, "site").unwrap(), MetaCheck::Valid);
        assert_eq!(v.effective_access(&key, "site").unwrap(), AgentAccess::None);
        assert_eq!(open(&v, &key, "site", "password"), b"pw");
        assert!(!v.file.secrets["site"]
            .fields
            .values()
            .any(|f| crypto::is_closed_field(f)));
    }

    #[test]
    fn vault_key_file_vouches_for_recipients_scope_and_owners() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);
        // A paper key added by editing the file.
        let stranger = age::x25519::Identity::generate();
        v.file.recovery.push(RecoveryEntry {
            label: "mine".into(),
            recipient: stranger.to_public().to_string(),
            created: None,
        });
        assert_eq!(v.meta_state(&key), MetaCheck::Invalid);
        assert!(!v.trusts_declared(&key));
        // Upgrading does not re-encrypt the key to it.
        v.upgrade(&key, None).unwrap();
        assert!(v.unlock_with_identity(&stranger).is_err());
        v.file.recovery.clear();
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);
        // Scope, owners and passkey owners are covered; labels are not.
        v.file.passkeys[0].label = "renamed".into();
        assert_eq!(v.meta_state(&key), MetaCheck::Valid);
        v.file.owners = vec!["philipp".into()];
        assert_eq!(v.meta_state(&key), MetaCheck::Invalid);
        v.reseal_vault_key(&key).unwrap();
        v.file.passkeys[0].owner = Some("philipp".into());
        assert_eq!(v.meta_state(&key), MetaCheck::Invalid);
        v.reseal_vault_key(&key).unwrap();
        v.file.scope = Some(Scope::Private);
        assert_eq!(v.meta_state(&key), MetaCheck::Invalid);
    }

    #[test]
    fn owners_rules() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, _) = new_vault(dir.path());
        v.check_owners().unwrap();
        v.file.scope = Some(Scope::Private);
        assert!(v.check_owners().is_err(), "private without owner");
        v.file.owners = vec!["leonard".into()];
        v.check_owners().unwrap();
        v.file.passkeys[0].owner = Some("philipp".into());
        assert!(v.check_owners().is_err(), "a stranger's passkey");
        v.file.scope = Some(Scope::Shared);
        assert!(v.check_owners().is_err());
        v.file.owners.push("philipp".into());
        v.check_owners().unwrap();
        v.file.scope = Some(Scope::Private);
        assert!(v.check_owners().is_err(), "private with two owners");
    }

    #[test]
    fn rotation_keeps_signatures_only_where_valid() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, key) = new_vault(dir.path());
        login(&mut v, "good");
        login(&mut v, "bad");
        v.settle(&key).unwrap();
        v.file.secrets.get_mut("bad").unwrap().username = Some("other".into());
        let new = v.rotate(&key).unwrap();
        assert_eq!(v.item_status(&new, "good").unwrap(), MetaCheck::Valid);
        assert_eq!(access(&v, &new, "good", "password"), AgentAccess::Use);
        assert_ne!(v.item_status(&new, "bad").unwrap(), MetaCheck::Valid);
        assert_eq!(access(&v, &new, "bad", "password"), AgentAccess::None);
        assert_eq!(v.meta_state(&new), MetaCheck::Valid);
    }
}
