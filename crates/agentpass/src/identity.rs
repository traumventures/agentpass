//! A person's identity: one age X25519 key that vaults name as a member.
//!
//! Without it, every vault is encrypted to every passkey and paper key of
//! everyone who may open it, so adding a person means a confirmation in
//! each vault with a key they enrolled there. With it, a vault's key file is
//! also encrypted to its members' identities: adding someone needs only their
//! public recipient (`agentpass member add <name> age1…`), not their presence,
//! and one passkey unlocks the identity and with it every vault it belongs to.
//!
//! The identity's private key lives in `~/.config/agentpass/identity.toml`,
//! encrypted (age, ASCII armor) to the person's own keys: passkeys (the
//! recipient derived from their PRF output, as in a vault) and paper keys.
//! The file is safe to copy to another machine; it opens with the same keys.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, PrivateKey};

pub const FILE: &str = "identity.toml";
pub const VERSION: u32 = 1;

const HEADER: &str = "# agentpass identity: your key for every vault that lists you as a member.\n\
# The key is encrypted to your passkeys and paper keys; safe to copy, never edit.\n\n";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityFile {
    pub version: u32,
    /// Who this is (a handle, like vault owners).
    pub name: String,
    /// The identity's public age recipient (`age1…`).
    pub recipient: String,
    /// The private key, ASCII-armored age, encrypted to `keys`.
    pub key: String,
    #[serde(default)]
    pub keys: Vec<IdentityKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    Passkey,
    Paper,
}

/// One way to unlock the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityKey {
    pub kind: KeyKind,
    pub label: String,
    /// The key's age recipient. A passkey's depends on its PRF salt, so the
    /// same passkey enrolled in two vaults can be listed twice.
    pub recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

pub struct Identity {
    pub path: PathBuf,
    pub file: IdentityFile,
}

pub fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

impl Identity {
    /// The identity in `dir`, `None` if there is none yet.
    pub fn load_from(dir: &Path) -> Result<Option<Self>> {
        let path = path_in(dir);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let file: IdentityFile =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if file.version != VERSION {
            bail!(
                "{} has format version {}; this agentpass reads version {VERSION}",
                path.display(),
                file.version
            );
        }
        crypto::parse_recipient(&file.recipient)
            .map_err(|_| anyhow!("{}: recipient is not an age1… key", path.display()))?;
        Ok(Some(Self { path, file }))
    }

    /// A new identity for `name` that opens with `first`; returns it with
    /// its private key. Not written yet ([`Identity::save`]).
    pub fn create(dir: &Path, name: &str, first: IdentityKey) -> Result<(Self, PrivateKey)> {
        let key = PrivateKey::generate()?;
        let recipient = crypto::person_identity(&key)?.to_public().to_string();
        let sealed = crypto::seal_identity_key(&key, std::slice::from_ref(&first.recipient))?;
        let file = IdentityFile {
            version: VERSION,
            name: name.to_owned(),
            recipient,
            key: sealed,
            keys: vec![first],
        };
        Ok((
            Self {
                path: path_in(dir),
                file,
            },
            key,
        ))
    }

    pub fn has_key(&self, recipient: &str) -> bool {
        self.file.keys.iter().any(|k| k.recipient == recipient)
    }

    /// Opens the private key with one of the identity's keys.
    pub fn open(&self, with: &dyn age::Identity) -> Result<PrivateKey> {
        crypto::open_identity_key(&self.file.key, with, &self.file.recipient)
            .map_err(|_| anyhow!("this key does not unlock your identity"))
    }

    /// Adds a way in and re-encrypts the private key to every key.
    pub fn add_key(&mut self, key: &PrivateKey, entry: IdentityKey) -> Result<()> {
        crypto::parse_recipient(&entry.recipient)
            .map_err(|_| anyhow!("not an age X25519 recipient (age1…)"))?;
        if self.has_key(&entry.recipient) {
            return Ok(());
        }
        self.check(key)?;
        self.file.keys.push(entry);
        self.reseal(key)
    }

    /// Removes a key by label (or recipient); the last one stays.
    pub fn remove_key(&mut self, key: &PrivateKey, query: &str) -> Result<IdentityKey> {
        self.check(key)?;
        let hits: Vec<usize> = (0..self.file.keys.len())
            .filter(|&i| self.file.keys[i].label == query || self.file.keys[i].recipient == query)
            .collect();
        let i = match hits.as_slice() {
            [i] => *i,
            [] => bail!("your identity has no key {query:?}"),
            _ => bail!("several keys are called {query:?}; name one by its recipient"),
        };
        if self.file.keys.len() == 1 {
            bail!("this is the last key of your identity");
        }
        let removed = self.file.keys.remove(i);
        self.reseal(key)?;
        Ok(removed)
    }

    fn check(&self, key: &PrivateKey) -> Result<()> {
        if crypto::person_identity(key)?.to_public().to_string() != self.file.recipient {
            bail!("the key does not belong to this identity");
        }
        Ok(())
    }

    fn reseal(&mut self, key: &PrivateKey) -> Result<()> {
        let recipients: Vec<String> = self.file.keys.iter().map(|k| k.recipient.clone()).collect();
        self.file.key = crypto::seal_identity_key(key, &recipients)?;
        Ok(())
    }

    /// Writes the file atomically, readable only by this user.
    pub fn save(&self) -> Result<()> {
        let body = toml::to_string(&self.file).context("serialising identity")?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let tmp = dir.join(format!(".{FILE}.tmp-{}", std::process::id()));
        let result = (|| -> Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(HEADER.as_bytes())?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result.with_context(|| format!("writing {}", self.path.display()))
    }
}

/// A sensible name for a new identity: the passkey's owner, else the login.
pub fn default_name(owner: Option<&str>) -> String {
    owner
        .map(str::to_owned)
        .or_else(|| std::env::var("USER").ok())
        .filter(|n| crate::vault::valid_owner(n))
        .unwrap_or_else(|| "me".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_for(id: &age::x25519::Identity, kind: KeyKind, label: &str) -> IdentityKey {
        IdentityKey {
            kind,
            label: label.into(),
            recipient: id.to_public().to_string(),
            credential_id: None,
            created: None,
        }
    }

    #[test]
    fn create_save_load_open_and_add_keys() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Identity::load_from(dir.path()).unwrap().is_none());
        let pk = crypto::passkey_identity(&[3u8; 32], "cred").unwrap();
        let (id, key) = Identity::create(
            dir.path(),
            "leonard",
            key_for(&pk, KeyKind::Passkey, "YubiKey"),
        )
        .unwrap();
        id.save().unwrap();
        let mut id = Identity::load_from(dir.path()).unwrap().unwrap();
        assert_eq!(id.file.name, "leonard");
        assert_eq!(id.open(&pk).unwrap().expose(), key.expose());

        let paper = age::x25519::Identity::generate();
        assert!(id.open(&paper).is_err());
        id.add_key(&key, key_for(&paper, KeyKind::Paper, "Paper"))
            .unwrap();
        id.save().unwrap();
        let mut id = Identity::load_from(dir.path()).unwrap().unwrap();
        assert!(id.has_key(&paper.to_public().to_string()));
        assert_eq!(id.open(&paper).unwrap().expose(), key.expose());
        assert_eq!(id.open(&pk).unwrap().expose(), key.expose());

        // Another identity's key cannot add or remove keys.
        let other = PrivateKey::generate().unwrap();
        let stranger = age::x25519::Identity::generate();
        assert!(id
            .add_key(&other, key_for(&stranger, KeyKind::Paper, "x"))
            .is_err());

        id.remove_key(&key, "Paper").unwrap();
        assert!(id.open(&paper).is_err());
        assert!(id.remove_key(&key, "YubiKey").is_err(), "last key stays");
    }
}
