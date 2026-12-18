//! Sources: every vault this user can reach, under one short name.
//!
//! A source is a vault file plus how it travels: `git` (a file in a
//! repository, shared by push and pull) or `local` (only on this machine).
//! Format, encryption, item types and agent access are the same for every
//! kind, so the rest of agentpass only ever sees a [`Vault`]; a new way to
//! carry a vault (a server that replicates the file, say) is a new [`Kind`]
//! that keeps a local copy, not a new code path.
//!
//! The registry lives in `~/.config/agentpass/sources.toml`. Vaults noted in
//! the older `known-vaults` list join it under a derived name.
//!
//! An item's address is `<source>:<key>` (`kajo:production/DB_URL`). Keys
//! cannot contain `:`, so the split is unambiguous; a bare key resolves in
//! the vault of the current directory, else in the one source that has it.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::vault::{self, Item, Vault};

const FILE: &str = "sources.toml";
const LEGACY_FILE: &str = "known-vaults";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A vault file inside a git repository.
    Git,
    /// A vault file only on this machine.
    Local,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Git => "git",
            Kind::Local => "local",
        }
    }

    /// `git` when the file sits in a repository working tree.
    pub fn detect(path: &Path) -> Kind {
        if path.ancestors().skip(1).any(|d| d.join(".git").exists()) {
            Kind::Git
        } else {
            Kind::Local
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub name: String,
    pub kind: Kind,
    pub path: PathBuf,
}

impl Source {
    pub fn load(&self) -> Result<Vault> {
        Vault::load(&self.path)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default, rename = "source")]
    sources: Vec<Source>,
}

/// The sources of this user, read from (and written to) one directory.
#[derive(Debug)]
pub struct Registry {
    dir: Option<PathBuf>,
    sources: Vec<Source>,
}

/// `$AGENTPASS_CONFIG_DIR`, else `~/.config/agentpass` (macOS:
/// `~/Library/Application Support/agentpass`, which ignores
/// `XDG_CONFIG_HOME`, so isolating a test needs the explicit variable).
pub fn default_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("AGENTPASS_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    dirs::config_dir().map(|d| d.join("agentpass"))
}

impl Registry {
    pub fn load() -> Result<Self> {
        Self::load_from(default_dir())
    }

    /// Reads `sources.toml` in `dir` and adds the vaults of the legacy
    /// `known-vaults` list that are not in it yet. Entries whose file is gone
    /// stay listed (a repository may be checked out again).
    pub fn load_from(dir: Option<PathBuf>) -> Result<Self> {
        let mut reg = Registry {
            dir,
            sources: Vec::new(),
        };
        let Some(dir) = &reg.dir else { return Ok(reg) };
        let file = dir.join(FILE);
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                let parsed: RegistryFile =
                    toml::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;
                reg.sources = parsed.sources;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
        }
        let legacy = std::fs::read_to_string(dir.join(LEGACY_FILE)).unwrap_or_default();
        for line in legacy.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let path = PathBuf::from(line);
            if reg.by_path(&path).is_none() && path.is_file() {
                reg.push_derived(path);
            }
        }
        Ok(reg)
    }

    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    pub fn get(&self, name: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.name == name)
    }

    pub fn by_path(&self, path: &Path) -> Option<&Source> {
        self.sources.iter().find(|s| s.path == path)
    }

    /// Adds a vault file under `name` (default: derived from the vault's
    /// name) and saves. Returns the source; one already registered for the
    /// same file is returned unchanged unless a new name is given.
    pub fn add(&mut self, path: &Path, name: Option<&str>) -> Result<Source> {
        let path = vault::absolute(path)?;
        if let Some(name) = name {
            validate_name(name)?;
            if self.get(name).is_some_and(|s| s.path != path) {
                bail!("a source named {name:?} exists already");
            }
            match self.sources.iter_mut().find(|s| s.path == path) {
                Some(s) => s.name = name.to_owned(),
                None => self.sources.push(Source {
                    name: name.to_owned(),
                    kind: Kind::detect(&path),
                    path: path.clone(),
                }),
            }
        } else if self.by_path(&path).is_none() {
            self.push_derived(path.clone());
        }
        self.save()?;
        Ok(self.by_path(&path).cloned().expect("just added"))
    }

    pub fn remove(&mut self, name: &str) -> Result<Source> {
        let Some(i) = self.sources.iter().position(|s| s.name == name) else {
            bail!("no source named {name:?}; see `agentpass sources`");
        };
        let removed = self.sources.remove(i);
        self.save()?;
        // The legacy list would bring it back on the next load.
        if let Some(dir) = &self.dir {
            let legacy = dir.join(LEGACY_FILE);
            if let Ok(text) = std::fs::read_to_string(&legacy) {
                let keep: Vec<_> = text
                    .lines()
                    .filter(|l| Path::new(l.trim()) != removed.path)
                    .collect();
                std::fs::write(&legacy, keep.join("\n") + "\n")
                    .with_context(|| format!("writing {}", legacy.display()))?;
            }
        }
        Ok(removed)
    }

    /// Notes a vault the daemon has worked with; errors only go to the log.
    pub fn remember(&mut self, path: &Path) -> Result<()> {
        if self.by_path(path).is_some() {
            return Ok(());
        }
        self.add(path, None).map(|_| ())
    }

    /// Names a new source after its directory (`kajo`, or `ai-buchhaltung/
    /// lieferanten` for a second vault there): what agents see in their
    /// working directory, and unique where vault names repeat across copies.
    fn push_derived(&mut self, path: PathBuf) {
        let base = vault::default_name(&path);
        let base = slug(&base);
        let mut name = base.clone();
        let mut n = 2;
        while self.get(&name).is_some() {
            name = format!("{base}-{n}");
            n += 1;
        }
        self.sources.push(Source {
            name,
            kind: Kind::detect(&path),
            path,
        });
    }

    fn save(&self) -> Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let file = dir.join(FILE);
        let text = toml::to_string_pretty(&RegistryFile {
            sources: self.sources.clone(),
        })?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &file).with_context(|| format!("writing {}", file.display()))?;
        Ok(())
    }

    /// The vault of the current directory (or `--file`), if any, as a
    /// source: registered under its name, or ad hoc as `.`.
    fn here(&self, explicit: Option<&Path>) -> Option<Source> {
        let path = vault::locate(explicit).ok()?;
        Some(self.by_path(&path).cloned().unwrap_or(Source {
            name: ".".to_owned(),
            kind: Kind::detect(&path),
            path,
        }))
    }

    /// Every vault in reach: the one here first, then the registered ones
    /// that load. Unreadable files are skipped.
    pub fn vaults(&self, explicit: Option<&Path>) -> Vec<(Source, Vault)> {
        let here = self.here(explicit);
        here.iter()
            .chain(
                self.sources
                    .iter()
                    .filter(|s| Some(&s.path) != here.as_ref().map(|h| &h.path)),
            )
            .filter_map(|s| s.load().ok().map(|v| (s.clone(), v)))
            .collect()
    }

    /// Resolves an address to its vault and key.
    ///
    /// * `source:key`: that source.
    /// * `key` with `--file`: that vault, as before.
    /// * `key`: the vault of the current directory if it has the key, else
    ///   the one source that has it. Several matches are an error that lists
    ///   their addresses; none falls back to the vault here, so the usual
    ///   "not found" comes from the daemon.
    pub fn resolve(&self, explicit: Option<&Path>, address: &str) -> Result<Resolved> {
        if let Some((name, key)) = address.split_once(':') {
            let source = self.get(name).with_context(|| {
                format!("no source named {name:?}; `agentpass sources` lists them")
            })?;
            return Ok(Resolved {
                vault: source.load()?,
                source: source.name.clone(),
                key: key.to_owned(),
            });
        }
        if explicit.is_some() {
            let vault = Vault::load(&vault::locate(explicit)?)?;
            let source = self
                .by_path(&vault.path)
                .map_or(".".to_owned(), |s| s.name.clone());
            return Ok(Resolved {
                vault,
                source,
                key: address.to_owned(),
            });
        }
        let all = self.vaults(None);
        let here = vault::locate(None).ok();
        if let Some((s, v)) = all
            .iter()
            .find(|(s, v)| Some(&s.path) == here.as_ref() && v.file.secrets.contains_key(address))
        {
            return Ok(Resolved {
                vault: v.clone(),
                source: s.name.clone(),
                key: address.to_owned(),
            });
        }
        let hits: Vec<_> = all
            .iter()
            .filter(|(_, v)| v.file.secrets.contains_key(address))
            .collect();
        match hits.as_slice() {
            [(s, v)] => Ok(Resolved {
                vault: v.clone(),
                source: s.name.clone(),
                key: address.to_owned(),
            }),
            [] => match all
                .into_iter()
                .find(|(s, _)| Some(&s.path) == here.as_ref())
            {
                Some((s, v)) => Ok(Resolved {
                    vault: v,
                    source: s.name,
                    key: address.to_owned(),
                }),
                None => {
                    bail!("{address:?} is in none of your sources; `agentpass find` searches them")
                }
            },
            many => bail!(
                "{address:?} is in several sources; name one: {}",
                many.iter()
                    .map(|(s, _)| format!("{}:{address}", s.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

pub struct Resolved {
    pub vault: Vault,
    pub source: String,
    pub key: String,
}

/// An item found by [`find`]: names and public fields only, never a value.
#[derive(Debug, Serialize)]
pub struct Hit {
    pub address: String,
    pub source: String,
    pub key: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub description: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub labels: Vec<String>,
    pub agents: &'static str,
}

/// Items whose address, description, URL, username or labels contain every
/// word of `query` (case-insensitive); an empty query lists everything.
pub fn find(vaults: &[(Source, Vault)], query: &str, kind: Option<&str>) -> Vec<Hit> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut hits = Vec::new();
    for (s, v) in vaults {
        for (key, item) in &v.file.secrets {
            if kind.is_some_and(|k| k != item.kind.as_str()) {
                continue;
            }
            let address = format!("{}:{key}", s.name);
            let hay = haystack(&address, item);
            if words.iter().all(|w| hay.contains(w.as_str())) {
                hits.push(Hit {
                    address,
                    source: s.name.clone(),
                    key: key.clone(),
                    kind: item.kind.as_str(),
                    description: item.description.clone(),
                    url: item.url.clone(),
                    username: item.username.clone(),
                    labels: item.labels.clone(),
                    agents: item.agent_access().as_str(),
                });
            }
        }
    }
    hits
}

fn haystack(address: &str, item: &Item) -> String {
    [
        Some(address),
        item.description.as_deref(),
        item.url.as_deref(),
        item.username.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(item.labels.iter().map(String::as_str))
    .collect::<Vec<_>>()
    .join("\n")
    .to_lowercase()
}

/// Source names are part of an address: no `:`, no spaces.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.chars().count() <= 64
        && name != "."
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    if !ok {
        bail!("invalid source name {name:?}: use letters, digits, '-', '_', '.', '/'");
    }
    Ok(())
}

fn slug(name: &str) -> String {
    let s: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-').to_owned();
    if s.is_empty() || s == "." {
        "vault".to_owned()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_valid_names() {
        for n in ["Passwörter", "kajo", "werk/prod", "My Vault: 2", "  ", "."] {
            validate_name(&slug(n)).unwrap();
        }
        assert_eq!(slug("My Vault: 2"), "my-vault--2");
        assert_eq!(slug("Passwörter"), "passwörter");
    }

    #[test]
    fn registry_round_trips_and_imports_the_legacy_list() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let gone = dir.path().join("gone.agentpass.toml");
        std::fs::write(cfg.join(LEGACY_FILE), format!("{}\n", gone.display())).unwrap();
        let mut reg = Registry::load_from(Some(cfg.clone())).unwrap();
        // Missing files from the legacy list are not imported.
        assert!(reg.sources().is_empty());

        let file = dir.path().join("x.agentpass.toml");
        std::fs::write(&file, "").unwrap();
        let s = reg.add(&file, Some("team")).unwrap();
        assert_eq!(s.name, "team");
        assert_eq!(s.kind, Kind::Local);
        assert!(reg
            .add(&dir.path().join("y.agentpass.toml"), Some("team"))
            .is_err());

        let again = Registry::load_from(Some(cfg.clone())).unwrap();
        assert_eq!(again.sources(), reg.sources());
        reg.remove("team").unwrap();
        assert!(Registry::load_from(Some(cfg)).unwrap().sources().is_empty());
    }
}
