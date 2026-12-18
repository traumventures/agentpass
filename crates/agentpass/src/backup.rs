//! KeePass exports: every item of a vault as a KDBX 4 database. The
//! emergency export is that database encrypted with age to the vault's
//! paper keys only, so a paper key, `age` and KeePassXC open it without
//! agentpass, a passkey, Werk or a server.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, PrivateKey};
use crate::secmem::SecureBuf;
use crate::vault::{Item, Vault};

/// Password of the KDBX inside an emergency export. It protects nothing:
/// the age layer to the paper keys does. KeePassXC needs one to open it.
pub const EMERGENCY_KDBX_PASSWORD: &str = "agentpass";

/// File name ending of emergency exports.
pub const EMERGENCY_SUFFIX: &str = ".kdbx.age";

/// KeePass names of the standard fields; other fields keep their own name
/// unless it collides with one of these.
pub const KEEPASS_RESERVED: [&str; 6] = ["Title", "UserName", "Password", "URL", "Notes", "otp"];

/// Builds the KeePass database. `open(key, field)` returns a field's value.
pub fn keepass_db<'a>(
    name: String,
    items: impl IntoIterator<Item = (&'a String, &'a Item)>,
    mut open: impl FnMut(&str, &str) -> Result<SecureBuf>,
) -> Result<keepass::Database> {
    use base64::Engine;
    use keepass::db::fields;
    let mut db = keepass::Database::new();
    let mut root = db.root_mut();
    root.name = name;
    for (key, item) in items {
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, key.as_str());
        if let Some(u) = &item.username {
            entry.set_unprotected(fields::USERNAME, u.as_str());
        }
        if let Some(u) = &item.url {
            entry.set_unprotected(fields::URL, u.as_str());
        }
        entry.tags = item.labels.clone();
        let mut notes = Zeroizing::new(item.description.clone().unwrap_or_default());
        for field in item.fields.keys() {
            let value = open(key, field)?;
            let text = Zeroizing::new(match std::str::from_utf8(value.as_slice()) {
                Ok(s) => s.to_owned(),
                Err(_) => {
                    notes.push_str(&format!("\n[{field} is base64-encoded binary]"));
                    base64::engine::general_purpose::STANDARD.encode(value.as_slice())
                }
            });
            if field == item.main_field() && field != "note" && field != "totp" {
                entry.set_protected(fields::PASSWORD, text.as_str());
            } else if field == "note" {
                if !notes.is_empty() {
                    notes.push_str("\n\n");
                }
                notes.push_str(&text);
            } else if field == "totp" {
                let uri = if text.starts_with("otpauth://") {
                    text.to_string()
                } else {
                    format!(
                        "otpauth://totp/{}?secret={}",
                        pct_encode(key),
                        text.replace(' ', "")
                    )
                };
                entry.set_protected(fields::OTP, uri);
            } else if KEEPASS_RESERVED.contains(&field.as_str()) {
                entry.set_protected(format!("agentpass.{field}"), text.as_str());
            } else {
                entry.set_protected(field.as_str(), text.as_str());
            }
        }
        if !notes.is_empty() {
            entry.set_protected(fields::NOTES, notes.as_str());
        }
    }
    Ok(db)
}

/// The database as KDBX 4 bytes, protected by `password`.
pub fn kdbx_bytes(db: &keepass::Database, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let key = keepass::DatabaseKey::new().with_password(password);
    db.save(&mut *out, key)
        .map_err(|e| anyhow::anyhow!("writing the KeePass database: {e}"))?;
    Ok(out)
}

/// Writes the emergency export of an unlocked vault to `out` (which must
/// end in [`EMERGENCY_SUFFIX`]): the KDBX, ASCII-armored age encrypted to
/// the paper keys, written atomically with mode 0600. Refuses a vault
/// without paper keys. Returns the number of items.
///
/// The caller checks that the paper keys are the ones signed into the
/// vault key file ([`Vault::meta_state`]): a recipient added by editing the
/// file would otherwise receive every value.
pub fn write_emergency_export(v: &Vault, key: &PrivateKey, out: &Path) -> Result<usize> {
    let recipients: Vec<String> = v
        .file
        .recovery
        .iter()
        .map(|r| r.recipient.clone())
        .collect();
    if recipients.is_empty() {
        bail!(
            "vault {} has no paper key; add one with `agentpass recovery add` first",
            v.name()
        );
    }
    let db = keepass_db(v.name(), &v.file.secrets, |k, f| {
        Ok(v.open_field(key, k, f)?.value)
    })?;
    let kdbx = kdbx_bytes(&db, EMERGENCY_KDBX_PASSWORD)?;
    let sealed = seal_to(&kdbx, &recipients)?;
    write_private(out, &sealed)?;
    Ok(v.file.secrets.len())
}

/// Checks a path for an emergency export: the right ending, and if the file
/// exists, an age file (so a request cannot overwrite anything else).
pub fn check_export_path(out: &Path) -> Result<()> {
    let name = out.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if !name.ends_with(EMERGENCY_SUFFIX) || name.len() == EMERGENCY_SUFFIX.len() {
        bail!("the export file name must end in {EMERGENCY_SUFFIX}");
    }
    if !out.is_absolute() {
        bail!("the export path must be absolute");
    }
    match std::fs::symlink_metadata(out) {
        Ok(m) if !m.file_type().is_file() => bail!("{} is not a regular file", out.display()),
        Ok(_) => {
            let mut head = [0u8; 34];
            let n = std::io::Read::read(
                &mut std::fs::File::open(out)
                    .with_context(|| format!("reading {}", out.display()))?,
                &mut head,
            )?;
            if !head[..n].starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
                bail!("{} exists and is not an age file", out.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("reading {}", out.display())),
    }
}

fn seal_to(plain: &[u8], recipients: &[String]) -> Result<Vec<u8>> {
    let parsed = recipients
        .iter()
        .map(|r| crypto::parse_recipient(r))
        .collect::<Result<Vec<_>, _>>()
        .context("a paper key recipient is malformed")?;
    let encryptor =
        age::Encryptor::with_recipients(parsed.iter().map(|r| r as &dyn age::Recipient))
            .context("no recipients")?;
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)?;
    let mut w = encryptor.wrap_output(armor)?;
    w.write_all(plain)?;
    w.finish()?.finish()?;
    Ok(out)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().context("export path has no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// What `agentpass backup` does.
pub struct BackupOptions {
    /// The backup repository.
    pub dir: PathBuf,
    /// Vault files on top of the known ones (`~/.config/agentpass/known-vaults`).
    pub include: Vec<PathBuf>,
    /// An emergency export older than this is written again.
    pub export_every: Duration,
}

/// `status.json` in the backup directory, for monitoring (Werk's infra
/// page reads it). Never holds a secret.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BackupStatus {
    pub ok: bool,
    pub checked_at: String,
    /// The last run that was ok, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok_at: Option<String>,
    pub vaults: Vec<VaultBackup>,
    pub remotes: Vec<RemoteBackup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultBackup {
    pub name: String,
    pub id: String,
    /// The copy of the vault file, relative to the backup directory.
    pub file: String,
    /// The emergency export, relative to the backup directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at: Option<String>,
    /// Why the export is missing or old; a locked vault only delays it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_note: Option<String>,
    /// Items in the vault. A vault without items has no emergency export
    /// and needs none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteBackup {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The default backup directory: `~/.local/share/agentpass/backup`.
pub fn default_backup_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".local/share/agentpass/backup"))
}

/// Vault files the daemon has seen (`~/.config/agentpass/known-vaults`).
pub fn known_vault_paths() -> Vec<PathBuf> {
    let Some(file) = dirs::config_dir().map(|d| d.join("agentpass").join("known-vaults")) else {
        return vec![];
    };
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .collect()
}

const GITIGNORE: &str = "status.json\n*.tmp*\n";

const RESTORE: &str = "# agentpass backup\n\n\
`vaults/` holds copies of the vault files (encrypted; a passkey or paper key unlocks them \
with agentpass). `exports/` holds emergency exports: every item as a KeePass file, encrypted \
to the vault's paper keys.\n\n\
Without agentpass, with a paper key and the `age` tool:\n\n\
    age -d -i paper-key.txt -o vault.kdbx exports/NAME.kdbx.age\n\n\
`paper-key.txt` holds the `AGE-SECRET-KEY-1…` line of the paper key. Open `vault.kdbx` in \
KeePassXC with the password `agentpass` (the age layer is the protection), then delete it \
when done.\n";

/// Backup directories `agentpass backup` ran on, one `<export seconds>\t<dir>`
/// per line, for [`exports_due`].
fn backup_dirs_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("agentpass").join("backup-dirs"))
}

fn remember_backup_dir(dir: &Path, export_every: Duration) -> Result<()> {
    let file = backup_dirs_file().context("no config directory")?;
    let line = format!("{}\t{}", export_every.as_secs(), dir.display());
    let old = std::fs::read_to_string(&file).unwrap_or_default();
    let mut lines: Vec<&str> = old
        .lines()
        .filter(|l| l.split_once('\t').is_some_and(|(_, d)| Path::new(d) != dir))
        .collect();
    lines.push(&line);
    let new = lines.join("\n") + "\n";
    if new != old {
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_private(&file, new.as_bytes())?;
    }
    Ok(())
}

/// The backup directories (with their export interval) in which the
/// emergency export of `v` is due: missing or older than the interval.
/// The daemon runs a backup there right after an unlock, because on a
/// machine where vaults are unlocked only now and then (a server, a
/// devbox) the daily run would rarely meet an unlocked vault.
pub fn exports_due(v: &Vault) -> Vec<(PathBuf, Duration)> {
    if v.file.secrets.is_empty() || v.file.recovery.is_empty() {
        return vec![];
    }
    let Some(file) = backup_dirs_file() else {
        return vec![];
    };
    let (_, export) = backup_names(v);
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (secs, dir) = l.split_once('\t')?;
            Some((PathBuf::from(dir), Duration::from_secs(secs.parse().ok()?)))
        })
        .filter(|(dir, every)| {
            dir.join(".git").exists()
                && std::fs::metadata(dir.join(&export))
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_none_or(|age| age >= *every)
        })
        .collect()
}

/// One backup run: copies the vault files into the git repository at
/// `dir`, writes emergency exports that are due (for vaults the daemon
/// has unlocked), commits, pushes to every remote and writes
/// `status.json`. A locked vault only delays its export (noted in
/// `exportNote`): the daemon writes it at the next unlock (see
/// [`exports_due`]), so nothing short of an unlock would help.
pub fn run_backup(opts: &BackupOptions) -> BackupStatus {
    // Only lets the daemon catch up exports; the run itself does not need it.
    let _ = remember_backup_dir(&opts.dir, opts.export_every);
    let client = crate::ipc::Client::existing();
    let export = |vault: &Path, out: &Path| {
        client
            .as_ref()
            .context("the agentpass daemon is not running")?
            .request(&crate::ipc::Request::BackupExport {
                vault_path: vault.to_owned(),
                out: out.to_owned(),
            })
            .map(|_| ())
    };
    run_backup_with(opts, known_vault_paths(), &export)
}

/// Exports an emergency file: `(vault file, export file)`. Fails with a
/// [`crate::ipc::DaemonError`] of code `Locked` while the vault is locked.
pub type Exporter<'a> = dyn Fn(&Path, &Path) -> Result<()> + 'a;

/// [`run_backup`] with the known vaults and the exporter given.
pub fn run_backup_with(
    opts: &BackupOptions,
    known: Vec<PathBuf>,
    export: &Exporter,
) -> BackupStatus {
    // The daily run and one after an unlock may meet; git in the same
    // repository at once fails on its index lock.
    let _ = std::fs::create_dir_all(&opts.dir);
    let _guard = crate::vault::lock_for_update(&opts.dir.join("status.json"));
    let previous: Option<BackupStatus> = std::fs::read(opts.dir.join("status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let now = std::time::SystemTime::now();
    let mut status = BackupStatus {
        checked_at: humantime::format_rfc3339_seconds(now).to_string(),
        last_ok_at: previous.and_then(|p| p.last_ok_at),
        ..Default::default()
    };
    if let Err(e) = backup_into(opts, known, export, &mut status) {
        status.error = Some(format!("{e:#}"));
    }
    status.ok = status.error.is_none()
        && status.vaults.iter().all(|v| v.error.is_none())
        && status.remotes.iter().all(|r| r.ok);
    if status.ok {
        status.last_ok_at = Some(status.checked_at.clone());
    }
    if let Ok(json) = serde_json::to_vec_pretty(&status) {
        let path = opts.dir.join("status.json");
        if let Err(e) = write_private(&path, &json) {
            status.ok = false;
            status
                .error
                .get_or_insert_with(|| format!("writing status.json: {e:#}"));
        }
    }
    status
}

fn backup_into(
    opts: &BackupOptions,
    known: Vec<PathBuf>,
    export: &Exporter,
    status: &mut BackupStatus,
) -> Result<()> {
    let dir = &opts.dir;
    std::fs::create_dir_all(dir.join("vaults"))
        .with_context(|| format!("creating {}", dir.display()))?;
    std::fs::create_dir_all(dir.join("exports"))?;
    if !dir.join(".git").exists() {
        git(dir, &["init", "--quiet", "-b", "main"])?;
    }
    write_if_changed(&dir.join(".gitignore"), GITIGNORE.as_bytes())?;
    write_if_changed(&dir.join("README.md"), RESTORE.as_bytes())?;

    let mut paths = known;
    paths.extend(opts.include.iter().cloned());
    let mut seen = std::collections::BTreeSet::new();
    for path in paths {
        let Ok(v) = Vault::load(&path) else {
            // A known vault that is gone is not an error of the backup.
            if opts.include.contains(&path) {
                status.vaults.push(VaultBackup {
                    file: path.display().to_string(),
                    error: Some("cannot read the vault file".into()),
                    ..Default::default()
                });
            }
            continue;
        };
        if !seen.insert(v.id().to_owned()) {
            continue;
        }
        status.vaults.push(backup_vault(opts, &v, export));
    }
    if status.vaults.is_empty() {
        bail!("no vault to back up (none known; pass --include)");
    }

    git(dir, &["add", "-A"])?;
    if !git_ok(dir, &["diff", "--cached", "--quiet"]) {
        git(
            dir,
            &[
                "-c",
                "user.name=agentpass",
                "-c",
                "user.email=agentpass@localhost",
                "commit",
                "--quiet",
                "-m",
                &format!("backup {}", status.checked_at),
            ],
        )?;
    }
    let remotes = git(dir, &["remote"])?;
    for name in remotes.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let pushed = git(dir, &["push", "--quiet", name, "HEAD:main"]);
        status.remotes.push(RemoteBackup {
            name: name.to_owned(),
            ok: pushed.is_ok(),
            error: pushed.err().map(|e| format!("{e:#}")),
        });
    }
    Ok(())
}

/// The copy and the emergency export of `v`, relative to a backup directory.
fn backup_names(v: &Vault) -> (String, String) {
    let stem = v
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".agentpass.toml"))
        .unwrap_or("vault")
        .to_owned();
    let base = format!("{stem}-{}", v.id().chars().take(8).collect::<String>());
    (
        format!("vaults/{base}.agentpass.toml"),
        format!("exports/{base}{EMERGENCY_SUFFIX}"),
    )
}

fn backup_vault(opts: &BackupOptions, v: &Vault, export_to: &Exporter) -> VaultBackup {
    let (file, export) = backup_names(v);
    let mut out = VaultBackup {
        name: v.name(),
        id: v.id().to_owned(),
        file: file.clone(),
        ..Default::default()
    };
    let copied = std::fs::read(&v.path)
        .with_context(|| format!("reading {}", v.path.display()))
        .and_then(|bytes| write_if_changed(&opts.dir.join(&file), &bytes));
    if let Err(e) = copied {
        out.error = Some(format!("{e:#}"));
        return out;
    }
    out.items = Some(v.file.secrets.len());
    if v.file.secrets.is_empty() {
        out.export_note = Some("nothing to export: the vault has no items".into());
        return out;
    }
    // Checked here because without a daemon the export below fails as
    // "locked", which hides that unlocking alone would not help.
    if v.file.recovery.is_empty() {
        out.error = Some(format!(
            "vault {} has no paper key, so no emergency export can be written; \
             add one with `agentpass recovery add` in {}",
            v.name(),
            v.path
                .parent()
                .map_or_else(|| ".".into(), |p| p.display().to_string())
        ));
        return out;
    }
    let export_path = opts.dir.join(&export);
    let age = std::fs::metadata(&export_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    if let Some(age) = age {
        out.export = Some(export.clone());
        out.exported_at = std::fs::metadata(&export_path)
            .and_then(|m| m.modified())
            .ok()
            .map(|t| humantime::format_rfc3339_seconds(t).to_string());
        if age < opts.export_every {
            return out;
        }
    }
    match export_to(&v.path, &export_path) {
        Ok(()) => {
            out.export = Some(export);
            out.exported_at =
                Some(humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string());
        }
        Err(e) => {
            // No daemon: nothing is unlocked either.
            let locked = e
                .downcast_ref::<crate::ipc::DaemonError>()
                .is_none_or(|d| d.code == crate::ipc::ErrorCode::Locked);
            let message = format!("{e:#}");
            // Not an error: the copy is backed up and opens with a paper
            // key, and the daemon writes the export at the next unlock. A
            // failed export of an unlocked vault (below) is one.
            if locked {
                out.export_note = Some(format!(
                    "{}; it is written at the next unlock ({message})",
                    if age.is_none() {
                        "no emergency export yet"
                    } else {
                        "the emergency export is due"
                    }
                ));
            } else {
                out.error = Some(message);
            }
        }
    }
    out
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<()> {
    if std::fs::read(path).is_ok_and(|old| old == bytes) {
        return Ok(());
    }
    write_private(path, bytes)
}

fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!(
            "git {}: {}",
            args.iter()
                .find(|a| !a.starts_with('-') && !a.contains('='))
                .unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git_ok(dir: &Path, args: &[&str]) -> bool {
    std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The scheduler files that run `exe backup --dir DIR` once a day: a
/// systemd user timer on Linux, a launchd agent on macOS. Returns
/// (path, content) pairs.
pub fn schedule_files(exe: &Path, dir: &Path) -> Result<Vec<(PathBuf, String)>> {
    let home = dirs::home_dir().context("no home directory")?;
    let quote = |p: &Path| {
        let s = p.display().to_string();
        if s.contains(['"', '\\', '\n']) {
            bail!("{s}: unsupported characters in the path");
        }
        Ok(s)
    };
    let (exe, dir) = (quote(exe)?, quote(dir)?);
    if cfg!(target_os = "macos") {
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n\
  <key>Label</key><string>{LAUNCHD_LABEL}</string>\n\
  <key>ProgramArguments</key>\n  <array><string>{exe}</string><string>backup</string><string>--dir</string><string>{dir}</string></array>\n\
  <key>StartInterval</key><integer>86400</integer>\n\
  <key>RunAtLoad</key><true/>\n\
  <key>StandardErrorPath</key><string>{dir}.log</string>\n\
</dict>\n</plist>\n"
        );
        Ok(vec![(
            home.join("Library/LaunchAgents")
                .join(format!("{LAUNCHD_LABEL}.plist")),
            plist,
        )])
    } else {
        let units = home.join(".config/systemd/user");
        Ok(vec![
            (
                units.join("agentpass-backup.service"),
                format!(
                    "[Unit]\nDescription=agentpass backup\n\n[Service]\nType=oneshot\nExecStart=\"{exe}\" backup --dir \"{dir}\"\n"
                ),
            ),
            (
                units.join("agentpass-backup.timer"),
                "[Unit]\nDescription=agentpass backup, daily\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".to_owned(),
            ),
        ])
    }
}

pub const LAUNCHD_LABEL: &str = "com.agentpass.backup";

/// Percent-encodes everything but unreserved URI characters.
pub fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pct_encodes_names() {
        assert_eq!(pct_encode("prod/GitHub login"), "prod%2FGitHub%20login");
    }

    #[test]
    fn export_paths_must_end_in_kdbx_age_and_not_replace_other_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(check_export_path(&dir.path().join("a.kdbx.age")).is_ok());
        assert!(check_export_path(&dir.path().join("a.kdbx")).is_err());
        assert!(check_export_path(&dir.path().join(".kdbx.age")).is_err());
        assert!(check_export_path(Path::new("rel/a.kdbx.age")).is_err());
        let other = dir.path().join("b.kdbx.age");
        std::fs::write(&other, b"not age").unwrap();
        assert!(check_export_path(&other).is_err());
        std::fs::write(&other, b"-----BEGIN AGE ENCRYPTED FILE-----\n").unwrap();
        assert!(check_export_path(&other).is_ok());
    }
}
