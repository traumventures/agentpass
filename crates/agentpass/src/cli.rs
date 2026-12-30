//! Command-line interface.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::identity::{Identity, KeyKind};
use crate::ipc::{
    AccessChange, Client, ConfirmAction, DaemonError, ErrorCode, FlowState, Request, Response,
    VaultStatus,
};
use crate::secmem::{self, SecureBuf};
use crate::source;
use crate::vault::{self, Vault};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_LOCKED: i32 = 3;
pub const EXIT_NOT_FOUND: i32 = 4;
pub const EXIT_TIMEOUT: i32 = 5;

const AFTER_HELP: &str = "\
Typical agent workflow:
  agentpass find github               # every vault you can reach: source:key
  agentpass get GITHUB_TOKEN          # exit code 3 means the vault is locked
  agentpass unlock                    # prints a link; the user unlocks for 24h
  agentpass wait                      # blocks until the user has unlocked
  agentpass get GITHUB_TOKEN | gh auth login --with-token
  agentpass run -e NPM_TOKEN -- npm publish
  agentpass get kajo:production/DB_URL | psql -f -   # a vault elsewhere

Teach your coding agent: `agentpass init-skill` (or `agentpass skill`).

Adding secrets works while locked and nobody sees the value:
  agentpass generate production/DB_PASSWORD   # random value, stored encrypted
  some-cli create-token | agentpass set CI_TOKEN   # store a command's output
  agentpass request KEY                       # the user types it in the browser
Renaming, moving and deleting also need no browser:
  agentpass mv production/DB_PASSWORD staging/   # needs an unlocked vault
  agentpass rm -r old/                           # works while locked

Never capture a secret into your own context: pipe `get` straight into the
command that needs it, or use `run` to pass it as an environment variable.

Exit codes: 0 ok, 1 error, 2 usage, 3 locked, 4 not found, 5 timeout.";

#[derive(Parser)]
#[command(name = "agentpass", version, about = "A passkey-unlocked password manager for AI agents", after_help = AFTER_HELP)]
struct Cli {
    /// Vault file, relative to the current directory (or a name: `prod` =
    /// prod.agentpass.toml). Needed when a directory has several vaults.
    /// Default: the only *.agentpass.toml in the current directory or the
    /// nearest parent.
    #[arg(
        long = "file",
        short = 'f',
        visible_alias = "vault",
        global = true,
        env = "AGENTPASS_FILE",
        value_name = "PATH"
    )]
    file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault and register its first passkey in the browser.
    Setup {
        /// Display name of the vault (default: directory name).
        #[arg(long)]
        name: Option<String>,
        /// Label for the passkey.
        #[arg(long)]
        label: Option<String>,
        #[command(flatten)]
        browser: BrowserArgs,
    },
    /// Manage the passkeys that can unlock the vault.
    #[command(subcommand)]
    Passkey(PasskeyCommand),
    /// Open the secrets editor in the browser: add, change, rename and
    /// delete secrets and folders (asks for your passkey).
    Edit {
        #[command(flatten)]
        browser: BrowserArgs,
    },
    /// Ask the user for one secret. Opens a page where the user enters the
    /// value and can change the suggested name, folder and description.
    /// Blocks until done; prints the final secret name on stdout.
    Request {
        /// Suggested name, with folders if any (e.g. production/STRIPE_KEY).
        key: String,
        /// Suggested description.
        #[arg(short, long)]
        description: Option<String>,
        /// Why the secret is needed (shown to the user).
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        browser: BrowserArgs,
    },
    /// Add a new item in one step: a login, secret, card, note or totp, with
    /// its metadata. Reads the value from stdin, or makes one with
    /// --generate. Needs no unlock, no passkey and no browser, and never
    /// replaces an existing item. `source:key` adds to another vault.
    #[command(aliases = ["create", "save"])]
    Add {
        /// Name, with folders if any (e.g. web/GitHub).
        key: String,
        /// secret, login, card, note or totp.
        #[arg(long = "type", value_name = "TYPE", default_value = "secret")]
        kind: vault::ItemType,
        /// Website or service URL.
        #[arg(long)]
        url: Option<String>,
        /// User name or e-mail of a login.
        #[arg(long)]
        username: Option<String>,
        /// Label (repeatable).
        #[arg(long = "label", value_name = "LABEL")]
        labels: Vec<String>,
        /// What agents may do with the values: use, fill or none. Default:
        /// fill for a login with a URL, none for banks, payment services,
        /// logins without a URL and cards, use for the rest.
        #[arg(long, value_name = "ACCESS")]
        agents: Option<vault::AgentAccess>,
        #[arg(short, long)]
        description: Option<String>,
        /// Store into this field instead of the type's main field.
        #[arg(long)]
        field: Option<String>,
        /// Store a random value instead of reading one from stdin.
        #[arg(long)]
        generate: bool,
        /// Number of characters for --generate.
        #[arg(short, long, default_value_t = 32, requires = "generate")]
        length: usize,
        /// Characters to draw from for --generate.
        #[arg(long, value_enum, default_value_t = Charset::Alnum, requires = "generate")]
        charset: Charset,
        /// Keep a trailing newline of stdin.
        #[arg(long, conflicts_with = "generate")]
        keep_newline: bool,
    },
    /// Generate a random secret and store it. Works while locked; the value
    /// is never printed. With `-- COMMAND`, also runs the command with the
    /// new value in its environment (e.g. to set a database password) and
    /// keeps the secret only if the command succeeds.
    Generate {
        /// Name, with folders if any (e.g. production/DB_PASSWORD).
        key: String,
        #[arg(short, long)]
        description: Option<String>,
        /// Number of characters.
        #[arg(short, long, default_value_t = 32)]
        length: usize,
        /// Characters to draw from.
        #[arg(long, value_enum, default_value_t = Charset::Alnum)]
        charset: Charset,
        /// Replace an existing secret with this name.
        #[arg(long)]
        force: bool,
        /// Store into this field of the item instead of its main field
        /// (e.g. `--field api_key` on a login).
        #[arg(long)]
        field: Option<String>,
        /// Environment variable for COMMAND (default: the last part of KEY).
        #[arg(short = 'e', long = "env", value_name = "NAME", requires = "command")]
        env: Option<String>,
        /// Command to run with the new value (after `--`).
        #[arg(last = true)]
        command: Vec<OsString>,
    },
    /// Store a secret read from stdin, e.g. piped from the command that
    /// created it. Works while locked; the value is never printed. One
    /// trailing newline is removed.
    Set {
        /// Name, with folders if any (e.g. production/STRIPE_KEY).
        key: String,
        #[arg(short, long)]
        description: Option<String>,
        /// Replace an existing secret with this name.
        #[arg(long)]
        force: bool,
        /// Store into this field of the item instead of its main field
        /// (e.g. `--field api_key` on a login).
        #[arg(long)]
        field: Option<String>,
        /// Keep a trailing newline.
        #[arg(long)]
        keep_newline: bool,
    },
    /// Rename a secret or move it into another folder; with a folder as
    /// SOURCE (`prod/`), moves everything in it. Needs an unlocked vault
    /// (values are re-encrypted under their new names). Never overwrites.
    /// `source:key` moves a single item into another vault (both unlocked;
    /// an item agents may not read asks for a passkey).
    #[command(alias = "rename")]
    Mv {
        /// Secret name, or a folder ending in `/`.
        from: String,
        /// New name, or a folder ending in `/` to keep the last part of the
        /// name (`/` alone is the top level).
        to: String,
    },
    /// Delete secrets. Works while locked.
    #[command(alias = "remove")]
    Rm {
        /// Secret names, or folders ending in `/` (with --recursive).
        #[arg(required = true)]
        keys: Vec<String>,
        /// Delete folders with everything in them.
        #[arg(short, long)]
        recursive: bool,
    },
    /// Search every source (and the vault here) by name, description, URL,
    /// username or label; prints `source:key` addresses for `get` and `run`.
    /// Works while locked; never shows a value.
    Find {
        /// Words that must all appear; none lists everything.
        query: Vec<String>,
        /// Only items of this type (secret, login, card, note, ...).
        #[arg(long = "type", value_name = "TYPE")]
        kind: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// The sources: every vault you can reach, by short name.
    #[command(args_conflicts_with_subcommands = true)]
    Sources {
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        cmd: Option<SourcesCommand>,
    },
    /// List secret names and descriptions. Works while locked.
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Request an unlock: prints a link for the user to open; returns at once.
    /// The page preselects 24 hours; the vault always locks again on its own.
    Unlock {
        /// Ignored: the page always preselects 24 hours. Accepted so older
        /// instructions keep working.
        #[arg(long, value_name = "DURATION", hide = true)]
        suggest: Option<String>,
        /// Open the link in the default browser.
        #[arg(long)]
        open: bool,
        /// Unlock with a paper key (see `agentpass recovery add`) instead of a
        /// passkey, for 24 hours. Reads it from the terminal or stdin.
        #[arg(long, conflicts_with_all = ["open", "suggest", "force"])]
        paper_key: bool,
        /// Request a new unlock even if the vault is already unlocked.
        #[arg(long)]
        force: bool,
    },
    /// Block until the vault is unlocked, or until the browser step with
    /// the given flow ID (printed by unlock, setup, request, edit) is done.
    Wait {
        /// Give up after this long (exit code 5). "0" waits forever.
        #[arg(long, default_value = "10m", value_name = "DURATION")]
        timeout: String,
        /// Wait for a browser step (setup, request, edit, passkey add) by
        /// the ID it printed, instead of an unlock. Prints its result, e.g.
        /// the final name of a requested secret.
        #[arg(value_name = "FLOW_ID")]
        flow: Option<String>,
    },
    /// Write a secret's value to stdout, for piping into another command.
    Get {
        /// `KEY`, or `SOURCE:KEY` for a vault elsewhere (see `find`).
        key: String,
        /// Allow printing to a terminal.
        #[arg(long)]
        reveal: bool,
        /// Read this field of the item instead of its main field.
        #[arg(long)]
        field: Option<String>,
        /// Print the current one-time code from the item's `totp` field
        /// (or --field), which holds a base32 secret or an otpauth:// URI.
        #[arg(long, conflicts_with = "reveal")]
        totp: bool,
        /// Autofill: the address of the page the value goes into. Declined
        /// unless KEY is a login whose signed URL names that site.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
    },
    /// Autofill: the logins of the unlocked vaults that fit a page (by their
    /// signed URL). Names, users and URLs only, never a value.
    Logins {
        /// Address of the page.
        url: String,
        #[arg(long)]
        json: bool,
    },
    /// Let agents pay with a card on one site, confirmed now with a passkey:
    /// for the given number of payments and time, the browser may fill the
    /// card into that site's checkout without asking again. Agents never see
    /// the number. Prints the mandate id (for `revoke`).
    Mandate {
        /// The card, as `source:key` or a name in this vault.
        card: String,
        /// The shop (`shop.example` or its address); subdomains count.
        #[arg(long)]
        site: String,
        /// The most a payment may cost (`50 EUR`); the agent and the
        /// browser's checkout check it, the daemon only shows it.
        #[arg(long, value_name = "AMOUNT")]
        max: Option<String>,
        /// How many payments (1 to 20).
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// How long it holds (`2h`, `3d`; at most 7 days, ends on lock).
        #[arg(long, default_value = "2h")]
        valid: String,
        /// What it is for, shown when confirming and in `mandates`.
        #[arg(long)]
        purpose: Option<String>,
        /// Print the link and the flow id and return at once (for a bridge
        /// that brings the page to the person's Mac); `agentpass wait FLOW`
        /// blocks until it is confirmed, the flow id is the mandate id.
        #[arg(long)]
        no_wait: bool,
    },
    /// The mandates that still hold (metadata only).
    Mandates {
        #[arg(long)]
        json: bool,
    },
    /// Withdraw a mandate before it runs out.
    Revoke {
        /// The id `mandate` printed (see `mandates`).
        id: String,
    },
    /// What agents did with secrets: reads, fills, payments, changes.
    /// Never shows a value.
    Audit {
        /// How many of the latest events.
        #[arg(short = 'n', default_value_t = 50)]
        n: usize,
        #[arg(long)]
        json: bool,
    },
    /// Run a command with secrets in its environment.
    #[command(arg_required_else_help = true)]
    Run {
        /// Secret to export: KEY or SOURCE:KEY, or NAME=... to use another
        /// variable name (default: the last part of the key).
        #[arg(short = 'e', long = "env", value_name = "[NAME=]KEY", required = true)]
        env: Vec<String>,
        /// Command and arguments.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Lock the vault now (wipes its key from memory).
    Lock {
        /// Lock every unlocked vault.
        #[arg(long)]
        all: bool,
    },
    /// Show whether the vault is unlocked and for how long. Exit code 3 if locked.
    Status {
        /// Show every unlocked vault.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show the vault's name, or rename it and set its scope and owners.
    Name {
        /// New name (1 to 64 characters).
        new_name: Option<String>,
        /// shared (a team vault) or private (one person's business logins).
        #[arg(long)]
        scope: Option<vault::Scope>,
        /// Owner, e.g. a handle (repeatable); replaces the owners.
        #[arg(long = "owner", value_name = "OWNER")]
        owners: Vec<String>,
    },
    /// Change an item's type, URL, username, labels, agent access or
    /// description without touching its values. Works while locked and
    /// creates the item if it does not exist yet.
    Meta {
        /// Item name, with folders if any.
        key: String,
        /// secret, login, card, note or totp.
        #[arg(long = "type", value_name = "TYPE")]
        kind: Option<vault::ItemType>,
        /// Website or service URL ("" clears it).
        #[arg(long)]
        url: Option<String>,
        /// User name or e-mail of a login ("" clears it).
        #[arg(long)]
        username: Option<String>,
        /// Label (repeatable); replaces all labels.
        #[arg(long = "label", value_name = "LABEL")]
        labels: Vec<String>,
        /// Remove all labels.
        #[arg(long, conflicts_with = "labels")]
        clear_labels: bool,
        /// What agents may do with the values: use (read them: `get`, `run`),
        /// fill (only into the page of the item's URL, never shown) or none
        /// (an item without values yet: as with `add`; aliases get, run, deny). Sealed into
        /// every value; widening asks for a passkey.
        #[arg(long, value_name = "ACCESS")]
        agents: Option<vault::AgentAccess>,
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Set what agents may do with many items at once, confirmed with one
    /// passkey: `agents fill --logins` opens every website login for
    /// filling, except banks and payment services. Closing (none) needs no
    /// passkey.
    Agents {
        /// use (read the values: `get`, `run`), fill (only into the page of
        /// the item's URL, never shown) or none.
        #[arg(value_name = "ACCESS")]
        access: vault::AgentAccess,
        /// Items to change; a bank or payment service only when named here.
        #[arg(value_name = "KEY")]
        keys: Vec<String>,
        /// Every login with a URL, except banks and payment services.
        #[arg(long)]
        logins: bool,
        /// Correct an item's URL in the same confirmation (repeatable).
        #[arg(long = "url", value_name = "KEY=URL")]
        urls: Vec<String>,
        /// Print the link and flow id, and don't wait (see `agentpass wait`).
        #[arg(long)]
        no_wait: bool,
    },
    /// Check that the vault's keys, scope, owners and every item's type,
    /// URL, user name and agent access are signed with the vault key (they
    /// are plain text in the file). Needs the vault unlocked (`--accept`
    /// does not). Unverified items stay closed to agents.
    Verify {
        /// Accept what is unverified now, confirmed with a passkey: the
        /// vault's keys and owners, and the named items (all unverified ones
        /// if none are named).
        #[arg(long)]
        accept: bool,
        /// Items to accept (with --accept).
        #[arg(requires = "accept")]
        keys: Vec<String>,
    },
    /// Manage paper keys: printed keys that unlock the vault without a
    /// passkey, so a lost passkey does not lock you out.
    #[command(subcommand)]
    Recovery(RecoveryCommand),
    /// Your identity: one key for every vault that lists you as a member.
    /// The first `agentpass unlock` with your passkey creates it. Without a
    /// subcommand, shows it and its public recipient (age1…) to give to
    /// whoever adds you to a vault.
    Identity {
        #[command(subcommand)]
        command: Option<IdentityCommand>,
    },
    /// Manage members: people whose identity opens the vault, added with
    /// their public recipient alone, without enrolling their passkey here.
    #[command(subcommand)]
    Member(MemberCommand),
    /// Emergency export of every item into a password-protected KeePass
    /// file (KDBX 4). Asks for a new password; for a person at a terminal.
    Export {
        /// Target file (.kdbx).
        #[arg(long, value_name = "FILE")]
        keepass: PathBuf,
        /// Overwrite FILE if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Back up the vaults: copies the (encrypted) vault files into a git
    /// repository, writes an emergency export per vault (every item as
    /// KeePass, encrypted to the paper keys) once a week while the vault
    /// is unlocked (the daemon runs a backup right after an unlock when
    /// one is due), commits and pushes to every remote of the repository.
    /// Writes status.json there; exits non-zero when something failed.
    Backup {
        /// The backup repository (default ~/.local/share/agentpass/backup).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Another vault file to back up, on top of the known ones.
        #[arg(long, value_name = "FILE")]
        include: Vec<PathBuf>,
        /// Days between emergency exports.
        #[arg(long, value_name = "DAYS", default_value_t = 7)]
        export_days: u64,
        /// Run the backup once a day (systemd user timer, launchd on macOS)
        /// instead of now.
        #[arg(long)]
        install: bool,
    },

    /// Import the CSV export of another password manager. Shows what it
    /// adds and asks before writing; rows already in the vault (same URL
    /// and user name, or a note or card of the same name) are left out.
    Import {
        /// Where the file comes from.
        #[arg(long, value_name = "MANAGER")]
        from: crate::import::Source,
        /// The CSV file.
        #[arg(value_name = "CSV")]
        csv: PathBuf,
        /// Only show what would be imported.
        #[arg(long)]
        dry_run: bool,
        /// What agents may do with every imported item: use, fill or none.
        /// Default: website logins fill (into their own site, never shown);
        /// banks and payment services, notes and other items none. Cards are
        /// always none. Change it later with `agentpass agents`.
        #[arg(long, value_name = "ACCESS")]
        agents: Option<vault::AgentAccess>,
        /// Import without asking (needed when not at a terminal). With
        /// --sort: only the rows sorted as business.
        #[arg(long)]
        yes: bool,
        /// Print each row's metadata as JSON (id, key, type, URL, host, user
        /// name, folder/vault) without any value, for an agent to sort the
        /// rows. Needs no vault.
        #[arg(long, conflicts_with_all = ["dry_run", "sort", "agents", "yes"])]
        metadata: bool,
        /// A sort file ({"items": [{"id", "key", "class", "reason"}]}, class
        /// business, private or unsure): offers only the rows, preselects
        /// business, leaves out cards.
        #[arg(long, value_name = "FILE")]
        sort: Option<PathBuf>,
    },
    /// Print the agent skill (SKILL.md) that teaches coding agents to use
    /// agentpass safely.
    Skill,
    /// Install the agent skill for Claude Code, Codex, Cursor, Copilot,
    /// Gemini CLI or OpenCode (interactive unless flags are given).
    InitSkill {
        /// Agent to install for (repeatable).
        #[arg(long = "tool", value_enum, value_name = "AGENT")]
        tools: Vec<crate::skill::Tool>,
        /// Install for every supported agent.
        #[arg(long, conflicts_with = "tools")]
        all: bool,
        /// Install into your home directory (all projects).
        #[arg(long, conflicts_with = "project")]
        global: bool,
        /// Install into the current project (git root).
        #[arg(long)]
        project: bool,
        /// Don't ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
    /// Run the background daemon (started automatically).
    #[command(hide = true)]
    Daemon {
        /// Stop the running daemon (locks everything).
        #[arg(long)]
        stop: bool,
    },
}

#[derive(Subcommand)]
enum SourcesCommand {
    /// List the sources (the default).
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Register a vault file (or the vault of a directory) as a source.
    Add {
        path: PathBuf,
        /// Short name used in addresses (`NAME:key`); default: from the vault's name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Forget a source; the vault file stays.
    #[command(alias = "rm")]
    Remove { name: String },
}

#[derive(Subcommand)]
enum PasskeyCommand {
    /// Register another passkey (a second security key, or a co-owner's).
    /// An enrolled passkey confirms it first; the vault stays locked.
    Add {
        #[arg(long)]
        label: Option<String>,
        /// Whose passkey it is: one of the vault's owners (`agentpass name
        /// --owner`). A private vault takes only its owner's passkeys.
        #[arg(long)]
        owner: Option<String>,
        #[command(flatten)]
        browser: BrowserArgs,
    },
    /// List enrolled passkeys.
    #[command(alias = "ls")]
    List,
    /// Remove a passkey by label or credential id, confirmed with a passkey.
    /// Rotates the vault key so the removed passkey cannot unlock it again.
    #[command(alias = "rm")]
    Remove { passkey: String },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Add a paper key to your identity: shown once on the terminal, it
    /// opens your identity (and every vault you are a member of) without a
    /// passkey. Needs your identity unlocked (a passkey unlock first).
    Paper {
        #[arg(long)]
        label: Option<String>,
        /// Type in a paper key you already wrote down instead of a new one.
        #[arg(long)]
        existing: bool,
    },
}

#[derive(Subcommand)]
enum MemberCommand {
    /// List the vault's members.
    #[command(alias = "ls")]
    List,
    /// Add a member, confirmed with a passkey. Without RECIPIENT, adds your
    /// own identity when NAME is its name.
    Add {
        name: String,
        /// The member's identity (age1…), from `agentpass identity`.
        recipient: Option<String>,
    },
    /// Remove a member by name or recipient, confirmed with a passkey.
    /// Rotates the vault key so their identity cannot unlock it again.
    #[command(alias = "rm")]
    Remove { member: String },
}

#[derive(Subcommand)]
enum RecoveryCommand {
    /// Create a paper key, confirmed with a passkey. It is shown once on the
    /// terminal to write down; the vault stores only its public half.
    /// With `--all`, one paper key for every vault this user has opened
    /// (each vault still confirms with a passkey); with `--existing`, adds a
    /// paper key you already hold instead of a new one.
    Add {
        #[arg(long)]
        label: Option<String>,
        /// Add the key to every registered source (`agentpass sources`)
        /// and this directory's vault that does not have it yet. Empty vaults are
        /// left out.
        #[arg(long)]
        all: bool,
        /// Type in a paper key you already wrote down (it is not shown)
        /// instead of creating a new one.
        #[arg(long)]
        existing: bool,
    },
    /// List paper keys.
    #[command(alias = "ls")]
    List,
    /// Remove a paper key by label, confirmed with a passkey. Rotates the
    /// vault key so the removed paper key cannot unlock it again.
    #[command(alias = "rm")]
    Remove { label: String },
}
#[derive(Args)]
struct BrowserArgs {
    /// Open the link in the default browser.
    #[arg(long)]
    open: bool,
    /// Block until the browser step is done instead of returning at once.
    #[arg(long)]
    wait: bool,
    /// With --wait: how long to wait.
    #[arg(long, default_value = "60m", value_name = "DURATION")]
    timeout: String,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Charset {
    /// Letters and digits.
    Alnum,
    /// Letters, digits and `-_.~!@#%^+=`.
    Symbols,
    /// Lowercase hexadecimal.
    Hex,
    /// Digits only.
    Digits,
}

impl Charset {
    fn alphabet(self) -> &'static [u8] {
        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        match self {
            Charset::Alnum => ALNUM,
            Charset::Symbols => {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~!@#%^+="
            }
            Charset::Hex => b"0123456789abcdef",
            Charset::Digits => b"0123456789",
        }
    }
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What [`store_secret`] replaced.
struct Stored {
    /// The item as it was before, if it existed.
    item: Option<vault::Item>,
    /// Whether the field already had a value.
    replaced: bool,
}

/// Stores `value` in `field` of `key` (default: the item's main field),
/// loading, changing and saving under the vault lock.
fn store_secret(
    v: &Vault,
    key: &str,
    field: Option<&str>,
    value: &[u8],
    description: Option<String>,
    force: bool,
) -> Result<Stored> {
    vault::validate_key_name(key).map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
    if let Some(f) = field {
        vault::validate_field_name(f).map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
    }
    let _guard = vault::lock_for_update(&v.path)?;
    let mut v = Vault::load(&v.path)?;
    let item = v.file.secrets.get(key).cloned();
    let replaced = item
        .as_ref()
        .is_some_and(|i| i.fields.contains_key(field.unwrap_or(i.main_field())));
    if replaced && !force {
        return Err(exit(
            EXIT_USAGE,
            format!("{key} already has a value; pass --force to replace it"),
        ));
    }
    match field {
        None => v.set_secret(key, value, description)?,
        Some(f) => {
            v.set_field(key, f, value)?;
            if let Some(d) = description {
                v.set_meta(
                    key,
                    vault::ItemMeta {
                        description: Some(d),
                        ..Default::default()
                    },
                )?;
            }
        }
    }
    v.save()?;
    drop(_guard);
    settle_if_unlocked(&v.path);
    Ok(Stored { item, replaced })
}

/// Lets a running daemon reseal and sign what was just stored without the
/// key (a new field stays closed to agents until then). Best effort: while
/// locked, the next unlock does it.
fn settle_if_unlocked(path: &Path) {
    if let Some(client) = Client::existing() {
        let _ = client.request(&Request::Settle {
            vault_path: path.to_owned(),
        });
    }
}
/// Keys inside folder `folder` (with or without a trailing `/`).
fn folder_keys(v: &Vault, folder: &str) -> Vec<String> {
    let prefix = format!("{}/", folder.trim_end_matches('/'));
    v.file
        .secrets
        .keys()
        .filter(|k| k.starts_with(&prefix))
        .cloned()
        .collect()
}

/// The (old, new) names for `agentpass mv FROM TO`.
fn plan_moves(v: &Vault, from: &str, to: &str) -> Result<Vec<(String, String)>> {
    let into_folder = |to: &str, last: &str| {
        let folder = to.trim_end_matches('/');
        if folder.is_empty() {
            last.to_owned()
        } else {
            format!("{folder}/{last}")
        }
    };
    let renames: Vec<(String, String)> =
        if !from.ends_with('/') && v.file.secrets.contains_key(from) {
            let target = if to.ends_with('/') {
                into_folder(to, from.rsplit('/').next().unwrap_or(from))
            } else {
                to.to_owned()
            };
            vec![(from.to_owned(), target)]
        } else {
            let prefix = format!("{}/", from.trim_end_matches('/'));
            let inside = folder_keys(v, from);
            if inside.is_empty() {
                return Err(exit(
                    EXIT_NOT_FOUND,
                    format!("no secret or folder named {from:?}"),
                ));
            }
            inside
                .into_iter()
                .map(|k| {
                    let target = into_folder(to, &k[prefix.len()..]);
                    (k, target)
                })
                .collect()
        };
    for (old, new) in &renames {
        vault::validate_key_name(new).map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
        if old == new {
            return Err(exit(EXIT_USAGE, format!("{old} already has that name")));
        }
    }
    Ok(renames)
}
/// Undoes [`store_secret`]: puts back the replaced item or removes the new one.
fn restore_secret(v: &Vault, key: &str, previous: Option<vault::Item>) -> Result<()> {
    let _guard = vault::lock_for_update(&v.path)?;
    let mut v = Vault::load(&v.path)?;
    match previous {
        Some(item) => v.file.secrets.insert(key.to_owned(), item),
        None => v.file.secrets.remove(key),
    };
    v.save()
}

/// An error with a specific exit code.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct Exit {
    code: i32,
    message: String,
}

fn exit(code: i32, message: impl Into<String>) -> anyhow::Error {
    Exit {
        code,
        message: message.into(),
    }
    .into()
}

pub fn main() -> i32 {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            let code = if let Some(x) = e.downcast_ref::<Exit>() {
                x.code
            } else if e.downcast_ref::<vault::AmbiguousVault>().is_some() {
                EXIT_USAGE
            } else if let Some(d) = e.downcast_ref::<DaemonError>() {
                match d.code {
                    ErrorCode::Locked => EXIT_LOCKED,
                    ErrorCode::NotFound => EXIT_NOT_FOUND,
                    ErrorCode::Invalid => EXIT_USAGE,
                    ErrorCode::Internal | ErrorCode::Declined => EXIT_ERROR,
                }
            } else {
                EXIT_ERROR
            };
            eprintln!("agentpass: {e:#}");
            code
        }
    }
}

fn parse_duration(s: &str) -> Result<Duration> {
    humantime::parse_duration(s.trim())
        .map_err(|e| exit(EXIT_USAGE, format!("invalid duration {s:?}: {e}")))
}

fn fmt_secs(secs: u64) -> String {
    // Round to the minute above one hour, to the second below.
    let secs = if secs >= 3600 { secs / 60 * 60 } else { secs };
    humantime::format_duration(Duration::from_secs(secs)).to_string()
}

fn locate(cli_vault: Option<&Path>) -> Result<Vault> {
    Vault::load(&vault::locate(cli_vault)?)
}

fn run(cli: Cli) -> Result<i32> {
    let vault_arg = cli.file.as_deref();
    match cli.command {
        Command::Setup {
            name,
            label,
            browser,
        } => {
            let path = vault::new_vault_path(vault_arg)?;
            if path.exists() {
                bail!("{} already exists", path.display());
            }
            let name = match name {
                Some(n) => {
                    vault::validate_vault_name(&n).map_err(|e| exit(EXIT_USAGE, e.to_string()))?
                }
                None if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() => {
                    dialoguer::Input::<String>::with_theme(
                        &dialoguer::theme::ColorfulTheme::default(),
                    )
                    .with_prompt("Vault name")
                    .default(vault::default_name(&path))
                    .validate_with(|n: &String| {
                        vault::validate_vault_name(n)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    })
                    .interact_text()?
                }
                None => vault::default_name(&path),
            };
            eprintln!("Creating vault \"{name}\" at {}", path.display());
            let name = Some(name);
            let client = Client::connect_or_spawn()?;
            let resp = client.request(&Request::Setup {
                vault_path: path.clone(),
                name,
                label,
            })?;
            browser_flow(
                &client,
                resp,
                &browser,
                "create the vault and register a passkey",
            )
            .map(|_| EXIT_OK)
        }
        Command::Passkey(PasskeyCommand::Add {
            label,
            owner,
            browser,
        }) => {
            let v = locate(vault_arg)?;
            if let Some(o) = &owner {
                if !v.file.owners.contains(o) {
                    return Err(exit(
                        EXIT_USAGE,
                        format!(
                            "{o} is not an owner of vault {}; add them first with `agentpass name --owner`",
                            v.name()
                        ),
                    ));
                }
            }
            let client = Client::connect_or_spawn()?;
            let grant = confirm_in_browser(
                &client,
                &v,
                ConfirmAction::Enroll { owner },
                "confirm with an enrolled passkey",
            )?;
            let resp = client.request(&Request::Enroll {
                vault_path: v.path.clone(),
                label,
                grant: Some(grant),
            })?;
            browser_flow(&client, resp, &browser, "register an additional passkey").map(|_| EXIT_OK)
        }
        Command::Passkey(PasskeyCommand::List) => {
            let v = locate(vault_arg)?;
            for p in &v.file.passkeys {
                let id = &p.credential_id;
                let short = &id[..id.len().min(16)];
                match &p.created {
                    Some(c) => println!(
                        "{}\t{short}…\t{}\tadded {c}",
                        p.label,
                        p.owner.as_deref().unwrap_or("-")
                    ),
                    None => println!(
                        "{}\t{short}…\t{}",
                        p.label,
                        p.owner.as_deref().unwrap_or("-")
                    ),
                }
            }
            Ok(EXIT_OK)
        }
        Command::Passkey(PasskeyCommand::Remove { passkey }) => {
            let v = locate(vault_arg)?;
            let client = Client::connect_or_spawn()?;
            confirm_in_browser(
                &client,
                &v,
                ConfirmAction::RemoveKey {
                    passkey: Some(passkey.clone()),
                    recovery: None,
                },
                "confirm removing the passkey",
            )?;
            eprintln!(
                        "Removed passkey {passkey:?} and rotated the vault key. Older copies of the vault file (backups, git history) still open with it."
                    );
            Ok(EXIT_OK)
        }
        Command::Identity { command } => identity_command(command),
        Command::Member(cmd) => member_command(vault_arg, cmd),
        Command::Recovery(RecoveryCommand::Add {
            label,
            all,
            existing,
        }) => {
            let vaults = if all {
                let here = vault::locate(vault_arg).ok();
                let paths = here.into_iter().chain(crate::backup::known_vault_paths());
                let (vaults, skipped) =
                    paper_key_targets(paths.filter_map(|p| Vault::load(&p).ok()));
                for (name, why) in skipped {
                    eprintln!("Skipping vault {name}: {why}.");
                }
                if vaults.is_empty() {
                    bail!("no vault to add a paper key to");
                }
                vaults
            } else {
                vec![locate(vault_arg)?]
            };
            add_paper_key(&vaults, label, existing)
        }
        Command::Recovery(RecoveryCommand::List) => {
            let v = locate(vault_arg)?;
            for r in &v.file.recovery {
                match &r.created {
                    Some(c) => println!("{}\tadded {c}", r.label),
                    None => println!("{}", r.label),
                }
            }
            Ok(EXIT_OK)
        }
        Command::Recovery(RecoveryCommand::Remove { label }) => {
            let v = locate(vault_arg)?;
            let client = Client::connect_or_spawn()?;
            confirm_in_browser(
                &client,
                &v,
                ConfirmAction::RemoveKey {
                    passkey: None,
                    recovery: Some(label.clone()),
                },
                "confirm removing the paper key",
            )?;
            eprintln!("Removed paper key {label:?} and rotated the vault key.");
            Ok(EXIT_OK)
        }
        Command::Meta {
            key,
            kind,
            url,
            username,
            labels,
            clear_labels,
            agents,
            description,
        } => {
            vault::validate_key_name(&key).map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
            let meta = vault::ItemMeta {
                kind,
                description,
                url,
                username,
                labels: if clear_labels {
                    Some(Vec::new())
                } else {
                    (!labels.is_empty()).then_some(labels)
                },
                agents,
            };
            if meta.is_empty() {
                return Err(exit(
                            EXIT_USAGE,
                            "nothing to change; pass --type, --url, --username, --label, --agents or --description",
                        ));
            }
            let agents_given = meta.agents.is_some();
            let signed_change =
                meta.kind.is_some() || meta.url.is_some() || meta.username.is_some();
            let path = vault::locate(vault_arg)?;
            let _guard = vault::lock_for_update(&path)?;
            let mut v = Vault::load(&path)?;
            let before = v.file.secrets.get(&key).cloned();
            v.set_meta(&key, meta)
                .map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
            // Still without values: a new item gets the access `add` would
            // give it, unless a person or agent chose another one before.
            let untouched = before
                .as_ref()
                .is_none_or(|b| b.fields.is_empty() && b.agent_access() == b.new_item_agents(&key));
            if !agents_given && untouched {
                let item = v.file.secrets.get_mut(&key).expect("just set");
                item.declare_agents(item.new_item_agents(&key));
            }
            // The access is sealed into every value and signed: widening it
            // is a person's decision (the daemon reseals after a passkey),
            // narrowing to `fill` needs the vault key (the daemon, unlocked),
            // closing needs nothing and must outlast someone restoring the
            // old `agents` line (the values get wrapped under a new item id).
            let was = before
                .as_ref()
                .filter(|b| !b.fields.is_empty())
                .map(|b| b.agent_access());
            let wanted = v.file.secrets[&key].agent_access();
            let (opens, narrows) = match was {
                Some(was) if was != wanted && wanted.allows(was) => (Some(wanted), None),
                Some(was) if was != wanted && wanted != vault::AgentAccess::None => {
                    (None, Some(wanted))
                }
                _ => (None, None),
            };
            if let (Some(was), vault::AgentAccess::None) = (was, wanted) {
                if was != wanted {
                    v.close_item(&key)?;
                }
            }
            if opens.is_some() || narrows.is_some() {
                v.file.secrets.get_mut(&key).expect("just set").agents = was;
            }
            v.save()?;
            drop(_guard);
            eprintln!(
                "{} {key} in vault {}",
                if before.is_none() {
                    "Created"
                } else {
                    "Updated"
                },
                v.name()
            );
            if let Some(access) = opens {
                let client = Client::connect_or_spawn()?;
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::OpenItem {
                        key: key.clone(),
                        access: Some(access),
                    },
                    match access {
                        vault::AgentAccess::Fill => "confirm that agents may fill it into its site",
                        _ => "confirm that agents may use it",
                    },
                )?;
            } else if let Some(access) = narrows {
                let client = Client::existing().ok_or_else(|| locked(&v))?;
                client.request(&Request::Narrow {
                    vault_path: v.path.clone(),
                    key: key.clone(),
                    access,
                })?;
                eprintln!("Agents may now only {} {key}", access.as_str());
            } else if signed_change && !v.file.secrets[&key].fields.is_empty() {
                // Type, URL and user name are signed; a change without the
                // key closes the item until a person accepts it.
                if std::io::stderr().is_terminal() {
                    let client = Client::connect_or_spawn()?;
                    confirm_in_browser(
                        &client,
                        &v,
                        ConfirmAction::AcceptItems {
                            keys: vec![key.clone()],
                        },
                        "confirm the new details",
                    )?;
                } else {
                    eprintln!(
                        "{key} is unverified until a person runs `agentpass verify --accept {key}`"
                    );
                }
            } else {
                settle_if_unlocked(&v.path);
            }
            Ok(EXIT_OK)
        }
        Command::Agents {
            access,
            keys,
            logins,
            urls,
            no_wait,
        } => set_agents(&locate(vault_arg)?, access, keys, logins, &urls, no_wait),
        Command::Verify { accept, keys } => {
            let v = locate(vault_arg)?;
            let client = Client::connect_or_spawn()?;
            let answer = client.request(&Request::Verify {
                vault_path: v.path.clone(),
            });
            // The passkey of each confirmation opens the vault key by itself,
            // so accepting needs no unlock; only the listing does.
            if accept
                && answer.as_ref().is_err_and(|e| {
                    e.downcast_ref::<DaemonError>()
                        .is_some_and(|d| d.code == ErrorCode::Locked)
                })
            {
                eprintln!(
                    "Vault {} is locked, so nothing is listed; accepting it as it is now",
                    v.name()
                );
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::AcceptVault,
                    "accept who can open the vault",
                )?;
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::AcceptItems { keys },
                    "accept the items as listed",
                )?;
                return Ok(EXIT_OK);
            }
            let Response::Verified {
                vault_signed,
                unverified,
            } = answer?
            else {
                bail!("unexpected daemon response");
            };
            if vault_signed {
                eprintln!("Keys, scope and owners of vault {}: signed", v.name());
            } else {
                eprintln!(
                    "Keys, scope and owners of vault {}: NOT signed (not accepted yet, or changed outside agentpass)",
                    v.name()
                );
                eprintln!(
                    "  scope {}, owners {}",
                    v.file.scope.map_or("not set", |s| s.as_str()),
                    if v.file.owners.is_empty() {
                        "none".to_owned()
                    } else {
                        v.file.owners.join(", ")
                    }
                );
                for p in &v.file.passkeys {
                    eprintln!(
                        "  passkey {:?} of {}",
                        p.label,
                        p.owner.as_deref().unwrap_or("-")
                    );
                }
                for r in &v.file.recovery {
                    eprintln!("  paper key {:?}", r.label);
                }
            }
            for k in &unverified {
                let item = &v.file.secrets[k];
                println!(
                    "{k}\t{}\t{}\t{}\tunverified",
                    item.kind.as_str(),
                    item.url.as_deref().unwrap_or("-"),
                    item.username.as_deref().unwrap_or("-")
                );
            }
            if !accept {
                return Ok(if vault_signed && unverified.is_empty() {
                    EXIT_OK
                } else {
                    EXIT_ERROR
                });
            }
            if !vault_signed {
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::AcceptVault,
                    "accept who can open the vault",
                )?;
            }
            let keys = if keys.is_empty() { unverified } else { keys };
            if !keys.is_empty() {
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::AcceptItems { keys },
                    "accept the items as listed",
                )?;
            }
            Ok(EXIT_OK)
        }
        Command::Export { keepass, force } => {
            let v = locate(vault_arg)?;
            export_keepass(&v, &keepass, force)
        }
        Command::Backup {
            dir,
            include,
            export_days,
            install,
        } => backup(dir, include, export_days, install),
        Command::Import {
            from,
            csv,
            dry_run,
            agents,
            yes,
            metadata,
            sort,
        } => {
            if metadata {
                return import_metadata(from, &csv);
            }
            let v = locate(vault_arg)?;
            import_csv(&v, from, &csv, dry_run, agents, yes, sort.as_deref())
        }
        Command::Add {
            key,
            kind,
            url,
            username,
            labels,
            agents,
            description,
            field,
            generate,
            length,
            charset,
            keep_newline,
        } => {
            if length == 0 {
                return Err(exit(EXIT_USAGE, "--length must be at least 1"));
            }
            let (v, key) = match key.split_once(':') {
                Some((name, key)) => {
                    let registry = source::Registry::load()?;
                    let s = registry.get(name).ok_or_else(|| {
                        exit(
                            EXIT_USAGE,
                            format!("no source named {name:?}; `agentpass sources` lists them"),
                        )
                    })?;
                    (s.load()?, key.to_owned())
                }
                None => (locate(vault_arg)?, key),
            };
            if !generate {
                piped_input("add")?;
            }
            let _ = secmem::deny_same_user_inspection();
            let value = if generate {
                crate::crypto::random_secret(length, charset.alphabet())?
            } else {
                read_piped_value(keep_newline)?
            };
            let meta = vault::ItemMeta {
                kind: Some(kind),
                description,
                url,
                username,
                labels: Some(labels),
                agents,
            };
            let field = field.as_deref().unwrap_or(kind.primary_field());
            let guard = vault::lock_for_update(&v.path)?;
            let mut v = Vault::load(&v.path)?;
            v.create_item(&key, meta, &[(field, value.as_slice())])
                .map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
            v.save()?;
            drop(guard);
            settle_if_unlocked(&v.path);
            eprintln!("Added {key} ({}) to vault {}", kind.as_str(), v.name());
            match (v.file.secrets[&key].agent_access(), kind) {
                (vault::AgentAccess::None, vault::ItemType::Login) => eprintln!(
                    "It is closed to agents (bank or payment service, no website, or asked for); a person confirms it with `agentpass verify --accept {key}` or opens it for filling with `agentpass agents fill {key}`"
                ),
                (vault::AgentAccess::None, _) => eprintln!(
                    "It is closed to agents; a person opens it for use with `agentpass verify --accept {key}`"
                ),
                (vault::AgentAccess::Fill, _) => {
                    eprintln!("Agents may fill it into its own site, not read it")
                }
                (vault::AgentAccess::Use, _) => {}
            }
            Ok(EXIT_OK)
        }
        Command::Generate {
            key,
            description,
            length,
            charset,
            force,
            env,
            command,
            field,
        } => {
            if length == 0 {
                return Err(exit(EXIT_USAGE, "--length must be at least 1"));
            }
            let env_name = env.unwrap_or_else(|| key.rsplit('/').next().unwrap_or(&key).to_owned());
            if !command.is_empty() && !valid_env_name(&env_name) {
                return Err(exit(
                    EXIT_USAGE,
                    format!("invalid environment variable name {env_name:?}; pass --env NAME"),
                ));
            }
            let v = locate(vault_arg)?;
            let _ = secmem::deny_same_user_inspection();
            let value = crate::crypto::random_secret(length, charset.alphabet())?;
            let previous = store_secret(
                &v,
                &key,
                field.as_deref(),
                value.as_slice(),
                description,
                force,
            )?;
            let what = if previous.replaced {
                "Replaced"
            } else {
                "Stored"
            };
            if command.is_empty() {
                eprintln!(
                    "{what} {key} ({length} random characters) in vault {}",
                    v.name()
                );
                return Ok(EXIT_OK);
            }
            // Written before the command runs so the value can't get lost;
            // rolled back if the command fails.
            let status = std::process::Command::new(&command[0])
                .args(&command[1..])
                .env(&env_name, std::ffi::OsStr::from_bytes(value.as_slice()))
                .status();
            drop(value);
            match status {
                Ok(s) if s.success() => {
                    eprintln!(
                        "{what} {key} in vault {}; {:?} succeeded",
                        v.name(),
                        command[0]
                    );
                    Ok(EXIT_OK)
                }
                other => {
                    restore_secret(&v, &key, previous.item)?;
                    eprintln!(
                        "agentpass: {:?} failed; {key} was left as it was",
                        command[0]
                    );
                    match other {
                        Ok(s) => Ok(s.code().unwrap_or(EXIT_ERROR)),
                        Err(e) => bail!("running {:?}: {e}", command[0]),
                    }
                }
            }
        }
        Command::Set {
            key,
            description,
            force,
            keep_newline,
            field,
        } => {
            piped_input("set")?;
            let v = locate(vault_arg)?;
            let _ = secmem::deny_same_user_inspection();
            let value = read_piped_value(keep_newline)?;
            let previous = store_secret(
                &v,
                &key,
                field.as_deref(),
                value.as_slice(),
                description,
                force,
            )?;
            eprintln!(
                "{} {key} ({} bytes) in vault {}",
                if previous.replaced {
                    "Replaced"
                } else {
                    "Stored"
                },
                value.len(),
                v.name()
            );
            Ok(EXIT_OK)
        }
        Command::Edit { browser } => {
            let v = locate(vault_arg)?;
            let client = Client::connect_or_spawn()?;
            let resp = client.request(&Request::Edit {
                vault_path: v.path.clone(),
            })?;
            browser_flow(
                &client,
                resp,
                &browser,
                "edit the secrets (confirm with your passkey)",
            )
            .map(|_| EXIT_OK)
        }
        Command::Request {
            key,
            description,
            reason,
            browser,
        } => {
            vault::validate_key_name(&key).map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
            let v = locate(vault_arg)?;
            let client = Client::connect_or_spawn()?;
            let resp = client.request(&Request::RequestSecret {
                vault_path: v.path.clone(),
                key,
                description,
                reason,
            })?;
            let detail = browser_flow(&client, resp, &browser, "provide the secret")?;
            if let Some(final_key) = detail {
                println!("{final_key}");
            }
            Ok(EXIT_OK)
        }
        Command::Mv { from, to } if from.contains(':') || to.contains(':') => {
            let registry = source::Registry::load()?;
            let src = registry.resolve(vault_arg, &from)?;
            let (dest, to_key) = match to.split_once(':') {
                Some((name, key)) => {
                    let s = registry.get(name).ok_or_else(|| {
                        exit(
                            EXIT_USAGE,
                            format!("no source named {name:?}; `agentpass sources` lists them"),
                        )
                    })?;
                    (s.load()?, key.to_owned())
                }
                None => (locate(vault_arg)?, to.clone()),
            };
            let to_key = if to_key.is_empty() || to_key.ends_with('/') {
                let last = src.key.rsplit('/').next().unwrap_or(&src.key);
                format!("{}{last}", to_key.trim_start_matches('/'))
            } else {
                to_key
            };
            if src.key.ends_with('/') {
                return Err(exit(EXIT_USAGE, "between vaults, move one item at a time"));
            }
            let client = Client::existing().ok_or_else(|| locked(&src.vault))?;
            let request = |grant: Option<String>| Request::Move {
                from_vault: src.vault.path.clone(),
                from_key: src.key.clone(),
                to_vault: dest.path.clone(),
                to_key: to_key.clone(),
                grant,
            };
            match client.request(&request(None)) {
                Err(e)
                    if e.downcast_ref::<DaemonError>()
                        .is_some_and(|d| d.code == ErrorCode::Declined) =>
                {
                    let grant = confirm_in_browser(
                        &client,
                        &src.vault,
                        ConfirmAction::Reveal {
                            key: src.key.clone(),
                        },
                        "confirm moving it",
                    )?;
                    client.request(&request(Some(grant)))?;
                }
                r => {
                    r?;
                }
            }
            eprintln!(
                "Moved {}:{} -> {}:{to_key}",
                src.source,
                src.key,
                registry
                    .by_path(&dest.path)
                    .map_or_else(|| dest.name(), |s| s.name.clone())
            );
            Ok(EXIT_OK)
        }
        Command::Mv { from, to } => {
            let v = locate(vault_arg)?;
            let renames = plan_moves(&v, &from, &to)?;
            let client = Client::existing().ok_or_else(|| locked(&v))?;
            client.request(&Request::Rename {
                vault_path: v.path.clone(),
                renames: renames.clone(),
            })?;
            for (from, to) in &renames {
                eprintln!("Moved {from} -> {to}");
            }
            Ok(EXIT_OK)
        }
        Command::Rm { keys, recursive } => {
            let v = locate(vault_arg)?;
            let _guard = vault::lock_for_update(&v.path)?;
            let mut v = Vault::load(&v.path)?;
            let mut removed = Vec::new();
            for arg in &keys {
                let targets = if !arg.ends_with('/') && v.file.secrets.contains_key(arg) {
                    vec![arg.clone()]
                } else {
                    let inside = folder_keys(&v, arg);
                    if inside.is_empty() {
                        return Err(exit(
                            EXIT_NOT_FOUND,
                            format!("no secret or folder named {arg:?}"),
                        ));
                    }
                    if !recursive {
                        return Err(exit(
                            EXIT_USAGE,
                            format!(
                                "{arg} is a folder with {} secrets; pass -r to delete it",
                                inside.len()
                            ),
                        ));
                    }
                    inside
                };
                for k in targets {
                    if v.file.secrets.remove(&k).is_some() {
                        removed.push(k);
                    }
                }
            }
            v.save()?;
            for k in &removed {
                eprintln!("Deleted {k}");
            }
            Ok(EXIT_OK)
        }
        Command::Find { query, kind, json } => {
            let vaults = source::Registry::load()?.vaults(vault_arg);
            let hits = source::find(&vaults, &query.join(" "), kind.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
                return Ok(EXIT_OK);
            }
            if hits.is_empty() {
                return Err(exit(EXIT_NOT_FOUND, "nothing found"));
            }
            let width = hits.iter().map(|h| h.address.len()).max().unwrap_or(0);
            for h in &hits {
                let mut parts = Vec::new();
                if h.kind != "secret" {
                    parts.push(format!("[{}]", h.kind));
                }
                parts.extend(h.username.iter().cloned());
                parts.extend(h.url.iter().cloned());
                parts.extend(h.description.iter().cloned());
                println!("{:width$}  {}", h.address, parts.join("  "));
            }
            Ok(EXIT_OK)
        }
        Command::Sources { json, cmd } => {
            let mut registry = source::Registry::load()?;
            match cmd.unwrap_or(SourcesCommand::List { json }) {
                SourcesCommand::List { json } => {
                    let rows: Vec<_> = registry
                        .sources()
                        .iter()
                        .map(|s| {
                            let v = s.load().ok();
                            serde_json::json!({
                                "name": s.name,
                                "kind": s.kind.as_str(),
                                "path": s.path,
                                "vault": v.as_ref().map(Vault::name),
                                "items": v.as_ref().map(|v| v.file.secrets.len()),
                            })
                        })
                        .collect();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else if rows.is_empty() {
                        println!(
                            "No sources yet; `agentpass sources add <vault file>` registers one."
                        );
                    } else {
                        let width = registry
                            .sources()
                            .iter()
                            .map(|s| s.name.len())
                            .max()
                            .unwrap_or(0);
                        for (s, row) in registry.sources().iter().zip(&rows) {
                            let items = row["items"]
                                .as_u64()
                                .map_or("missing".to_owned(), |n| format!("{n} items"));
                            println!(
                                "{:width$}  {:5}  {:>9}  {}",
                                s.name,
                                s.kind.as_str(),
                                items,
                                s.path.display()
                            );
                        }
                    }
                }
                SourcesCommand::Add { path, name } => {
                    let path = vault::locate(Some(&path))?;
                    Vault::load(&path)?;
                    let s = registry
                        .add(&path, name.as_deref())
                        .map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
                    eprintln!(
                        "Source {} ({}) → {}",
                        s.name,
                        s.kind.as_str(),
                        s.path.display()
                    );
                }
                SourcesCommand::Remove { name } => {
                    let s = registry
                        .remove(&name)
                        .map_err(|e| exit(EXIT_NOT_FOUND, format!("{e:#}")))?;
                    eprintln!(
                        "Forgot source {} (the file {} stays).",
                        s.name,
                        s.path.display()
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Command::List { json } => {
            let v = locate(vault_arg)?;
            if json {
                let list: Vec<_> = v
                    .file
                    .secrets
                    .iter()
                    .map(|(k, s)| {
                        serde_json::json!({
                            "key": k,
                            "type": s.kind.as_str(),
                            "description": s.description,
                            "url": s.url,
                            "username": s.username,
                            "labels": s.labels,
                            "agents": s.agent_access().as_str(),
                            "fields": s.fields.keys().collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                let width = v.file.secrets.keys().map(|k| k.len()).max().unwrap_or(0);
                for (k, s) in &v.file.secrets {
                    let mut parts = Vec::new();
                    if s.kind != vault::ItemType::Secret {
                        parts.push(format!("[{}]", s.kind.as_str()));
                    }
                    parts.extend(s.username.iter().cloned());
                    parts.extend(s.url.iter().cloned());
                    parts.extend(s.description.iter().cloned());
                    if parts.is_empty() {
                        println!("{k}");
                    } else {
                        println!("{k:width$}  {}", parts.join("  "));
                    }
                }
            }
            Ok(EXIT_OK)
        }
        Command::Unlock {
            suggest,
            open,
            force,
            paper_key,
        } => {
            let v = locate(vault_arg)?;
            if paper_key {
                return unlock_with_paper_key(&v);
            }
            // Validated for older callers, but the page always preselects 24h.
            match suggest.as_deref().map(str::trim) {
                None => {}
                Some("forever" | "until-locked" | "never") => return Err(exit(
                    EXIT_USAGE,
                    "vaults always lock again on their own; suggest 15m, 1h, 8h, 24h, 48h or 72h",
                )),
                Some(s) => {
                    parse_duration(s)?;
                }
            }
            let client = Client::connect_or_spawn()?;
            if !force {
                if let Some(s) = status_of(&client, &v)? {
                    eprintln!(
                        "Vault {} is already unlocked ({}).",
                        v.name(),
                        describe_expiry(&s)
                    );
                    return Ok(EXIT_OK);
                }
            }
            let (url, flow_id) = match client.request(&Request::Unlock {
                vault_path: v.path.clone(),
                suggest_secs: None,
            })? {
                Response::FlowStarted { url, flow_id } => (url, flow_id),
                Response::Ok => {
                    eprintln!("Unlocked vault {} with your identity.", v.name());
                    return Ok(EXIT_OK);
                }
                _ => bail!("unexpected daemon response"),
            };
            eprintln!(
                "Ask the user to open this link and unlock vault \"{}\" with their passkey:",
                v.name()
            );
            println!("{url}");
            eprintln!("flow: {flow_id}");
            eprintln!(
                "Show the user the link first, then run `agentpass wait {flow_id}` to block until it is unlocked."
            );
            if open {
                open_browser(&url);
            }
            Ok(EXIT_OK)
        }
        Command::Wait {
            timeout,
            flow: Some(flow_id),
        } => {
            let client = Client::existing().ok_or_else(|| {
                exit(
                    EXIT_NOT_FOUND,
                    "no agentpass daemon is running, so that flow is gone",
                )
            })?;
            let timeout = parse_duration(&timeout)?;
            if let Some(detail) = wait_flow(&client, &flow_id, timeout)? {
                println!("{detail}");
            }
            Ok(EXIT_OK)
        }
        Command::Wait {
            timeout,
            flow: None,
        } => {
            let v = locate(vault_arg)?;
            let timeout = parse_duration(&timeout)?;
            let deadline = (!timeout.is_zero()).then(|| Instant::now() + timeout);
            loop {
                if let Some(s) = unlocked_status(&v) {
                    eprintln!("Vault {} is unlocked ({}).", v.name(), describe_expiry(&s));
                    return Ok(EXIT_OK);
                }
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(exit(
                        EXIT_TIMEOUT,
                        format!("timed out waiting for vault {} to be unlocked", v.name()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        Command::Get {
            key,
            reveal,
            field,
            totp,
            url,
        } => {
            let stdout = std::io::stdout();
            let tty = stdout.is_terminal();
            if tty && !reveal && !totp {
                return Err(exit(
                            EXIT_USAGE,
                            "refusing to print a secret to a terminal; pipe it into a command, use `agentpass run`, or pass --reveal",
                        ));
            }
            let source::Resolved { vault: v, key, .. } =
                source::Registry::load()?.resolve(vault_arg, &key)?;
            secmem::harden_client();
            let client = Client::existing().ok_or_else(|| locked(&v))?;
            let field = match (field.as_deref(), totp) {
                (None, true) => Some("totp"),
                (f, _) => f,
            };
            // Items closed to agents open only after a person confirmed it
            // with a passkey; a terminal alone proves nothing.
            let page = url.as_deref();
            let value = match client.fill_field(&v.path, &key, field, None, page) {
                Err(e)
                    if reveal
                        && e.downcast_ref::<DaemonError>()
                            .is_some_and(|d| d.code == ErrorCode::Declined) =>
                {
                    let grant = confirm_in_browser(
                        &client,
                        &v,
                        ConfirmAction::Reveal { key: key.clone() },
                        "confirm showing it",
                    )?;
                    client.fill_field(&v.path, &key, field, Some(&grant), page)?
                }
                r => r?,
            };
            let mut out = stdout.lock();
            if totp {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                writeln!(out, "{}", crate::totp::code(value.as_slice(), now)?)?;
            } else {
                out.write_all(value.as_slice())?;
                if tty {
                    out.write_all(b"\n")?;
                }
            }
            out.flush()?;
            Ok(EXIT_OK)
        }
        Command::Mandate {
            card,
            site,
            max,
            uses,
            valid,
            purpose,
            no_wait,
        } => {
            let source::Resolved { vault: v, key, .. } =
                source::Registry::load()?.resolve(vault_arg, &card)?;
            let valid = parse_duration(&valid).map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
            let client = Client::connect_or_spawn()?;
            let action = ConfirmAction::Mandate {
                key,
                site,
                max_amount: max,
                uses,
                valid_secs: valid.as_secs(),
                purpose,
            };
            if no_wait {
                return link_only(&client, &v, action, "confirm the payment mandate");
            }
            let id = confirm_in_browser(&client, &v, action, "confirm the payment mandate")?;
            println!("{id}");
            Ok(EXIT_OK)
        }
        Command::Mandates { json } => {
            let mandates = match Client::existing() {
                Some(client) => match client.request(&Request::Mandates)? {
                    Response::Mandates { mandates } => mandates,
                    _ => bail!("unexpected daemon response"),
                },
                None => Vec::new(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&mandates)?);
            } else if mandates.is_empty() {
                eprintln!("No mandates.");
            } else {
                for m in &mandates {
                    println!(
                        "{}  {}:{}  {}  {} left  {}{}{}",
                        m.id,
                        m.vault,
                        m.key,
                        m.site,
                        m.uses_left,
                        humantime::format_duration(Duration::from_secs(m.expires_in_secs)),
                        m.max_amount
                            .as_deref()
                            .map(|a| format!("  max {a}"))
                            .unwrap_or_default(),
                        m.purpose
                            .as_deref()
                            .map(|p| format!("  {p}"))
                            .unwrap_or_default(),
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Command::Revoke { id } => {
            let client = Client::existing()
                .ok_or_else(|| exit(EXIT_USAGE, "the daemon is not running; no mandate holds"))?;
            client.request(&Request::Revoke { id: id.clone() })?;
            eprintln!("Revoked {id}");
            Ok(EXIT_OK)
        }
        Command::Audit { n, json } => {
            let dir =
                source::default_dir().ok_or_else(|| exit(EXIT_USAGE, "no config directory"))?;
            let events = crate::audit::tail(&dir, n)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for e in &events {
                    let mut line = format!("{}  {:<12}", e.at, e.event);
                    for part in [&e.vault, &e.key, &e.field, &e.site, &e.mandate, &e.detail]
                        .into_iter()
                        .flatten()
                    {
                        line.push_str("  ");
                        line.push_str(part);
                    }
                    println!("{line}");
                }
            }
            Ok(EXIT_OK)
        }
        Command::Run { env, command } => {
            let registry = source::Registry::load()?;
            let mut mappings = Vec::new();
            for spec in &env {
                // `-e kajo:production/DB_PASSWORD` exports DB_PASSWORD.
                let (name, key) = spec
                    .split_once('=')
                    .unwrap_or((spec.rsplit(['/', ':']).next().unwrap_or(spec), spec));
                if !valid_env_name(name) {
                    return Err(exit(
                        EXIT_USAGE,
                        format!("invalid environment variable name {name:?}; use NAME=KEY"),
                    ));
                }
                mappings.push((name.to_owned(), registry.resolve(vault_arg, key)?));
            }
            let _ = secmem::deny_same_user_inspection();
            let client = match (Client::existing(), mappings.first()) {
                (Some(c), _) => c,
                (None, Some((_, r))) => return Err(locked(&r.vault)),
                (None, None) => unreachable!("clap requires -e"),
            };
            let mut values: Vec<(String, SecureBuf)> = Vec::new();
            for (name, source::Resolved { vault: v, key, .. }) in mappings {
                let value = client.get_secret(&v.path, &key)?;
                if value.as_slice().contains(&0) {
                    bail!(
                        "{key} contains a NUL byte and cannot be passed as an environment variable"
                    );
                }
                values.push((name, value));
            }
            let mut cmd = std::process::Command::new(&command[0]);
            cmd.args(&command[1..]);
            for (name, value) in &values {
                cmd.env(name, std::ffi::OsStr::from_bytes(value.as_slice()));
            }
            drop(values);
            use std::os::unix::process::CommandExt;
            // Replaces this process: no shell, no temp files, and the
            // plaintext copies held by `cmd` vanish with our address space.
            let err = cmd.exec();
            bail!("running {:?}: {err}", command[0])
        }
        Command::Lock { all } => {
            let vault_path = if all {
                None
            } else {
                Some(locate(vault_arg)?.path)
            };
            let Some(client) = Client::existing() else {
                eprintln!("Nothing is unlocked.");
                return Ok(EXIT_OK);
            };
            if let Response::Locked { count } = client.request(&Request::Lock { vault_path })? {
                eprintln!(
                    "{}",
                    match count {
                        0 => "Nothing was unlocked.".to_owned(),
                        1 if !all => "Locked.".to_owned(),
                        n => format!("Locked {n} vault(s)."),
                    }
                );
            }
            Ok(EXIT_OK)
        }
        Command::Logins { url, json } => {
            let logins = match Client::existing() {
                Some(c) => match c.request(&Request::Logins { url })? {
                    Response::Logins { logins } => logins,
                    _ => vec![],
                },
                None => vec![],
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&logins)?);
            } else if logins.is_empty() {
                println!("No login fits (or no vault is unlocked).");
            } else {
                for l in &logins {
                    let user = l.username.as_deref().unwrap_or("-");
                    println!("{}\t{}\t{}\t{}", l.vault, l.key, user, l.url);
                }
            }
            Ok(EXIT_OK)
        }
        Command::Status { all, json } => {
            let all_status = || -> Result<Vec<VaultStatus>> {
                Ok(match Client::existing() {
                    Some(c) => match c.request(&Request::Status)? {
                        Response::Status { vaults, .. } => vaults,
                        _ => vec![],
                    },
                    None => vec![],
                })
            };
            if all {
                let list = all_status()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!("No vault is unlocked.");
                } else {
                    for s in &list {
                        println!("{}\t{}\t{}", s.name, s.path.display(), describe_expiry(s));
                    }
                }
                return Ok(if list.is_empty() {
                    EXIT_LOCKED
                } else {
                    EXIT_OK
                });
            }
            let v = locate(vault_arg)?;
            let s = unlocked_status(&v);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "vault": v.name(),
                        "path": v.path,
                        "vault_id": v.id(),
                        "unlocked": s.is_some(),
                        "expires_in_secs": s.as_ref().and_then(|s| s.expires_in_secs),
                        "secrets": v.file.secrets.len(),
                        "passkeys": v.file.passkeys.len(),
                        "paper_keys": v.file.recovery.len(),
                        "format_version": v.file.version,
                        "scope": v.file.scope.map(|s| s.as_str()),
                        "owners": v.file.owners,
                    }))?
                );
            } else {
                println!("vault:    {} ({})", v.name(), v.path.display());
                println!("secrets:  {}", v.file.secrets.len());
                println!("passkeys: {}", v.file.passkeys.len());
                match &s {
                    Some(s) => println!("state:    unlocked, {}", describe_expiry(s)),
                    None => println!("state:    locked"),
                }
            }
            Ok(if s.is_some() { EXIT_OK } else { EXIT_LOCKED })
        }
        Command::Name {
            new_name,
            scope,
            owners,
        } => {
            let path = vault::locate(vault_arg)?;
            if new_name.is_none() && scope.is_none() && owners.is_empty() {
                println!("{}", Vault::load(&path)?.name());
                return Ok(EXIT_OK);
            }
            let owners: Vec<String> = owners
                .iter()
                .map(|o| o.trim().to_owned())
                .filter(|o| !o.is_empty())
                .collect();
            if owners
                .iter()
                .any(|o| o.chars().count() > 64 || o.chars().any(char::is_control))
            {
                return Err(exit(
                    EXIT_USAGE,
                    "owners: at most 64 printable characters each",
                ));
            }
            let v = {
                let _guard = vault::lock_for_update(&path)?;
                let mut v = Vault::load(&path)?;
                if let Some(n) = new_name {
                    v.file.name = vault::validate_vault_name(&n)
                        .map_err(|e| exit(EXIT_USAGE, e.to_string()))?;
                    v.save()?;
                    eprintln!("Renamed vault to \"{}\"", v.file.name);
                }
                v
            };
            // Who a vault belongs to decides who agents act for, so only a
            // person with a passkey changes it.
            if scope.is_some() || !owners.is_empty() {
                let client = Client::connect_or_spawn()?;
                confirm_in_browser(
                    &client,
                    &v,
                    ConfirmAction::VaultInfo { scope, owners },
                    "confirm the new scope and owners",
                )?;
            }
            Ok(EXIT_OK)
        }
        Command::Skill => {
            print!("{}", crate::skill::SKILL_MD);
            Ok(EXIT_OK)
        }
        Command::InitSkill {
            tools,
            all,
            global,
            project,
            yes,
        } => {
            use crate::skill::Scope;
            crate::skill::init(crate::skill::InitOptions {
                tools,
                all,
                scope: if global {
                    Some(Scope::Global)
                } else if project {
                    Some(Scope::Project)
                } else {
                    None
                },
                yes,
            })?;
            Ok(EXIT_OK)
        }
        Command::Daemon { stop } => {
            if stop {
                match Client::existing() {
                    Some(c) => {
                        c.request(&Request::Shutdown)?;
                        eprintln!("Daemon stopped.");
                    }
                    None => eprintln!("Daemon is not running."),
                }
                return Ok(EXIT_OK);
            }
            crate::daemon::run()?;
            Ok(EXIT_OK)
        }
    }
}

/// Refuses a terminal as stdin: values are piped in, never typed.
fn piped_input(command: &str) -> Result<()> {
    if std::io::stdin().is_terminal() {
        return Err(exit(
            EXIT_USAGE,
            format!("pipe the value in, e.g. `some-command | agentpass {command} KEY`; to type it yourself use `agentpass request KEY` or `agentpass edit`"),
        ));
    }
    Ok(())
}

/// The value on stdin, without one trailing newline unless `keep_newline`.
fn read_piped_value(keep_newline: bool) -> Result<SecureBuf> {
    let mut value = read_secret(&mut std::io::stdin().lock())?;
    if !keep_newline {
        let len = value.len();
        let cut = {
            let s = value.as_slice();
            if s.ends_with(b"\r\n") {
                2
            } else {
                usize::from(s.ends_with(b"\n"))
            }
        };
        value.truncate(len - cut);
    }
    if value.is_empty() {
        return Err(exit(
            EXIT_USAGE,
            "the value on stdin is empty; nothing stored",
        ));
    }
    Ok(value)
}

/// Reads all of `r` into locked memory (at most [`crate::crypto::MAX_VALUE_LEN`] bytes).
fn read_secret(r: &mut impl std::io::Read) -> Result<SecureBuf> {
    let max = crate::crypto::MAX_VALUE_LEN;
    let mut buf = SecureBuf::new(4096)?;
    let mut len = 0;
    loop {
        if len == buf.len() {
            if len > max {
                return Err(exit(
                    EXIT_USAGE,
                    format!("the value is too large (max {max} bytes)"),
                ));
            }
            let mut bigger = SecureBuf::new((len * 2).min(max + 1))?;
            bigger.as_mut_slice()[..len].copy_from_slice(buf.as_slice());
            buf = bigger;
        }
        match r.read(&mut buf.as_mut_slice()[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("reading the value from stdin"),
        }
    }
    buf.truncate(len);
    Ok(buf)
}

fn locked(v: &Vault) -> anyhow::Error {
    exit(
        EXIT_LOCKED,
        format!(
            "vault {} is locked; run `agentpass unlock`, give the user the link, then `agentpass wait`",
            v.name()
        ),
    )
}

fn describe_expiry(s: &VaultStatus) -> String {
    match s.expires_in_secs {
        Some(secs) => format!("locks in {}", fmt_secs(secs)),
        None => "until locked".into(),
    }
}

fn status_of(client: &Client, v: &Vault) -> Result<Option<VaultStatus>> {
    Ok(match client.request(&Request::Status)? {
        Response::Status { vaults, .. } => vaults.into_iter().find(|s| s.vault_id == v.id()),
        _ => None,
    })
}

fn unlocked_status(v: &Vault) -> Option<VaultStatus> {
    Client::existing().and_then(|c| status_of(&c, v).ok().flatten())
}

fn open_browser(url: &str) {
    if let Err(e) = open::that_detached(url) {
        eprintln!("agentpass: could not open a browser ({e}); open the link manually");
    }
}

/// Prints the link, then waits for the browser step. Returns the flow's
/// detail (e.g. the final name of a requested secret).
fn browser_flow(
    client: &Client,
    resp: Response,
    browser: &BrowserArgs,
    what: &str,
) -> Result<Option<String>> {
    browser_flow_to(client, resp, browser, what, false)
}

/// Like [`browser_flow`]; with `link_on_stderr` the link stays off stdout,
/// which then carries only a secret value.
fn browser_flow_to(
    client: &Client,
    resp: Response,
    browser: &BrowserArgs,
    what: &str,
    link_on_stderr: bool,
) -> Result<Option<String>> {
    let Response::FlowStarted { flow_id, url } = resp else {
        bail!("unexpected daemon response");
    };
    let timeout = parse_duration(&browser.timeout)?;
    eprintln!("Open this link in a browser to {what}:");
    if link_on_stderr {
        eprintln!("{url}");
    } else {
        println!("{url}");
    }
    if browser.open {
        open_browser(&url);
    }
    if !browser.wait {
        eprintln!("flow: {flow_id}");
        eprintln!(
            "Show the user the link first, then run `agentpass wait {flow_id}` to block until it is done."
        );
        return Ok(None);
    }
    eprintln!("Waiting for the browser…");
    wait_flow(client, &flow_id, timeout)
}

/// Asks a person to confirm `action` with an enrolled passkey in the browser
/// and waits for it. Returns the flow id, which is the grant for actions that
/// hand one out (reveal, export, enroll; valid for five minutes).
fn confirm_in_browser(
    client: &Client,
    v: &Vault,
    action: ConfirmAction,
    what: &str,
) -> Result<String> {
    let reveal = matches!(action, ConfirmAction::Reveal { .. });
    let resp = client.request(&Request::Confirm {
        vault_path: v.path.clone(),
        action,
    })?;
    let Response::FlowStarted { flow_id, .. } = &resp else {
        bail!("unexpected daemon response");
    };
    let flow_id = flow_id.clone();
    let browser = BrowserArgs {
        open: std::io::stderr().is_terminal(),
        wait: true,
        timeout: "15m".to_owned(),
    };
    browser_flow_to(client, resp, &browser, what, reveal)?;
    Ok(flow_id)
}

/// `--no-wait`: the link and the flow id of a confirmation.
fn link_only(client: &Client, v: &Vault, action: ConfirmAction, what: &str) -> Result<i32> {
    let resp = client.request(&Request::Confirm {
        vault_path: v.path.clone(),
        action,
    })?;
    let browser = BrowserArgs {
        open: false,
        wait: false,
        timeout: "15m".to_owned(),
    };
    browser_flow(client, resp, &browser, what)?;
    Ok(EXIT_OK)
}

/// Polls a browser flow until it finishes. Returns its detail.
fn wait_flow(client: &Client, flow_id: &str, timeout: Duration) -> Result<Option<String>> {
    let deadline = (!timeout.is_zero()).then(|| Instant::now() + timeout);
    loop {
        match client.request(&Request::FlowStatus {
            flow_id: flow_id.to_owned(),
        })? {
            Response::FlowState {
                state: FlowState::Done { message, detail },
            } => {
                eprintln!("{message}");
                return Ok(detail);
            }
            Response::FlowState {
                state: FlowState::Failed { message },
            } => bail!("{message}"),
            Response::FlowState {
                state: FlowState::Expired,
            } => return Err(exit(EXIT_TIMEOUT, "the link expired")),
            _ => {}
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(exit(EXIT_TIMEOUT, "timed out waiting for the browser"));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// The vaults `recovery add --all` asks for, once each by id, and the ones it
/// leaves out with the reason: empty vaults have nothing to lose.
fn paper_key_targets(
    vaults: impl IntoIterator<Item = Vault>,
) -> (Vec<Vault>, Vec<(String, &'static str)>) {
    let mut seen = std::collections::BTreeSet::new();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    for v in vaults {
        if !seen.insert(v.id().to_owned()) {
            continue;
        }
        if v.file.secrets.is_empty() {
            skipped.push((v.name(), "it holds no items"));
        } else {
            targets.push(v);
        }
    }
    (targets, skipped)
}

/// `base`, or `base N` when the vault already has a paper key of that label
/// (`recovery remove` picks keys by label).
fn paper_key_label(v: &Vault, base: &str) -> String {
    let taken = |l: &str| v.file.recovery.iter().any(|r| r.label == l);
    if !taken(base) {
        return base.to_owned();
    }
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|l| !taken(l))
        .expect("unbounded range")
}

/// Adds one paper key to `vaults`, each confirmed with a passkey in the
/// browser: a new one, shown once on the terminal and stored only as its
/// public half once the person confirms they wrote it down, or with
/// `existing` one the person types in. Only from a terminal, so an agent
/// cannot slip in a key of its own for a person to confirm.
fn add_paper_key(vaults: &[Vault], label: Option<String>, existing: bool) -> Result<i32> {
    let client = Client::connect_or_spawn()?;
    let names = vaults
        .iter()
        .map(Vault::name)
        .collect::<Vec<_>>()
        .join(", ");
    let base = match (&label, vaults) {
        (Some(l), _) => l.clone(),
        (None, [v]) if !existing => format!("paper key {}", v.file.recovery.len() + 1),
        _ => "shared paper key".to_owned(),
    };
    let opens = if vaults.len() == 1 {
        format!("vault {names}")
    } else {
        format!("vaults {names}")
    };
    let Some(recipient) = paper_key_recipient(&base, &opens, existing)? else {
        return Ok(EXIT_ERROR);
    };
    let mut failed = 0;
    for v in vaults {
        if v.file.recovery.iter().any(|r| r.recipient == recipient) {
            eprintln!("Vault {} already has this paper key.", v.name());
            continue;
        }
        let label = paper_key_label(v, &base);
        if vaults.len() > 1 {
            eprintln!("\nVault {} ({}):", v.name(), v.path.display());
        }
        let added = confirm_in_browser(
            &client,
            v,
            ConfirmAction::AddRecovery {
                label: label.clone(),
                recipient: recipient.clone(),
            },
            "confirm adding the paper key",
        );
        match added {
            Ok(_) => eprintln!("Added paper key \"{label}\" to vault {}.", v.name()),
            Err(e) if vaults.len() > 1 => {
                failed += 1;
                eprintln!("Not added to vault {}: {e:#}", v.name());
            }
            Err(e) => return Err(e),
        }
    }
    if failed > 0 {
        eprintln!(
            "\n{failed} vault(s) without the paper key; fix the cause and run `agentpass recovery add --all --existing` to add the same key."
        );
        return Ok(EXIT_ERROR);
    }
    eprintln!("Try it once: `agentpass lock && agentpass unlock --paper-key`.");
    Ok(EXIT_OK)
}

/// The public half of a paper key for `opens` (what it unlocks, for the
/// text): a new one shown once on the terminal, or an `existing` one the
/// person types in. `None` if they did not write the new one down. Only
/// from a terminal, so an agent cannot slip in a key of its own.
fn paper_key_recipient(label: &str, opens: &str, existing: bool) -> Result<Option<String>> {
    use age::secrecy::ExposeSecret;
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(exit(
            EXIT_USAGE,
            "a paper key is shown once on the terminal; run this yourself, not from a script or an agent",
        ));
    }
    if existing {
        let typed = zeroize::Zeroizing::new(
            dialoguer::Password::new()
                .with_prompt(format!("Paper key for {opens}"))
                .interact()?,
        );
        let identity = typed
            .trim()
            .parse::<age::x25519::Identity>()
            .map_err(|_| exit(EXIT_USAGE, "not a paper key (AGE-SECRET-KEY-1…)"))?;
        return Ok(Some(identity.to_public().to_string()));
    }
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    {
        // Straight to the terminal: stdout and stderr may be captured.
        let mut tty = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/tty")
            .context("opening the terminal")?;
        writeln!(
            tty,
            "\nPaper key \"{label}\" for {opens}:\n\n    {}\n\n\
             Write it down or print it and keep it offline. On its own it unlocks {opens}:\n    \
             agentpass unlock --paper-key\n\
             It is stored nowhere and shown only now; clear the terminal afterwards.\n",
            identity.to_string().expose_secret(),
        )?;
    }
    drop(identity);
    let confirmed = dialoguer::Confirm::new()
        .with_prompt("Written down?")
        .default(false)
        .interact()?;
    if !confirmed {
        eprintln!("Nothing stored; that paper key is discarded.");
        return Ok(None);
    }
    Ok(Some(recipient))
}

fn load_identity() -> Result<Option<Identity>> {
    match crate::source::default_dir() {
        Some(dir) => Identity::load_from(&dir),
        None => Ok(None),
    }
}

fn identity_command(cmd: Option<IdentityCommand>) -> Result<i32> {
    match cmd {
        None => {
            let Some(id) = load_identity()? else {
                eprintln!(
                    "You have no identity yet. The next `agentpass unlock` with your passkey creates one \
                     and adds it as a member of the vaults you open."
                );
                return Ok(EXIT_OK);
            };
            println!("name\t{}", id.file.name);
            println!("recipient\t{}", id.file.recipient);
            println!("file\t{}", id.path.display());
            for k in &id.file.keys {
                let kind = match k.kind {
                    KeyKind::Passkey => "passkey",
                    KeyKind::Paper => "paper key",
                };
                match &k.created {
                    Some(c) => println!("{kind}\t{}\tadded {c}", k.label),
                    None => println!("{kind}\t{}", k.label),
                }
            }
            Ok(EXIT_OK)
        }
        Some(IdentityCommand::Paper { label, existing }) => {
            let Some(id) = load_identity()? else {
                return Err(exit(
                    EXIT_NOT_FOUND,
                    "you have no identity yet; unlock a vault with your passkey first",
                ));
            };
            let label = label.unwrap_or_else(|| {
                let n = id
                    .file
                    .keys
                    .iter()
                    .filter(|k| k.kind == KeyKind::Paper)
                    .count();
                format!("paper key {}", n + 1)
            });
            let opens = format!("your identity {}", id.file.name);
            let Some(recipient) = paper_key_recipient(&label, &opens, existing)? else {
                return Ok(EXIT_ERROR);
            };
            let client = Client::connect_or_spawn()?;
            client.request(&Request::IdentityAddKey {
                label: label.clone(),
                recipient,
            })?;
            eprintln!(
                "Added paper key \"{label}\" to your identity. With it, `agentpass unlock --paper-key` \
                 opens every vault you are a member of."
            );
            Ok(EXIT_OK)
        }
    }
}

fn member_command(vault_arg: Option<&Path>, cmd: MemberCommand) -> Result<i32> {
    let v = locate(vault_arg)?;
    match cmd {
        MemberCommand::List => {
            for m in &v.file.members {
                match &m.added {
                    Some(a) => println!("{}\t{}\tadded {a}", m.name, m.recipient),
                    None => println!("{}\t{}", m.name, m.recipient),
                }
            }
            Ok(EXIT_OK)
        }
        MemberCommand::Add { name, recipient } => {
            let recipient = match recipient {
                Some(r) => r,
                None => load_identity()?
                    .filter(|id| id.file.name == name)
                    .map(|id| id.file.recipient)
                    .ok_or_else(|| {
                        exit(
                            EXIT_USAGE,
                            format!(
                                "give {name}'s identity (age1…, from `agentpass identity` on their machine)"
                            ),
                        )
                    })?,
            };
            v.check_member(&name, &recipient)
                .map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
            let client = Client::connect_or_spawn()?;
            confirm_in_browser(
                &client,
                &v,
                ConfirmAction::AddMember {
                    name: name.clone(),
                    recipient,
                },
                "confirm adding the member",
            )?;
            eprintln!(
                "Added {name} as a member of vault {}. They open it with their identity, no passkey enrolled here.",
                v.name()
            );
            Ok(EXIT_OK)
        }
        MemberCommand::Remove { member } => {
            let client = Client::connect_or_spawn()?;
            confirm_in_browser(
                &client,
                &v,
                ConfirmAction::RemoveMember {
                    member: member.clone(),
                },
                "confirm removing the member",
            )?;
            eprintln!(
                "Removed member {member:?} and rotated the vault key. Older copies of the vault file (backups, git history) still open with their identity."
            );
            Ok(EXIT_OK)
        }
    }
}

/// `agentpass unlock --paper-key`: unlocks for 24 hours without a passkey.
fn unlock_with_paper_key(v: &Vault) -> Result<i32> {
    let stdin = std::io::stdin();
    let typed;
    let piped;
    let raw: &[u8] = if stdin.is_terminal() {
        typed = zeroize::Zeroizing::new(
            dialoguer::Password::new()
                .with_prompt(format!("Paper key for vault {}", v.name()))
                .interact()?,
        );
        typed.as_bytes()
    } else {
        piped = read_secret(&mut stdin.lock())?;
        piped.as_slice()
    };
    let paper_key = raw.trim_ascii();
    if paper_key.is_empty() {
        return Err(exit(EXIT_USAGE, "no paper key given"));
    }
    let client = Client::connect_or_spawn()?;
    client.unlock_recovery(&v.path, paper_key, 24 * 3600)?;
    eprintln!("Vault {} is unlocked for 24h.", v.name());
    Ok(EXIT_OK)
}

fn read_import(from: crate::import::Source, file: &Path) -> Result<Vec<crate::import::Entry>> {
    let input = std::fs::File::open(file)
        .map_err(|e| exit(EXIT_USAGE, format!("{}: {e}", file.display())))?;
    crate::import::parse(from, input).map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))
}

/// The values never leave this function: an agent sorting the rows sees
/// what `import::metadata` keeps, whatever it is told.
fn import_metadata(from: crate::import::Source, file: &Path) -> Result<i32> {
    let entries = read_import(from, file)?;
    let out = serde_json::json!({
        "source": from.label(),
        "items": crate::import::metadata(&entries),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    eprintln!(
        "{} rows, without passwords, TOTP seeds, notes or card numbers",
        entries.len()
    );
    Ok(EXIT_OK)
}

/// What agents may do with an imported item unless `--agents` says otherwise:
/// logins fill into their own site, everything a person would not expect an
/// agent to touch stays closed.
fn import_access(
    e: &crate::import::Entry,
    wanted: Option<vault::AgentAccess>,
) -> vault::AgentAccess {
    use vault::{AgentAccess, ItemType};
    match (e.kind, wanted, e.url.as_deref()) {
        (ItemType::Card, ..) => AgentAccess::None,
        // Nothing can be filled without a site.
        (_, Some(AgentAccess::Fill), None) => AgentAccess::None,
        (_, Some(access), _) => access,
        (ItemType::Login, None, url) => e.kind.new_item_agents(&e.key, url),
        _ => AgentAccess::None,
    }
}

/// `agentpass agents`: one access for many items, one confirmation.
fn set_agents(
    v: &Vault,
    access: vault::AgentAccess,
    keys: Vec<String>,
    logins: bool,
    urls: &[String],
    no_wait: bool,
) -> Result<i32> {
    use vault::{AgentAccess, ItemType};
    let mut changes: std::collections::BTreeMap<String, Option<String>> =
        keys.into_iter().map(|k| (k, None)).collect();
    for pair in urls {
        let (key, url) = pair
            .split_once('=')
            .filter(|(k, u)| !k.is_empty() && !u.is_empty())
            .ok_or_else(|| exit(EXIT_USAGE, format!("--url takes KEY=URL, not {pair:?}")))?;
        changes.insert(key.to_owned(), Some(url.to_owned()));
    }
    if let Some(missing) = changes
        .keys()
        .find(|k| !v.file.secrets.contains_key(k.as_str()))
    {
        return Err(exit(
            EXIT_NOT_FOUND,
            format!("no item {missing} in vault {}", v.name()),
        ));
    }
    if changes.is_empty() && !logins {
        return Err(exit(
            EXIT_USAGE,
            "name items, or pass --logins for every website login",
        ));
    }
    if logins {
        let mut kept = Vec::new();
        for (key, item) in &v.file.secrets {
            let Some(url) = item.url.as_deref() else {
                continue;
            };
            if item.kind != ItemType::Login
                || item.agent_access() == access
                || changes.contains_key(key)
                || crate::site::origin(url).is_none()
            {
                continue;
            }
            if access != AgentAccess::None && crate::site::is_finance(url, key) {
                kept.push(key.as_str());
                continue;
            }
            changes.insert(key.clone(), None);
        }
        if !kept.is_empty() {
            eprintln!(
                "Left as they are (bank or payment; name them to include them): {}",
                kept.join(", ")
            );
        }
    }
    if changes.is_empty() {
        eprintln!("Nothing to change.");
        return Ok(EXIT_OK);
    }
    if access == AgentAccess::None {
        if !urls.is_empty() {
            return Err(exit(
                EXIT_USAGE,
                "--url needs use or fill; `agentpass meta` changes a closed item",
            ));
        }
        let _guard = vault::lock_for_update(&v.path)?;
        let mut v = Vault::load(&v.path)?;
        for key in changes.keys() {
            v.close_item(key)?;
        }
        v.save()?;
        drop(_guard);
        settle_if_unlocked(&v.path);
        eprintln!("Closed {} item(s) to agents.", changes.len());
        return Ok(EXIT_OK);
    }
    let items = changes
        .into_iter()
        .map(|(key, url)| AccessChange { key, url })
        .collect();
    let action = ConfirmAction::SetAccess { items, access };
    let what = match access {
        AgentAccess::Fill => "confirm that agents may fill them into their sites",
        _ => "confirm that agents may use them",
    };
    let client = Client::connect_or_spawn()?;
    if no_wait {
        return link_only(&client, v, action, what);
    }
    confirm_in_browser(&client, v, action, what)?;
    Ok(EXIT_OK)
}

fn import_csv(
    v: &Vault,
    from: crate::import::Source,
    file: &Path,
    dry_run: bool,
    agents: Option<vault::AgentAccess>,
    yes: bool,
    sort: Option<&Path>,
) -> Result<i32> {
    use crate::import::Class;
    let mut entries = read_import(from, file)?;
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let sort = match sort {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| exit(EXIT_USAGE, format!("{}: {e}", path.display())))?;
            let sort = crate::import::read_sort(&text, &entries)
                .map_err(|e| exit(EXIT_USAGE, format!("{e:#}")))?;
            let before = entries.len();
            entries.retain(|e| e.kind != vault::ItemType::Card);
            if entries.len() < before {
                eprintln!(
                    "{} cards left out: they come over only after the audit",
                    before - entries.len()
                );
            }
            if v.file.scope != Some(vault::Scope::Shared) {
                eprintln!(
                    "warning: vault {} is not shared; a sorted import is meant for the company vault \
                     (pick it with --file, or `agentpass name --scope shared`)",
                    v.name()
                );
            }
            Some(sort)
        }
        None => None,
    };
    let class_of = |e: &crate::import::Entry| {
        sort.as_ref()
            .and_then(|s| s.get(&e.row))
            .map_or((Class::Unsure, ""), |s| (s.class, s.reason.as_str()))
    };
    let mut plan = crate::import::plan(&v.file.secrets, entries);
    crate::import::check(&plan)?;
    if sort.is_some() {
        for e in &plan.new {
            let (class, reason) = class_of(e);
            println!(
                "{}\t{}\t{}\t{}\t{}\t{reason}",
                class.label(),
                e.key,
                e.kind.as_str(),
                e.url.as_deref().unwrap_or("-"),
                e.username.as_deref().unwrap_or("-"),
            );
        }
    } else {
        for e in &plan.new {
            let names: Vec<&str> = e.fields.iter().map(|(n, _)| *n).collect();
            println!(
                "+ {}\t{}\t{}\t{}\t{}",
                e.key,
                e.kind.as_str(),
                e.url.as_deref().unwrap_or("-"),
                e.username.as_deref().unwrap_or("-"),
                names.join(",")
            );
        }
    }
    for (e, existing) in &plan.duplicates {
        println!("= {}\talready in the vault as {existing}", e.key);
    }
    eprintln!(
        "{} new, {} already there (from {} into vault {})",
        plan.new.len(),
        plan.duplicates.len(),
        from.label(),
        v.name()
    );
    let (open, shut): (Vec<_>, Vec<_>) = plan
        .new
        .iter()
        .partition(|e| import_access(e, agents) != vault::AgentAccess::None);
    if !plan.new.is_empty() {
        eprintln!("Agents: {} open, {} closed", open.len(), shut.len());
        let banks: Vec<&str> = shut
            .iter()
            .filter(|e| e.kind == vault::ItemType::Login && e.url.is_some())
            .map(|e| e.key.as_str())
            .collect();
        if agents.is_none() && !banks.is_empty() {
            eprintln!(
                "Closed logins (bank, payment service or no usable address): {}",
                banks.join(", ")
            );
        }
    }
    if dry_run || plan.new.is_empty() {
        return Ok(EXIT_OK);
    }
    if sort.is_some() {
        let business: Vec<bool> = plan
            .new
            .iter()
            .map(|e| class_of(e).0 == Class::Business)
            .collect();
        let picked: Vec<bool> = if yes || !interactive {
            if !yes {
                return Err(exit(
                    EXIT_USAGE,
                    "pass --yes to import the business rows without a terminal",
                ));
            }
            business
        } else {
            let labels: Vec<String> = plan
                .new
                .iter()
                .map(|e| {
                    let (class, reason) = class_of(e);
                    let host = e.url.as_deref().unwrap_or("-");
                    let user = e.username.as_deref().unwrap_or("-");
                    format!("{}  {host}  {user}  [{}: {reason}]", e.key, class.label())
                })
                .collect();
            let chosen = dialoguer::MultiSelect::new()
                .with_prompt(
                    "Import which rows? (space toggles, enter imports; business is preselected)",
                )
                .items(&labels)
                .defaults(&business)
                .max_length(20)
                .interact()?;
            let mut picked = vec![false; plan.new.len()];
            for i in chosen {
                picked[i] = true;
            }
            picked
        };
        let mut keep = picked.into_iter();
        plan.new.retain(|_| keep.next().unwrap_or(false));
        if plan.new.is_empty() {
            eprintln!("Nothing picked, nothing imported.");
            return Ok(EXIT_OK);
        }
    } else if !yes {
        if !interactive {
            return Err(exit(EXIT_USAGE, "pass --yes to import without a terminal"));
        }
        if !dialoguer::Confirm::new()
            .with_prompt(format!("Import {} items?", plan.new.len()))
            .default(true)
            .interact()?
        {
            return Ok(EXIT_ERROR);
        }
    }
    let _guard = vault::lock_for_update(&v.path)?;
    let mut v = Vault::load(&v.path)?;
    // Someone may have added an item since the preview.
    let plan = crate::import::Plan {
        new: plan
            .new
            .into_iter()
            .filter(|e| !v.file.secrets.contains_key(&e.key))
            .collect(),
        duplicates: Vec::new(),
    };
    let mut closed = Vec::new();
    for e in &plan.new {
        let access = import_access(e, agents);
        v.set_meta(
            &e.key,
            vault::ItemMeta {
                kind: Some(e.kind),
                description: Some(format!("Imported from {}", from.label())),
                url: e.url.clone(),
                username: e.username.clone(),
                labels: Some(e.labels.clone()),
                agents: Some(access),
            },
        )?;
        for (field, value) in &e.fields {
            v.set_field(&e.key, field, value.as_bytes())?;
        }
        if access == vault::AgentAccess::None {
            closed.push(e.key.clone());
        }
    }
    v.save()?;
    drop(_guard);
    settle_if_unlocked(&v.path);
    eprintln!("Imported {} items into vault {}.", plan.new.len(), v.name());
    // Items closed to agents are signed only once a person accepts them
    // (nothing proves the key was not missing when they were written).
    if !closed.is_empty() {
        if interactive {
            let client = Client::connect_or_spawn()?;
            confirm_in_browser(
                &client,
                &v,
                ConfirmAction::AcceptItems { keys: closed },
                "accept the imported items",
            )?;
        } else {
            eprintln!(
                "{} items closed to agents are unverified until a person runs `agentpass verify --accept`",
                closed.len()
            );
        }
    }
    let delete = interactive
        && dialoguer::Confirm::new()
            .with_prompt(format!(
                "{} holds every password in plain text. Delete it now?",
                file.display()
            ))
            .default(true)
            .interact()?;
    if delete {
        std::fs::remove_file(file)?;
        eprintln!(
            "Deleted {}. Empty the trash too, and delete other copies (Downloads, iCloud, mail attachments).",
            file.display()
        );
    } else {
        eprintln!(
            "{} holds every password in plain text: delete it now (and empty the trash).",
            file.display()
        );
    }
    Ok(EXIT_OK)
}

fn backup(
    dir: Option<PathBuf>,
    include: Vec<PathBuf>,
    export_days: u64,
    install: bool,
) -> Result<i32> {
    let dir = match dir {
        Some(d) => std::path::absolute(d)?,
        None => crate::backup::default_backup_dir().context("no home directory")?,
    };
    if !(1..=365).contains(&export_days) {
        return Err(exit(EXIT_USAGE, "--export-days must be between 1 and 365"));
    }
    if install {
        let exe = std::env::current_exe().context("locating the agentpass binary")?;
        for (path, content) in crate::backup::schedule_files(&exe, &dir)? {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, content)
                .with_context(|| format!("writing {}", path.display()))?;
            eprintln!("wrote {}", path.display());
        }
        let commands: &[&[&str]] = if cfg!(target_os = "macos") {
            &[
                &["launchctl", "unload", "-w", "PLIST"],
                &["launchctl", "load", "-w", "PLIST"],
            ]
        } else {
            &[
                &["systemctl", "--user", "daemon-reload"],
                &[
                    "systemctl",
                    "--user",
                    "enable",
                    "--now",
                    "agentpass-backup.timer",
                ],
            ]
        };
        let plist = dirs::home_dir()
            .unwrap_or_default()
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", crate::backup::LAUNCHD_LABEL));
        for (i, cmd) in commands.iter().enumerate() {
            let args: Vec<OsString> = cmd[1..]
                .iter()
                .map(|a| {
                    if *a == "PLIST" {
                        plist.clone().into_os_string()
                    } else {
                        (*a).into()
                    }
                })
                .collect();
            let ok = std::process::Command::new(cmd[0])
                .args(&args)
                .status()
                .is_ok_and(|s| s.success());
            // Unloading a launchd agent that was never loaded fails; fine.
            if !ok && !(cfg!(target_os = "macos") && i == 0) {
                bail!("{} failed", cmd.join(" "));
            }
        }
        eprintln!(
            "The backup of {} runs once a day. Add remotes with `git -C {} remote add …`.",
            dir.display(),
            dir.display()
        );
        return Ok(EXIT_OK);
    }
    let status = crate::backup::run_backup(&crate::backup::BackupOptions {
        dir: dir.clone(),
        include,
        export_every: Duration::from_secs(export_days * 24 * 3600),
    });
    for v in &status.vaults {
        let export = v.exported_at.as_deref().unwrap_or("never");
        eprintln!("{} ({}): copied, emergency export {export}", v.name, v.file);
        if let Some(n) = &v.export_note {
            eprintln!("  {n}");
        }
        if let Some(e) = &v.error {
            eprintln!("  error: {e}");
        }
    }
    for r in &status.remotes {
        match &r.error {
            None => eprintln!("pushed to {}", r.name),
            Some(e) => eprintln!("push to {} failed: {e}", r.name),
        }
    }
    if status.remotes.is_empty() && status.error.is_none() {
        eprintln!(
            "no remote; add one with `git -C {} remote add …`",
            dir.display()
        );
    }
    if let Some(e) = &status.error {
        eprintln!("error: {e}");
    }
    Ok(if status.ok { EXIT_OK } else { EXIT_ERROR })
}

/// Writes every item into a new KDBX 4 file protected by a password the
/// person types twice.
fn export_keepass(v: &Vault, file: &Path, force: bool) -> Result<i32> {
    use std::os::unix::fs::OpenOptionsExt;
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(exit(
            EXIT_USAGE,
            "the export asks for a password; run it yourself at a terminal",
        ));
    }
    if file.exists() && !force {
        return Err(exit(
            EXIT_USAGE,
            format!("{} exists; pass --force to overwrite it", file.display()),
        ));
    }
    secmem::harden_client();
    let password = zeroize::Zeroizing::new(
        dialoguer::Password::new()
            .with_prompt("New password for the KeePass file")
            .with_confirmation("Repeat it", "The passwords differ")
            .interact()?,
    );
    if password.chars().count() < 12 {
        return Err(exit(EXIT_USAGE, "use a password of at least 12 characters"));
    }
    let client = Client::connect_or_spawn()?;
    let grant = confirm_in_browser(
        &client,
        v,
        ConfirmAction::Export,
        "confirm exporting every value",
    )?;
    let db = crate::backup::keepass_db(v.name(), &v.file.secrets, |key, field| {
        client.get_field(&v.path, key, Some(field), Some(&grant))
    })?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).mode(0o600);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut out = options
        .open(file)
        .with_context(|| format!("creating {}", file.display()))?;
    let key = keepass::DatabaseKey::new().with_password(password.as_str());
    if let Err(e) = db.save(&mut out, key) {
        drop(out);
        let _ = std::fs::remove_file(file);
        bail!("writing {}: {e}", file.display());
    }
    out.sync_all()?;
    eprintln!(
        "Exported {} items of vault {} to {}. Keep the file offline and delete it when it is no longer needed.",
        v.file.secrets.len(),
        v.name(),
        file.display()
    );
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Item, ItemType, RecoveryEntry, VaultFile};

    fn vault(id: &str, items: usize) -> Vault {
        let key = crate::crypto::PrivateKey::generate().unwrap();
        let mut file = VaultFile::new(id.into(), format!("v-{id}"), &key);
        for n in 0..items {
            file.secrets
                .insert(format!("K{n}"), Item::new(ItemType::Secret));
        }
        Vault {
            path: PathBuf::from(format!("/vaults/{id}.agentpass.toml")),
            file,
        }
    }

    #[test]
    fn all_asks_each_vault_once_and_leaves_out_empty_ones() {
        let (targets, skipped) =
            paper_key_targets([vault("a", 1), vault("b", 0), vault("a", 1), vault("c", 2)]);
        let ids: Vec<_> = targets.iter().map(|v| v.id().to_owned()).collect();
        assert_eq!(ids, ["a", "c"]);
        assert_eq!(skipped, [("v-b".to_owned(), "it holds no items")]);
    }

    #[test]
    fn a_shared_paper_key_gets_a_label_free_in_each_vault() {
        let mut v = vault("a", 1);
        assert_eq!(paper_key_label(&v, "shared paper key"), "shared paper key");
        for label in ["shared paper key", "shared paper key 2"] {
            v.file.recovery.push(RecoveryEntry {
                label: label.into(),
                recipient: "age1x".into(),
                created: None,
            });
        }
        assert_eq!(
            paper_key_label(&v, "shared paper key"),
            "shared paper key 3"
        );
    }
}
