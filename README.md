<div align="center">

# 🔐 agentpass

**A password manager for AI agents, unlocked with your passkey.**

[![CI](https://github.com/traumventures/agentpass/actions/workflows/ci.yml/badge.svg)](https://github.com/traumventures/agentpass/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/traumventures/agentpass)](https://github.com/traumventures/agentpass/releases)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-informational)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

</div>

- **Vault in git:** `secrets.agentpass.toml`, names readable, values encrypted.
- **Passkey unlock:** 24 hours by default, or 15 min, 1, 8, 48 or 72 hours; it always locks again on its own, there is no open-ended unlock. Sleep, logout and reboot lock it too.
- **Plaintext only in RAM:** agents get values through a pipe or a child's env, never via files.
- **Values never pass through the agent:** you type them in the browser, or the agent generates them or pipes them in from another command, while the vault stays locked.

```sh
agentpass get GITHUB_TOKEN | gh auth login --with-token
agentpass run -e production/DB_PASSWORD -- ./migrate
```

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/traumventures/agentpass/main/install.sh | sh
# or
cargo install --locked --git https://github.com/traumventures/agentpass agentpass
```

Linux and macOS, x86_64 and arm64.

## Let your agent set it up

Paste this into Claude Code, Codex, Cursor or any coding agent. Every browser step works the same way: the agent runs the command, shows you the link, then runs `agentpass wait <flow id>`.

```text
Set up agentpass (https://github.com/traumventures/agentpass) for me and show me how it works.

1. If `agentpass --version` fails, install it:
   curl -fsSL https://raw.githubusercontent.com/traumventures/agentpass/main/install.sh | sh
2. Run `agentpass init-skill --all --global --yes` so you know how to use it, then read
   the installed skill (`agentpass skill`) and follow its rules from now on.
3. In this project run `agentpass setup --name "<project name>"`, give me the link,
   then run `agentpass wait <flow id>` while I register a passkey in my browser.
4. Run `agentpass request demo/HELLO -d "Demo secret" --reason "agentpass tour"`,
   give me the link, then `agentpass wait <flow id>`. I'll type a value there. Never ask me to paste a secret into the chat.
5. Run `agentpass unlock`, give me the link, then `agentpass wait <flow id>`.
6. Prove you can use the secret without seeing it:
   agentpass run -e HELLO=demo/HELLO -- sh -c 'echo "HELLO has ${#HELLO} characters"'
7. Run `agentpass edit` and give me the link so I can see the editor, then `agentpass lock`.
8. Explain in a few lines what happened, and that secrets.agentpass.toml is safe to commit.
```

## How it looks

| Unlock | Agent requests a secret | Editor |
|---|---|---|
| <img src="docs/unlock.png" alt="Unlock page with the secrets tree and duration picker" width="260"> | <img src="docs/request.png" alt="Request page: the agent's suggested name, folder and description are editable" width="260"> | <img src="docs/edit.png" alt="Editor: tree of folders and secrets with an edit panel" width="260"> |

## Commands

| Command | |
|---|---|
| `setup [--name N]` | Create `secrets.agentpass.toml`, register a passkey |
| `request KEY [-d DESC] [--reason R]` | Ask the user for a secret (`wait` prints the final name they chose) |
| `generate KEY [-d DESC] [-l LEN] [--charset C] [-- cmd]` | Store a random value without unlocking; optionally hand it to `cmd` as env var (kept only if `cmd` succeeds) |
| `cmd \| set KEY [--field F] [-d DESC]` | Store a value from stdin without unlocking |
| `cmd \| add KEY [--type T] [--url U] [--username N] [--label L]… [-d DESC] [--field F] [--agents use\|fill\|none]` · `add KEY --generate` | Add a whole new item (login, card, note, totp, secret) in one step without unlocking, no passkey and no browser; the value comes from stdin or is random. Never replaces an existing item. Agents may fill a new login into its own site (`fill`), banks, payment services, logins without a URL and cards are closed (`none`), the rest is `use`, unless `--agents` says otherwise. Also `create`, `save` |
| `meta KEY [--type T] [--url U] [--username N] [--label L]… [--agents use\|fill\|none]` | Plain-text metadata of an item (login, card, note, totp, secret); works while locked. Widening what agents may do (`--agents use` or `fill` on a narrower item, or a `--type` whose default is `use`) asks for a passkey in the browser; `--agents fill` on a `use` item needs the vault unlocked, `none` works always |
| `agents use\|fill\|none [KEY]… [--logins] [--url KEY=URL]…` | Set what agents may do with many items at once, confirmed with one passkey on a page that lists every item and site. `--logins` takes every login with a URL except banks and payment services (name those to include them); `--url` corrects a site in the same confirmation. `none` needs no passkey |
| `edit` | Passkey-protected editor: add, change, rename, delete secrets and folders |
| `mv FROM TO` | Rename or move a secret or folder (`prod/`); needs an unlocked vault, never overwrites. `mv src:KEY dst:[NEW]` moves one item into another vault (both unlocked) with its access; an item agents may not read asks for a passkey |
| `rm [-r] KEY…` | Delete secrets, or folders with `-r`; works while locked |
| `list [--json]` | Names and descriptions (works while locked) |
| `unlock` · `wait` | Print an unlock link (24 h preselected) · block until unlocked |
| `wait FLOW_ID` | Block until a browser step (setup, request, edit) is done; prints its result |
| `get KEY [--field F] [--totp]` | Value to stdout, for piping (refuses a terminal unless `--reveal`; `--totp` prints the current one-time code) |
| `logins URL [--json]` · `get KEY --url URL` | Autofill: the logins of the unlocked vaults whose signed URL names the page's site (same host or a subdomain, https) · read a field of one only for that page; declined for another site or an unsigned URL. Werk Desktop fills its tabs this way, for agents without showing them the value |
| `run -e KEY -e NAME=KEY -- cmd` | Run `cmd` with secrets as env vars |
| `mandate CARD --site S [--max AMOUNT] [--uses N] [--valid 2h] [--purpose P] [--no-wait]` · `mandates [--json]` · `revoke ID` | Payment mandate, confirmed with a passkey: while it holds (at most 7 days, `N` ≤ 20 payments, ends on lock), the card's fields fill into pages of site `S` and its subdomains without asking again; each card number read is one payment. `--max` is shown and checked by the agent and the browser's checkout, not by the daemon · list the ones that hold · withdraw one. `--no-wait` prints the confirmation link and the flow id (the mandate id) and returns; `wait ID` blocks until it is confirmed (how Werk's mandate card opens it on the Mac) |
| `audit [-n N] [--json]` | What agents did: reads, fills, mandates and their payments, moves, access changes, declined reads (`~/.config/agentpass/audit.jsonl`, metadata only, never a value) |
| `lock [--all]` · `status` | Lock now (`--all` also forgets your identity, so the next unlock needs a passkey) · show state and time left |
| `name [NEW] [--scope shared\|private] [--owner O]…` · `passkey add [--owner O]\|list\|remove` | Vault name and owners (scope and owners need a passkey in the browser) · a second security key or a co-owner's passkey (confirmed with an enrolled passkey) |
| `verify [--accept [KEY…]]` | Check that keys, scope, owners and every item's type, URL, user name and access are signed with the vault key; `--accept` takes over what was changed by hand (passkey in the browser) |
| `recovery add [--all] [--existing]\|list\|remove` · `unlock --paper-key` | Paper keys against lock-out (adding and removing need a passkey in the browser) · unlock with one (24 h). `--all`: one paper key for every vault you have opened (one passkey confirmation each); `--existing`: add a paper key you already hold, e.g. to a new vault |
| `identity [paper [--label L] [--existing]]` | Your identity: one key for every vault you are a member of. The first `unlock` with your passkey creates it (`~/.config/agentpass/identity.toml`, encrypted to your passkeys and paper keys) and adds it to the vaults you open. Shows its public recipient (`age1…`) to give to whoever adds you; `paper` adds a paper key to it |
| `member list\|add NAME [age1…]\|rm NAME` | Members: people whose identity opens the vault, added with their recipient alone, no passkey of theirs enrolled here (adding and removing need a passkey in the browser; removing rotates the vault key). Without a recipient, `add` takes your own identity |
| `import --from bitwarden\|1password\|chrome\|keepass\|proton FILE.csv [--dry-run] [--agents use\|fill\|none] [--yes]` | Import another password manager's CSV export: shows a preview (names, URLs, user names, never values), asks, then stores logins, notes and cards without unlocking. Rows already in the vault (same URL and user name; a note or card of the same name) are left out, taken names get `-2`. Agents may fill imported website logins into their own site (`fill`); logins of banks and payment services, notes and other items are closed (`none`) unless `--agents` says otherwise; cards always. Offers to delete the CSV afterwards |
| `import --from M FILE.csv --metadata` | Print each row's metadata as JSON (id, key, type, URL, host, user name, folder/vault), never a value, so an agent can sort business from private rows. Needs no vault |
| `import --from M FILE.csv --sort sort.json` | Import with an agent's sort file (`{"items":[{"id","key","class":"business\|private\|unsure","reason"}]}`): a checklist with business preselected, private and unsure not; cards left out. Warns when the vault is not shared |
| `export --keepass FILE.kdbx` | Emergency export of everything into a KeePass file with its own password (terminal only, confirmed with a passkey) |
| `backup [--dir DIR] [--include FILE]… [--export-days 7] [--install]` | Copies the encrypted vault files into a git repository (default `~/.local/share/agentpass/backup`), writes an emergency export per vault every 7 days while it is unlocked (KeePass, age-encrypted to the paper keys), commits and pushes to every remote, writes `status.json`. `--install` runs it daily (systemd user timer, launchd on macOS). See [docs/emergency.md](docs/emergency.md) |
| `skill` · `init-skill` | Print · install the agent skill (Claude Code, Codex, Cursor, Copilot, Gemini CLI, OpenCode) |

Exit codes: `0` ok · `1` error/declined · `2` usage or several vaults · `3` locked · `4` not found · `5` timeout.

Writing needs no unlock: values are sealed to the vault's public key. `add`, `generate` and `set` never print the value; `add` refuses a name that is taken, `generate` and `set` replace one only with `--force`. There is deliberately no command that takes a value as an argument.

## Vaults and folders

- Files are named `<name>.agentpass.toml`; `setup` creates `secrets.agentpass.toml`.
- agentpass uses the one in the current directory or the nearest parent. Several in one directory: it lists them; choose with `--file path` (relative) or `AGENTPASS_FILE`.
- `/` in a name makes folders: `production/DB_PASSWORD`, `testing/DB_PASSWORD`. `run -e production/DB_PASSWORD` exports `DB_PASSWORD`.

- Each item has a type (`secret`, `login`, `card`, `note`, `totp`) and fields: `value` for a secret, `password` for a login, `number`/`cvc` for a card, … `set --field` and `get --field` reach any field; without it they use the item's main field. Name, URL, user name, labels and description are plain text on purpose (people and agents see what exists without unlocking); only field values are encrypted.
- `agents = "fill"` lets agents have an item filled into the page of its own signed URL (`get --url`, Werk Desktop's autofill) but never read it; with a mandate the same goes for a card on the mandate's site.
- `agents = "none"` keeps an item away from agents: `get --reveal` hands it out only after a person confirmed it with a passkey in the browser (valid five minutes). The access is sealed into every value (see Security), so editing the file does not open an item.
- New items, however they are added (`add`, `meta` before the first value, the vault page, the save offer, `import`): a login with a URL gets `fill`; banks, payment services, logins without a URL and cards get `none`. Tokens and other secrets are `use` (an import closes everything but website logins). Banks are recognised by a word list on site and name, so check the ones it cannot know. Existing items keep their access.
- Keys and owners: register a second security key per person as a spare (`passkey add --owner leonard`, confirmed with a passkey already enrolled). A shared vault (`name --scope shared --owner leonard --owner philipp`) opens with any owner's keys; a private one has exactly one owner, so a co-owner's key is refused there. Passkeys of someone who is not an owner are refused; owners and scope are signed with the vault key (see Security).

```toml
version = 2
vault_id = "01K7…"
name = "my-project"
scope = "shared"                         # or "private"
owners = ["leonard", "philipp"]          # whose passkeys may open it
public_key = "base64…"                   # X25519; every field is sealed to it
vault_key = "-----BEGIN AGE ENCRYPTED FILE-----…"   # the private key, encrypted to every passkey and paper key

[[passkeys]]
label = "YubiKey 5C"
credential_id = "base64url…"
prf_salt = "base64url…"
recipient = "age1…"                      # derived from this passkey's PRF output
owner = "leonard"

[[recovery]]
label = "Paper key 1"
recipient = "age1…"                      # the secret half exists only on paper

[items."production/DB_PASSWORD"]
id = "01K8…"
description = "Postgres app user"
fields.value = "ap2:…"

[items.github]
id = "01K9…"
type = "login"
url = "https://github.com"
username = "ops@example.com"
labels = ["dev"]
fields.password = "ap3:…"
fields.totp = "ap3:…"
sig = "am1:…"                            # HMAC over type, URL, user name and access
```

Version 1 files still load; the first unlock rewrites them as version 2 (values stay sealed, nothing is lost). Older agentpass binaries cannot read version 2 files: update every machine that uses the vault.

## Security

- **Crypto:** the passkey's WebAuthn **PRF** output → HKDF → an age X25519 identity. The vault's X25519 private key is an age file (`vault_key`) encrypted to every passkey and paper key, so adding or removing a key never touches the values. Each field is sealed on its own to the public key (X25519 + HKDF + ChaCha20-Poly1305), bound to vault id, item id and field name, so a value can't be moved to another item or field unnoticed. Removing a passkey or paper key rotates the key pair and reseals every field (copies of the old file in git history still open with the removed key).
- **Paper keys:** `agentpass recovery add` shows an age secret key once on the terminal; write it down and keep it offline. It unlocks the vault when every passkey is lost. `recovery add --all` adds one paper key to every known vault, so one sheet opens them all (and their emergency exports); weigh that against one key per vault. Both run only from a terminal, never from an agent, and every vault confirms with its own passkey.
- **Identities and members:** your identity is an age X25519 key, encrypted to your passkeys and paper keys like a vault key. A vault's key file is also encrypted to its members' identities, so one passkey unlock opens the identity and every vault that lists it, and adding a person needs only their public recipient. Members are signed into the vault key file like passkeys and owners; an unlock adds your identity only to vaults whose keys are signed and that name you as an owner (or have none). Vaults without members stay readable by older versions. Each machine creates its own identity on its first passkey unlock; to use the same one elsewhere, copy `identity.toml` (it is encrypted).
- **Daemon memory:** the key lives in `mlock`ed, `MADV_DONTDUMP` pages with guard pages, is zeroized on lock/expiry/sleep/logout, no core dumps, `PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH` against same-user `ptrace`.
- **Access:** Unix socket `0600` in a `0700` dir with peer-uid check; web UI on `127.0.0.1` only, `localhost` hosts only, same-origin POSTs, strict CSP, one-time 60-minute link tokens in the URL fragment.
- **Editor:** needs the passkey, but doesn't unlock the vault for agents; existing values are never sent to the page.
- **New items need no passkey:** the vault page and the save offer add an item to a locked vault (`POST /api/vaults/create`), as `add` does on the command line. The daemon seals the values to the public key, takes one new item per call and refuses a name that is taken, so nothing stored can be read or changed this way. Showing, changing and deleting items still take the passkey.
- **Agents can't raise their own rights:** an agent runs as the same user, can write the vault file and can call every command. So whatever gives it more goes through a passkey confirmation in the browser, which only the person can give: opening items to agents (one or, with `agents`, a listed set), scope and owners, adding or removing a passkey or paper key, revealing an item closed to agents, `export --keepass`. The page names the action; the daemon then acts with the key from that passkey (the vault need not be unlocked) or hands out a grant for five minutes (reveal, export, enroll). Closing an item works directly.
  - The access is sealed into each value: it is part of the associated data (`vault_id`, item id, field, access), so a value opens only with the access it was sealed with. Declaring `agents = "use"` in the file for a value sealed as `none` changes nothing. Values from before this (`ap1`/`ap2`) count as `none` until the next unlock reseals them with the declared access (a one-time migration).
  - `meta --agents none` closes an item at once, also while locked: every value is wrapped once more under a new item id, so putting the old `agents` line (or id, or signature) back does not reopen it. The next unlock reseals the values as `none`.
  - **Signed metadata:** each item carries `sig`, an HMAC (key derived from the vault key) over vault id, item id, type, URL, user name and access; the vault key file carries a SHA-256 over vault id, public key, scope, owners, passkeys (with their owners) and paper keys. Names, labels and descriptions are not covered. A change by hand shows up: `agentpass verify` lists it, an unsigned item is closed to agents at the next unlock, and the daemon re-encrypts the vault key (new passkey, paper key, rotation) only while the vault metadata is signed, so a recipient added to the file never gets the key. A person takes changes over with `agentpass verify --accept` (passkey in the browser); `meta --url/--username/--type` on a stored item asks for it right away.
  - Scope and owners hold: a private vault has exactly one owner and takes only that owner's passkeys; in a shared (company) vault every passkey with an owner belongs to one of the owners. So a co-owner's key opens the company vault, not a private one.
  - Values stored without the key (`add`, `set`, `generate`, `import`, the save offer) are sealed with the item's declared access: they are the writer's own values. A new item open to agents is signed at the next unlock; a new closed item (a card, a bank login) stays unverified until a person accepts it, since its URL decides where a browser fills it in.
  - Limits: for an item open to agents, an agent can change its URL or user name (it can read the value anyway). Putting back an entire older copy of the file (e.g. from git) restores that copy's state, including its access.
  - Items of a vault from before signed metadata are signed on the first unlock as they are; its keys, scope and owners once with `agentpass verify --accept` (adding or removing a key asks for that first).
  - `unlock --paper-key` needs no passkey: it is the way back when the passkeys are lost, and the paper key opens the file offline anyway.
  - `backup` writes every value, closed ones too, without a passkey, but only age-encrypted to the paper keys signed into the vault key file (it refuses while the keys were changed by hand): a paper key opens the vault anyway. The KeePass file inside has the fixed password `agentpass`; the age layer protects it. Old exports stay in the repository's history, like old vault files: removing a paper key does not lock it out of them.
- **Audit:** scope, threat model and known limits for an external review: [docs/audit.md](docs/audit.md) (no external audit yet).
- **Tested:** memory scans of the running daemon (key only in a locked no-dump page, gone after `lock`), ptrace/core-dump denial, browser E2E with a virtual PRF authenticator.

**Not covered:** while unlocked, any process of your user can ask for the secrets open to agents (that's how the agent uses them); root/kernel; what a program does with a value after you pipe it in.

## FAQ

- **Which passkeys?** Any with WebAuthn PRF: YubiKey 5 and other FIDO2 keys, iCloud Keychain, Google Password Manager, 1Password, Bitwarden, in current Chrome, Safari, Firefox or Edge.
- **Remote machine?** `ssh -L 47117:localhost:47117 host`, then open the link locally (any forwarded port works).
- **Password popup:** `/vault?popup&site=<url>` is a compact view (search, list, detail; the logins for that site first) for a browser to show over a page; Werk Desktop's ⋯ menu → Passwords opens it. Every shown or copied value still asks for the passkey.
- **Save offer:** `/vault?popup&save&site=<url>&user=<name>` opens the popup on a new login for that site (its origin as URL, the user name, a free item name); the person picks the vault, types the password and saves, without a passkey and without opening the vault. The password goes from agentpass's page into the vault and never through the browser that offered it. Werk Desktop offers it after a sign-in on a site without a saved login for that user. A name an item already has is refused instead of changing that item. Is that user's login for the site saved already, in any vault, the popup says where instead.
- **Everything lost (laptop, server, agentpass)?** A paper key and the backup repository are enough: [docs/emergency.md](docs/emergency.md).
- **Lost passkey?** Unlock with a paper key (`agentpass unlock --paper-key`) or a backup passkey; without either, values can't be recovered. Add both: `agentpass passkey add`, `agentpass recovery add`.
- **Env vars:** `AGENTPASS_FILE`, `AGENTPASS_PORT` (default 47117; when another user's daemon holds it, 47200 + uid % 700, else a random port), `AGENTPASS_RUNTIME_DIR`, `AGENTPASS_CONFIG_DIR` (sources list, default `~/.config/agentpass`), `AGENTPASS_IDLE_EXIT_SECS`.

## Development

```sh
rustup target add wasm32-unknown-unknown && cargo install trunk just
just web      # rebuild the Yew UI into crates/agentpass/ui (commit it)
just test     # unit, integration and Playwright E2E
just lint
```

`crates/agentpass` CLI + daemon · `crates/web` Yew UI · `crates/protocol` shared types · `skills/agentpass` agent skill · `e2e` Playwright.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
