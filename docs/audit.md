# Audit package

What an external reviewer needs to audit agentpass 0.6 (vault format v2). The
README's "Security" section is the short form; this file adds scope, threat
model, code map, invariants to check and the known limits. No external audit
has been done yet.

## Scope

- `crates/agentpass` (CLI, daemon, vault format, crypto, web UI server, backup,
  import, autofill matching), about 12k lines of Rust.
- `crates/web` (wasm page for unlock, passkey confirmation, vault page) and
  `crates/protocol` (types shared by daemon and page).
- Out of scope: the age and RustCrypto crates themselves, the browser's
  WebAuthn/PRF implementation, Werk Desktop beyond the agentpass calls it
  makes (`desktop_fill_login`, see below).

## Assets

1. Field values (passwords, tokens, card numbers, TOTP seeds).
2. The vault's X25519 private key (`vault_key`): opens every value.
3. Access decisions: which items agents may read (`agents = "use" | "fill" | "none"`),
   scope, owners, enrolled passkeys and paper keys.
4. Item metadata that decides where a value goes: type, URL, user name.

## Actors and trust

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Person with a passkey | everything | — |
| Paper key holder | full recovery (offline) | — |
| Agent (same Unix user) | reading items open to agents while the vault is unlocked | raising its own rights, reading closed items, changing keys/owners/scope, choosing where a login is filled |
| Other local users | nothing | socket and files are `0600`/`0700`, peer-uid check; the web port is open to them, see limit 7 |
| Web pages in the browser | nothing | daemon UI accepts `localhost` hosts and same-origin POSTs only; autofill only on the login's signed site |
| Git remote / backup repo | storing ciphertext | reading anything |

The decisive line: an agent runs as the same user, can write the vault file,
call every command and talk to the socket. Everything that gives agents more
needs a passkey confirmation in the browser, which only the person can give.

## Mechanisms to check

- **Key hierarchy** (`crypto.rs`, `vault.rs`): PRF output → HKDF → age X25519
  identity per passkey; `vault_key` is an age file to every passkey and paper
  key recipient. Fields are sealed individually (ephemeral X25519, HKDF-SHA256,
  ChaCha20-Poly1305) with associated data vault id, item id, field name and
  access (`ap3:`). Older prefixes `ap1`/`ap2` are read as access `none` until
  resealed.
- **Signed metadata** (`vault.rs` `item_status`, `MetaCheck`): HMAC (key from
  the vault key) over vault id, item id, type, URL, user name, access; SHA-256
  digest of vault id, public key, scope, owners, passkeys, paper keys stored
  inside the encrypted `vault_key`. Check that every path that re-encrypts the
  vault key or opens an item refuses unsigned or changed metadata.
- **Closing an item** (`meta --agents none`): rewrap under a new item id
  (`apc:`) so restoring old lines does not reopen it.
- **Confirmations** (`daemon/mod.rs`, `daemon/web.rs`, `crates/web`): one-time
  link tokens in the URL fragment, 60 min, burn after failed attempts; grants
  valid five minutes and bound to the action shown on the page.
- **New items without a passkey** (`Vault::create_item`, `daemon/edit.rs`
  `create`, `POST /api/vaults/create`, `agentpass add`): one new item per call,
  sealed to the public key; a taken name and every other operation are refused.
  Check that no input reaches an existing item. The route needs no token but
  has the same host and origin guard as every POST.
- **Daemon memory** (`secmem.rs`): `mlock`, `MADV_DONTDUMP`, guard pages,
  zeroize on lock/expiry/sleep/logout, `PR_SET_DUMPABLE=0`,
  `PT_DENY_ATTACH`, no core dumps.
- **Socket** (`ipc.rs`, `daemon/mod.rs`): `0600` socket in `0700` dir,
  `SO_PEERCRED`/`getpeereid` uid must equal the daemon's euid. Secret bytes
  follow a `Secret { len }` line raw, never inside JSON.
- **Autofill** (`site.rs`, `Request::Logins`, `Request::Get { url }`): a field
  is handed out for a page only if the item is a login, its URL is signed
  (`MetaCheck::Valid`) and `site::matches(item_url, page_url)` (same host or a
  subdomain, https; http only if the item names http or for localhost).
  `Logins` returns metadata only. Werk Desktop passes the page URL it read from
  the tab via CDP and types the value with `Input.insertText` into the focused
  field in an isolated world; the agent gets only "filled".
- **Backup / emergency export** (`backup.rs`): age-encrypted to the signed
  paper keys only; refuses while the key metadata was changed by hand.
- **Import** (`import.rs`): CSV of other managers; values go straight into
  sealed fields. Website logins default to `fill`, banks and payment services
  (a word list on host and name, `site.rs` `is_finance`), notes and cards to
  `none`. The list is a default, not a boundary: a bank it misses is `fill`.
- **New items** (`ItemType::new_item_agents`): `add`, `meta` on an item without
  values, the vault page and the save offer give logins the same defaults;
  a login without a URL is `none`. `--agents` overrides it: the value is the
  caller's own. Existing items are never widened or narrowed by this.
- **Bulk access** (`ConfirmAction::SetAccess`): one passkey sets the access of
  up to 300 items. The page lists every item with its site; the daemon pins
  those sites when it opens the page and writes them on confirmation, so a
  file edited meanwhile does not change what gets signed.

## Tests that cover it

- Unit: `crypto.rs` (12, incl. moved/modified ciphertexts), `vault.rs` (19,
  v1→v2 migration, signatures), `site.rs` (lookalike hosts, schemes),
  `secmem.rs`, `totp.rs` (RFC vectors), `import.rs`, `backup.rs`.
- Daemon (`daemon/tests.rs`, real socket and page flow): unlock/lock/expiry,
  burned links, enrollment, paper key rotation, refusing to remove the last
  way in, closed items needing a confirmation, closing that holds, hand edits
  waiting for acceptance, vault page per-field passkey, autofill on the right
  site only and not after a tampered URL, emergency export, backup push.
- CLI integration (`tests/cli.rs`, 20) and memory scans of a running daemon
  (`tests/memory.rs`: key only in a locked no-dump page, gone after `lock`;
  ptrace and core dump denied).
- Browser E2E (`e2e/`, Playwright with a virtual PRF authenticator, Linux CI).

Run: `cargo test --workspace`, `cd e2e && npx playwright test`.

## Known limits (by design or open)

1. **Same Unix user.** While a vault is unlocked, any process of the user can
   read the items open to agents (that is how agents use them). The daemon
   runs as that user too, so a process that can `ptrace` it as root, or the
   kernel, sees everything. A daemon under its own Unix user (socket group
   for the agents, files owned by the daemon user) would keep a compromised
   agent from writing the vault file or replacing the binary; not done, as it
   changes installation and file ownership on every machine.
2. **Autofill trusts the caller's URL.** The site check stops a page from
   getting another site's password through Werk Desktop. A local process can
   still claim any URL on the socket; for items open to agents that gives it
   nothing it could not read with `get` anyway. Closed items are never filled
   for agents.
3. **Agents can change URL/user name of items open to them** (README,
   "Limits"). They can read the value anyway, but they could point autofill
   of that item at another site.
4. **Rollback.** Restoring a whole older vault file (git history) restores its
   state, including removed keys and older access.
5. **Unsigned fields:** names, labels and descriptions are not covered by the
   signature.
6. **After the value leaves:** what a program does with a piped value, or a
   page with a filled password, is outside agentpass.

7. **Anyone who reaches the local port can add items.** The web port listens on
   localhost, where other users of the machine can connect and forge the
   `Origin` header. `GET /api/vaults` gives them item metadata, and
   `POST /api/vaults/create` lets them add items; neither reads a value or
   changes a stored item. An item added this way counts as signed once the
   vault is unlocked, so a stranger could plant a login that autofill then
   offers for its site. Such items show in the list and in `agentpass audit`.

## Questions for the auditor

- Is binding access into the AEAD associated data plus the HMAC signature
  sufficient against an attacker with write access to the file but no key?
- Are the HKDF info strings and nonce handling sound across `ap1`–`ap3`, `apc`,
  `apw1`?
- Can a page or local process get a confirmation grant for an action other
  than the one shown?
- Are there paths where a value is copied out of `SecureBuf` (logging, error
  messages, serde)?
