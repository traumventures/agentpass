---
name: agentpass
description: Use secrets (API keys, tokens, passwords, credentials such as GITHUB_TOKEN, NPM_TOKEN or a database password) stored in an agentpass vault (*.agentpass.toml) without exposing them, and ask the user for new secrets. Use when a command needs a credential, when a task mentions agentpass or a *.agentpass.toml file, when a command fails for missing or invalid credentials and a vault exists, or when a secret has to be added or changed.
---

# agentpass: using secrets safely

agentpass keeps secrets in a `*.agentpass.toml` vault (default `secrets.agentpass.toml`). Names, folders, descriptions, URLs, user names and labels are plain text; values are encrypted. The user unlocks the vault with a passkey in their browser; only then can the `agentpass` CLI hand out values.

## Rules

1. **Never put a secret value into your context.** Don't print, echo, `cat`, log or write it to a file, and don't capture `agentpass get` output into something you read. Pass it straight to the command that needs it:
   - pipe it: `agentpass get KEY | some-command --password-stdin`
   - or as a child process's environment: `agentpass run -e KEY -- some-command args`
2. **Values never pass through you.** You may add new items yourself at any time, also while the vault is locked and without asking for an unlock, but only with a random value (`agentpass generate`, `agentpass add --generate`) or by piping another command's output into `agentpass set` or `agentpass add` (see below). Beyond that:
   - never ask the user to paste a secret into the chat, a terminal, a file, an env var or a script;
   - never type a value into a command line (`echo sk_... | agentpass set` puts it in your context and shell history), and never write values into the vault file, `.env` files or anything else yourself;
   - if the user offers to paste a secret here, decline and use `agentpass request` instead.
3. **Never run `agentpass get --reveal`** and never edit the vault file by hand.
4. **Only the user unlocks.** You request an unlock and wait; the user chooses how long it stays unlocked.

## Reading secrets

```sh
agentpass find stripe               # search every vault you can reach; prints source:key addresses
agentpass list                      # names (with folders) + descriptions of the vault here; works while locked
agentpass status                    # exit 0 = unlocked, 3 = locked
```

Every vault you can reach is a **source** with a short name (`agentpass sources` lists them). Address an item anywhere as `source:key`, e.g. `agentpass get kajo:production/DB_URL`; no `cd` into the repository needed. A bare key uses the vault of the current directory, else the one source that has it.

If the vault is locked (any command exits with code **3**), follow the browser-step pattern below with `agentpass unlock`. The page preselects 24 hours; the user can pick another duration (15 min to 72 hours), and the vault always locks again on its own.

Then use the secret:

```sh
agentpass get GITHUB_TOKEN | gh auth login --with-token
agentpass run -e PGPASSWORD=production/DB_PASSWORD -- psql -h db -U app -c 'select 1'
agentpass run -e NPM_TOKEN -- npm publish
```

`run -e NAME=KEY` exports secret `KEY` as variable `NAME`; `-e production/DB_PASSWORD` (or `-e kajo:production/DB_PASSWORD`) exports `DB_PASSWORD`. `run` exits with the command's own exit code. When done, run `agentpass lock` unless the user wants it to stay unlocked.

## Asking for a new secret

First check whether you can create it yourself. All of these work while the vault is locked and need no passkey and no browser step. `generate` and `set` replace existing names only with `--force`, `add` never does:

```sh
# A new password, key or token you choose (database user, webhook secret, …):
agentpass generate production/DB_PASSWORD -d "Postgres app user"          # 32 letters/digits
agentpass generate WEBHOOK_SECRET --charset hex --length 64
# Generate and hand it straight to the command that needs it; the secret is
# kept only if the command succeeds:
# (the value is in $SESSION_SECRET, named after the last part of the key; -e NAME to change)
agentpass generate production/SESSION_SECRET -- sh -c 'printf %s "$SESSION_SECRET" | wrangler secret put SESSION_SECRET'

# A credential another command prints (API key creation, token exchange, …):
some-cli tokens create --json | jq -r .token | agentpass set production/SOME_TOKEN -d "..."

# A whole login in one step, e.g. for an account you register yourself:
agentpass add web/example --type login --url https://example.com --username ops@example.com --generate
```

You can have a login saved this way filled into its site (`fill`), not read it with `get`; one of a bank or payment service, or without `--url`, is closed to you (`none`). For an API key use a plain `secret`, not a login. Pass `--agents use` only when the task needs the password outside the browser.

Only ask the user when the value exists only on their side (a key from a dashboard, a password they know):

```sh
agentpass request production/STRIPE_KEY -d "Stripe live secret key" --reason "deploy needs to charge cards"
```

Use the browser-step pattern above. On the page the user sees the vault's tree with your suggestion, can change the folder, name and description, and type the value. Then `agentpass wait <ID>` blocks until they save (exit 0) or decline (exit 1) and prints the **final name**. Use that name, it may differ from your suggestion. Pick folders that match the existing tree (`agentpass list`), e.g. `production/` vs `testing/`.

## Logins, fields and one-time codes

Items have a type (`secret`, `login`, `card`, `note`, `totp`), plain-text metadata (URL, user name, labels, description) and encrypted fields. `agentpass list --json` shows all of it without unlocking. A login's password is its main field; other fields need `--field`:

```sh
agentpass get github | some-command --password-stdin            # main field (password)
agentpass get github --field api_key | gh auth login --with-token
agentpass get github --totp                                      # current 2FA code, fine to read
agentpass generate github --field password                       # new password for a login
agentpass logins https://github.com/login --json                # which logins fit a page (metadata only)
agentpass get github --url https://github.com/login | …          # only if the login's signed URL names that site
agentpass meta github --type login --url https://github.com --username ops@example.com --label dev
```

Every item says what agents may do with it (`agents` in `list --json`):

- `use`: read it with `get`/`run` (the default for everything but logins and cards).
- `fill`: only the browser fills it into the page of the item's own URL (`get --url <page>` from the browser's autofill); `get` without a fitting page answers exit 1. The default for new logins with a URL: sign in with them, never see them.
- `none`: for the user only (by default cards, banks, payment services and logins without a URL); exit 1 to you.

Don't work around exit 1; editing the vault file does not open an item (the access is sealed into every value). Every read, fill and payment lands in the audit log (`agentpass audit`). Paper keys (`recovery`), `unlock --paper-key` and `export --keepass` are for the user at a terminal; never run them yourself.

Only with confirmation: whatever gives agents more needs the user to confirm it with a passkey in the browser: `meta --agents use` or `--agents fill` on a narrower item (or a `--type` that opens an item), `agents use|fill` (many items, one passkey: `agents fill --logins` opens every website login except banks and payment services), `mandate`, `name --scope/--owner`, `passkey add|remove`, `verify --accept`, `meta --url/--username/--type` on a stored item, `recovery add|remove`, `member add|rm`, `identity paper`, `get --reveal` of a closed item, `export --keepass`. These commands block until the confirmation is done, so don't run them yourself: tell the user the exact command to run in their terminal and what it changes. If the user declines, accept it. Restricting works directly: `meta --agents fill` (needs the vault unlocked) or `meta --agents none` / `agents none KEY…`. A site you need that answers "for the user only" is no dead end: tell the user `agentpass agents fill KEY`. Importing another password manager (`import --from …`) is the user's job: their CSV export holds every password in plain text, so never read or open it.

## Paying with a card: only with a mandate

You never see a card number, and you never ask for one. To buy something, the user grants a **mandate** for one card on one shop, confirmed with their passkey:

```sh
agentpass mandate kajo:cards/visa --site shop.example --max "50 EUR" --uses 1 --valid 2h --purpose "domain kajo.dev"
agentpass mandates            # what still holds: id, card, site, payments left, time left, max
agentpass revoke <ID>         # end one early
```

`mandate` blocks until the user confirms, so in Werk ask with `werk(action="payment.mandate", input={card, site, max, purpose})` (a card in the issue's thread opens the confirmation on the user's Mac); elsewhere tell the user the exact command (with site, maximum, number of payments, validity and purpose) and let them run it. While it holds, the browser fills the card into checkout pages of that site (and its subdomains) only, and each payment uses one of its `--uses`; another site gets nothing. Keep to the `--max` and the purpose yourself: check the total on the final page before you submit, and stop and ask the user if it is higher or the cart differs. A mandate ends when it runs out, is revoked, or the vault locks.

## Renaming, moving and deleting

Do these yourself when the task calls for it; no browser step, values never pass through you:

```sh
agentpass mv STRIPE_KEY production/STRIPE_KEY      # rename or move one secret
agentpass mv production/DB_PASSWORD staging/       # into a folder, keeps the name
agentpass mv old-prod/ production/                 # move or rename a whole folder
agentpass rm testing/OLD_TOKEN                     # delete secrets
agentpass rm -r legacy/                            # delete a folder with everything in it
agentpass mv kajo:production/STRIPE_KEY team:stripe/   # one item into another vault (both unlocked)
```

Between vaults `mv` moves one item, keeps what agents may do with it, and asks the user for a passkey if agents may not read it (then tell the user to run it).

`mv` needs an unlocked vault (values are re-encrypted under their new names; exit 3 = unlock first) and never overwrites an existing name. `rm` works while locked and cannot be undone except through git, so delete only what the task asks for. Check names with `agentpass list` first.

## Browser steps: start, show the link, then wait

`unlock`, `setup`, `request`, `edit` and `passkey add` need the user in the browser. They print a link on stdout and `flow: <ID>` on stderr, then return at once. Always do exactly these three steps, in this order:

1. **Start:** run the command on its own, e.g. `agentpass unlock`. Never chain `wait` onto it (`… && agentpass wait`, `;`, pipes, background jobs).
2. **Show:** send the user a message with the full `http://localhost:…#…` link (and what to do there) **before** running anything else. The user cannot see command output that you don't relay, and a blocked command can't show them anything.
3. **Wait:** run `agentpass wait <ID>` as a separate command. It blocks until the user is done and prints the result (for `request`: the final secret name). Exit 5 = timed out: ask the user, then wait again or start a new link.

```sh
agentpass request production/STRIPE_KEY -d "Stripe key"   # 1. stdout: link, stderr: "flow: <ID>"
# 2. message to the user: "Please open <link> and enter the Stripe key."
agentpass wait <ID>                                        # 3. prints production/STRIPE_KEY
```

## Sorting an import (business or private)

When the user wants to move only some rows of another password manager's CSV export (e.g. the business ones into the company vault), you sort the rows; the values never pass through you:

1. Run `agentpass import --from proton FILE.csv --metadata` (or `bitwarden`, `1password`, `chrome`, `keepass`). It prints id, key, type, URL, host, user name and folder/vault per row, never a password, TOTP seed, note or card number. **Never open, `cat` or parse the CSV yourself.**
2. Sort every row as `business`, `private` or `unsure`, with a short reason. Business: company domains and user names (the user's company, its products), hosting, cloud, code, payment and developer services (Hetzner, Cloudflare, GitHub, Stripe, …), API keys and repo secrets. Private: cards, banking, streaming, social media, shopping, personal mail. Unsure when the metadata does not tell.
3. Write the result to a file next to the CSV, e.g. `sort.json`:
   ```json
   {"items": [{"id": 1, "key": "Work/Hetzner", "class": "business", "reason": "Hosting, company mail"}]}
   ```
4. Tell the user the command and leave it to them (it shows a checklist, business preselected, unsure and private not; cards are left out):
   `agentpass --file <company vault> import --from proton FILE.csv --sort sort.json`
   Afterwards it offers to delete the CSV. Imported website logins are `fill`, banks and payment services, notes and cards `none`.

## Folders and several vaults

Secret names may contain folders: `production/DB_PASSWORD`, `testing/DB_PASSWORD`. Choose the folder matching the environment the user asked for.

agentpass uses the `*.agentpass.toml` in the current directory (or the nearest parent that has one). If a directory has several, commands exit with code **2** and list them; then add `--file <path>` (relative to the current directory) to every command. For a vault elsewhere use its address (`source:key`, from `agentpass find`); `agentpass sources add <vault file> --name <name>` registers one that is missing. If it's unclear which vault the task needs, ask the user.

One passkey unlock can open several vaults: the user's identity (`agentpass identity`) is a member of every vault they unlocked with their passkey, so `agentpass unlock` may answer "Unlocked vault X with your identity" without a link. To give another person a vault, the user runs `agentpass member add <name> <their age1… from agentpass identity>`.

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | ok | |
| 1 | error, or the user declined a request | read the message |
| 2 | usage error, or several vaults found | fix the command; for several vaults add `--file <path>` |
| 3 | vault locked | `agentpass unlock`, show the user the link, then `agentpass wait <ID>` |
| 4 | secret not found | `agentpass list`; if it's missing, `agentpass request` it |
| 5 | timed out | ask the user whether to continue, then retry |

## Setting up a new vault

Only when the user asks: `agentpass setup --name "<project>"` prints a link (then `agentpass wait <ID>`) where the user registers a passkey (security key, or a passkey in their browser/password manager with PRF support). It creates `secrets.agentpass.toml`, which is safe to commit.
