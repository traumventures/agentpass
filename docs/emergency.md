# Emergency kit

What to do when agentpass, its daemon, the passkeys or the machines running them are gone. Print this page
and keep it with the paper key.

## What you need

- **A paper key** (`AGE-SECRET-KEY-1…`, written down when you ran `agentpass recovery add`; with `--all`, the same
  key opens every vault and every export).
- **A copy of the backup repository** (`agentpass backup`): a clone from GitHub, the R2 mirror, or the local
  copy on a laptop or server (`~/.local/share/agentpass/backup`).
- **[age](https://age-encryption.org)** (`brew install age`, `apt install age`, or the release binaries) and
  **[KeePassXC](https://keepassxc.org)**. Neither needs an account, a server or agentpass.

## Open the emergency export (no agentpass)

1. Put the paper key into a file, one line, e.g. `paper-key.txt` (on an encrypted disk; delete it afterwards).
2. Decrypt the newest export of the vault:

       age -d -i paper-key.txt -o vault.kdbx exports/NAME-ID.kdbx.age

3. Open `vault.kdbx` in KeePassXC with the password `agentpass`. Logins, notes, cards, one-time codes (TOTP)
   are there; fields KeePass has no name for keep their own.
4. Delete `vault.kdbx` and `paper-key.txt` when you are done (and empty the trash).

The export is at most a week old (`--export-days`); what changed since is in the vault file.

## Open the vault file (with agentpass)

With agentpass installed again (see the README, e.g. `cargo install --locked --git https://github.com/traumventures/agentpass agentpass`), the vault
file from `vaults/` is current to the last backup run:

    cp vaults/NAME-ID.agentpass.toml ~/secrets.agentpass.toml
    agentpass --file ~/secrets.agentpass.toml unlock --paper-key

Then enroll a new passkey (`agentpass passkey add`) and a new paper key, and remove the lost ones.

## Access that must not depend on the vault

These logins are needed to reach the backups themselves. If their only copy is in the vault, the way back is
circular. Keep each one in KeePassXC or on paper as well, with its 2FA recovery codes:

- [ ] **Hetzner** (servers): account login, 2FA recovery codes.
- [ ] **Cloudflare** (DNS, R2 with the backup mirror): account login, 2FA recovery codes, an R2 read token.
- [ ] **Domain registrar**: account login, 2FA recovery codes.
- [ ] **GitHub** (the backup repository): account login, 2FA recovery codes, an SSH key or token able to clone.
- [ ] **E-mail** (password resets of all of the above): login, 2FA recovery codes, the recovery phone or address.
- [ ] **The passkeys' own accounts** (iCloud Keychain, Google, 1Password …) if they hold passkeys for the vault.

## Check it once

Run the steps above once with a real export, on a machine without agentpass, before you need them.
