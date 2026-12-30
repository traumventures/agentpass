import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sandbox, virtualAuthenticator } from "./helpers.js";

const EXIT_LOCKED = 3;
const EXIT_NOT_FOUND = 4;
const EXIT_TIMEOUT = 5;

async function setupVault(page, ap, label = "Virtual key") {
  const setup = ap.start(["setup", "--name", "e2e", "--wait"]);
  await page.goto(await setup.url);
  await expect(page.getByRole("heading", { name: "Create your vault" })).toBeVisible();
  // The token is removed from the address bar right away.
  expect(page.url()).not.toContain("#");
  await page.getByLabel("Label").fill(label);
  await page.getByRole("button", { name: "Create vault with security key" }).click();
  await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
  const res = await setup.done;
  expect(res.code, res.stderr).toBe(0);
}

/** The agent requests a secret; the user fills it in on the request page. */
async function provideVia(page, ap, args, fill) {
  const req = ap.start(["request", ...args, "--wait", "--timeout", "60s"]);
  await page.goto(await req.url);
  await expect(page.getByRole("heading", { name: "Secret requested" })).toBeVisible();
  await fill(page);
  await page.getByRole("button", { name: "Save secret" }).click();
  await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
  return req.done;
}

/** Confirms a passkey-gated action on its /confirm page. */
async function confirmVia(page, url) {
  await page.goto(url);
  await expect(page.getByRole("heading", { name: "Confirm" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
}

async function unlockVia(page, ap, args, choose) {
  const unlock = await ap.run(["unlock", ...args]);
  expect(unlock.code, unlock.stderr).toBe(0);
  const url = unlock.stdout.trim();
  expect(url).toMatch(/^http:\/\/localhost:\d+\/unlock#/);
  await page.goto(url);
  await expect(page.getByRole("heading", { name: "Unlock vault" })).toBeVisible();
  if (choose) await choose(page);
  await page.getByRole("button", { name: "Unlock with passkey" }).click();
  await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
}

test("setup, set, unlock with a chosen duration, get, run, lock", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);

    const toml = readFileSync(ap.vault, "utf8");
    expect(toml).toContain('label = "Virtual key"');
    expect(toml).toContain('name = "e2e"');

    // The agent suggests a name; the user moves it into a folder.
    let r = await provideVia(page, ap, ["GITHUB_TOKEN", "-d", "CI token", "--reason", "push the release"], async (p) => {
      await expect(p.getByText("push the release")).toBeVisible();
      await expect(p.getByLabel("Name", { exact: true })).toHaveValue("GITHUB_TOKEN");
      await expect(p.getByLabel("Description")).toHaveValue("CI token");
      await p.getByLabel("Folder", { exact: true }).fill("ci");
      await expect(p.locator(".tree-line.selected")).toContainText("GITHUB_TOKEN");
      await p.getByLabel("Value").fill("ghp_e2e_secret");
    });
    expect(r.code, r.stderr).toBe(0);
    expect(r.stdout.trim().split("\n").pop()).toBe("ci/GITHUB_TOKEN");
    const stored = readFileSync(ap.vault, "utf8");
    expect(stored).toContain('description = "CI token"');
    expect(stored).not.toContain("ghp_e2e_secret");

    r = await ap.run(["list"]);
    expect(r.stdout).toMatch(/ci\/GITHUB_TOKEN\s+CI token/);

    // Locked: get fails with exit code 3, wait times out with 5.
    r = await ap.run(["get", "ci/GITHUB_TOKEN"]);
    expect(r.code).toBe(EXIT_LOCKED);
    r = await ap.run(["wait", "--timeout", "1s"]);
    expect(r.code).toBe(EXIT_TIMEOUT);
    r = await ap.run(["status"]);
    expect(r.code).toBe(EXIT_LOCKED);
    expect(r.stdout).toContain("locked");

    // The agent requests an unlock and blocks; the user picks 15 minutes.
    const waiter = ap.start(["wait", "--timeout", "60s"]);
    // 24 hours is always preselected; an agent's suggestion is ignored.
    await unlockVia(page, ap, ["--suggest", "2h"], async (p) => {
      await expect(p.getByRole("radio", { checked: true })).toHaveAccessibleName(/(^|\s)24 h$/);
      await expect(p.getByText("Until locked")).toHaveCount(0);
      await p.getByText("15 min").click();
    });
    r = await waiter.done;
    expect(r.code, r.stderr).toBe(0);

    r = await ap.run(["status", "--json"]);
    expect(r.code).toBe(0);
    const status = JSON.parse(r.stdout);
    expect(status.unlocked).toBe(true);
    expect(status.expires_in_secs).toBeGreaterThan(14 * 60);
    expect(status.expires_in_secs).toBeLessThanOrEqual(15 * 60);

    r = await ap.run(["get", "ci/GITHUB_TOKEN"]);
    expect(r.code, r.stderr).toBe(0);
    expect(r.stdout).toBe("ghp_e2e_secret");
    r = await ap.run(["get", "NOPE"]);
    expect(r.code).toBe(EXIT_NOT_FOUND);

    r = await ap.run(["run", "-e", "GH=ci/GITHUB_TOKEN", "--", "sh", "-c", 'printf "%s" "$GH"']);
    expect(r.code, r.stderr).toBe(0);
    expect(r.stdout).toBe("ghp_e2e_secret");
    r = await ap.run(["run", "-e", "ci/GITHUB_TOKEN", "--", "sh", "-c", "exit 7"]);
    expect(r.code).toBe(7);

    // Already unlocked: no new link.
    r = await ap.run(["unlock"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toBe("");

    r = await ap.run(["lock"]);
    expect(r.code).toBe(0);
    r = await ap.run(["get", "ci/GITHUB_TOKEN"]);
    expect(r.code).toBe(EXIT_LOCKED);
  } finally {
    await ap.cleanup();
  }
});

test("longest unlock, backup passkey enrollment and removal", async ({ page }) => {
  const ap = await sandbox();
  try {
    const first = await virtualAuthenticator(page);
    await setupVault(page, ap, "Primary");
    await provideVia(page, ap, ["API_KEY"], (p) => p.getByLabel("Value").fill("k-123"));

    let r = await ap.run(["unlock", "--suggest", "forever"]);
    expect(r.code).toBe(2);
    await unlockVia(page, ap, [], async (p) => {
      await p.getByText("72 h").click();
    });
    r = await ap.run(["status", "--json"]);
    expect(JSON.parse(r.stdout).expires_in_secs).toBeGreaterThan(71 * 3600);

    // Enroll a backup on a second authenticator; an enrolled passkey
    // confirms it first.
    const add = ap.start(["passkey", "add", "--label", "Backup", "--wait"]);
    await confirmVia(page, await add.url);
    await first.remove();
    const backup = await virtualAuthenticator(page);
    await page.goto(await add.urlAt(1));
    await expect(page.getByRole("heading", { name: "Add a passkey" })).toBeVisible();
    await page.getByText("Passkey", { exact: true }).click();
    await page.getByRole("button", { name: "Add passkey" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    r = await add.done;
    expect(r.code, r.stderr).toBe(0);
    r = await ap.run(["passkey", "list"]);
    expect(r.stdout).toContain("Primary");
    expect(r.stdout).toContain("Backup");

    // Only the backup authenticator is present now; it unlocks the vault.
    // `--all` drops the held identity too, which would otherwise reopen the
    // vault without a passkey.
    await ap.run(["lock", "--all"]);
    await unlockVia(page, ap, []);
    r = await ap.run(["get", "API_KEY"]);
    expect(r.stdout).toBe("k-123");
    expect((await backup.credentials()).length).toBe(1);

    const remove = ap.start(["passkey", "remove", "Primary"]);
    await confirmVia(page, await remove.url);
    r = await remove.done;
    expect(r.code, r.stderr).toBe(0);
    r = await ap.run(["passkey", "remove", "Backup"]);
    expect(r.code).not.toBe(0);
    expect(r.stderr).toContain("only passkey");

    r = await ap.run(["lock", "--all"]);
    expect(r.code).toBe(0);
    r = await ap.run(["status", "--all"]);
    expect(r.code).toBe(EXIT_LOCKED);
  } finally {
    await ap.cleanup();
  }
});

test("passkeys without PRF are refused", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page, { prf: false });
    const setup = ap.start(["setup", "--wait", "--timeout", "20s"]);
    await page.goto(await setup.url);
    await page.getByRole("button", { name: "Create vault with security key" }).click();
    await expect(page.getByRole("alert")).toContainText("does not support the PRF extension");
    setup.child.kill("SIGINT");
  } finally {
    await ap.cleanup();
  }
});

test("web server rejects foreign origins, hosts and missing tokens", async ({ page, request }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    const unlock = await ap.run(["unlock"]);
    const url = new URL(unlock.stdout.trim());
    const token = url.hash.slice(1);
    const base = `http://localhost:${ap.port}`;
    const body = { kind: "unlocked", credential_id: "AA", prf_output: "AA", duration_secs: 900 };

    let r = await request.post(`${base}/api/flow/complete`, {
      headers: { "x-agentpass-token": token, origin: "http://evil.example" },
      data: body,
    });
    expect(r.status()).toBe(403);
    r = await request.get(`http://127.0.0.1:${ap.port}/api/flow`, {
      headers: { "x-agentpass-token": token, host: `evil.example:${ap.port}` },
    });
    expect(r.status()).toBe(421);
    r = await request.get(`${base}/api/flow`);
    expect(r.status()).toBe(400);
    r = await request.get(`${base}/api/flow`, { headers: { "x-agentpass-token": "bogus" } });
    expect(r.status()).toBe(404);

    // Adding an item needs no token, but only agentpass's own page may ask for it.
    const item = {
      path: ap.vault,
      ops: [{ op: "field", key: "PLANTED", field: "value", value: "x" }],
    };
    for (const headers of [{ origin: "http://evil.example" }, {}]) {
      r = await request.post(`${base}/api/vaults/create`, { headers, data: item });
      expect(r.status()).toBe(403);
    }
    expect(readFileSync(ap.vault, "utf8")).not.toContain("PLANTED");

    const page200 = await request.get(`${base}/unlock`);
    expect(page200.status()).toBe(200);
    const csp = page200.headers()["content-security-policy"];
    expect(csp).toContain("default-src 'none'");
    expect(csp).toMatch(/script-src 'self' 'wasm-unsafe-eval' 'sha256-/);
    expect(page200.headers()["x-frame-options"]).toBe("DENY");

    // A link without its token explains itself.
    await page.goto(`${base}/unlock`);
    await expect(page.getByText("needs the full link")).toBeVisible();
  } finally {
    await ap.cleanup();
  }
});

test("secrets editor: passkey, add, rename folder, delete, save", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    await provideVia(page, ap, ["prod/DB_PASSWORD"], (p) => p.getByLabel("Value").fill("db-1"));
    await provideVia(page, ap, ["OLD_TOKEN"], (p) => p.getByLabel("Value").fill("old"));

    const edit = ap.start(["edit", "--wait", "--timeout", "60s"]);
    await page.goto(await edit.url);
    await page.getByRole("button", { name: "Open editor with passkey" }).click();
    await expect(page.getByRole("button", { name: "+ secret" })).toBeVisible();

    // Add a secret in a new folder.
    await page.getByRole("button", { name: "+ secret" }).click();
    await page.getByLabel("Folder", { exact: true }).fill("testing");
    await page.getByLabel("Name", { exact: true }).fill("DB_PASSWORD");
    await page.getByLabel("Value").fill("db-test");
    await page.getByRole("button", { name: "Add", exact: true }).click();
    // Rename folder prod -> production.
    await page.locator(".tree-line.folder", { hasText: "prod/" }).click();
    await page.getByLabel("Rename / move to").fill("production");
    await page.getByRole("button", { name: "Rename", exact: true }).click();
    // Delete a secret.
    await page.locator(".tree-line", { hasText: "OLD_TOKEN" }).click();
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    await expect(page.getByText("3 unsaved changes")).toBeVisible();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("Saved 3 changes")).toBeVisible();
    await page.getByRole("button", { name: /Done: close editor/ }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    let r = await edit.done;
    expect(r.code, r.stderr).toBe(0);

    r = await ap.run(["list", "--json"]);
    expect(JSON.parse(r.stdout).map((s) => s.key)).toEqual(["production/DB_PASSWORD", "testing/DB_PASSWORD"]);
    // Editing did not unlock the vault for agents.
    r = await ap.run(["get", "production/DB_PASSWORD"]);
    expect(r.code).toBe(EXIT_LOCKED);
    await unlockVia(page, ap, []);
    r = await ap.run(["get", "production/DB_PASSWORD"]);
    expect(r.stdout).toBe("db-1");
    r = await ap.run(["get", "testing/DB_PASSWORD"]);
    expect(r.stdout).toBe("db-test");
  } finally {
    await ap.cleanup();
  }
});

test("several links stay valid, also after going back in the same tab", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);

    // Two requests and two unlocks open at the same time, all in one tab.
    const first = ap.start(["request", "FIRST", "--wait", "--timeout", "60s"]);
    const second = ap.start(["request", "SECOND", "--wait", "--timeout", "60s"]);
    await page.goto(await first.url);
    await expect(page.getByLabel("Name", { exact: true })).toHaveValue("FIRST");
    await page.goto(await second.url);
    await expect(page.getByLabel("Name", { exact: true })).toHaveValue("SECOND");

    // Back to the first link: still valid and still the first request.
    await page.goBack();
    await expect(page.getByLabel("Name", { exact: true })).toHaveValue("FIRST");
    await page.getByLabel("Value").fill("one");
    await page.getByRole("button", { name: "Save secret" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    let r = await first.done;
    expect(r.code, r.stderr).toBe(0);

    await page.goForward();
    await expect(page.getByLabel("Name", { exact: true })).toHaveValue("SECOND");
    await page.getByLabel("Value").fill("two");
    await page.getByRole("button", { name: "Save secret" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    r = await second.done;
    expect(r.code, r.stderr).toBe(0);

    // Unlocking through the older of two links answers both.
    const u1 = await ap.run(["unlock"]);
    const u2 = await ap.run(["unlock"]);
    const id2 = u2.stderr.match(/flow: (\S+)/)[1];
    await page.goto(u1.stdout.trim());
    await page.getByRole("button", { name: "Unlock with passkey" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    r = await ap.run(["wait", id2, "--timeout", "5s"]);
    expect(r.code, r.stderr).toBe(0);
    r = await ap.run(["get", "SECOND"]);
    expect(r.stdout).toBe("two");
  } finally {
    await ap.cleanup();
  }
});

/** An input of the vault form by the label text above it. */
function vaultField(page, name) {
  return page
    .locator("label.field")
    .filter({ has: page.locator("> span", { hasText: new RegExp(`^${name}$`) }) })
    .locator("input, textarea");
}

test("vault page: open with passkey, add items, show and copy, confirm a closed one", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: `http://localhost:${ap.port}`,
    });

    // Without a link, the page offers the vaults this daemon knows.
    await page.goto(`http://localhost:${ap.port}/vault`);
    await page.getByRole("button", { name: /e2e/ }).click();
    await page.getByRole("button", { name: "Open with passkey" }).click();

    // A login with a generated-length password typed by hand.
    await page.getByRole("button", { name: "New" }).click();
    await vaultField(page, "Name").fill("web/github");
    await vaultField(page, "URL").fill("https://github.com");
    await vaultField(page, "Username").fill("octo");
    await vaultField(page, "Password").fill("hunter2-pass");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "web/github" })).toBeVisible();
    await expect(page.locator(".vf", { hasText: "octo" })).toBeVisible();

    const password = page.locator(".vf").filter({ hasText: /^Password/ });
    await expect(password).toContainText("••••");
    await password.getByRole("button", { name: "Show" }).click();
    await expect(password).toContainText("hunter2-pass");
    await password.getByRole("button", { name: "Hide" }).click();
    await expect(password).not.toContainText("hunter2-pass");
    await password.getByRole("button", { name: "Copy" }).click();
    await expect(page.getByText("Password copied.")).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("hunter2-pass");

    // The generator fills the field; the value is never in the file.
    await page.getByRole("button", { name: "Edit" }).click();
    await page
      .locator("label.field")
      .filter({ has: page.locator("> span", { hasText: /^Password$/ }) })
      .getByRole("button", { name: "Generate" })
      .click();
    const generated = await vaultField(page, "Password").inputValue();
    expect(generated).toHaveLength(24);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "web/github" })).toBeVisible();
    expect(readFileSync(ap.vault, "utf8")).not.toContain(generated);

    // Cards are closed to agents: reading one needs a person on /confirm.
    await page.getByRole("button", { name: "New" }).click();
    await page.getByRole("button", { name: "Card", exact: true }).click();
    await vaultField(page, "Name").fill("bank/visa");
    await vaultField(page, "Card number").fill("4111111111111111");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "bank/visa" })).toBeVisible();
    await expect(page.getByText("Agents cannot read this item")).toBeVisible();

    await unlockVia(page, ap, []);
    const denied = await ap.run(["get", "bank/visa", "--field", "number"]);
    expect(denied.code).not.toBe(0);
    const get = ap.start(["get", "bank/visa", "--field", "number", "--reveal"]);
    await page.goto(await get.url);
    await expect(page.getByRole("heading", { name: "Confirm" })).toBeVisible();
    await expect(page.getByText("Show bank/visa from vault e2e")).toBeVisible();
    await page.getByRole("button", { name: "Confirm with passkey" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    const res = await get.done;
    expect(res.code, res.stderr).toBe(0);
    expect(res.stdout.trim()).toBe("4111111111111111");
  } finally {
    await ap.cleanup();
  }
});

test("vault page: a reload and going back lead into the open vault", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    const origin = `http://localhost:${ap.port}`;
    const locked = page.getByRole("button", { name: "Open with passkey" });
    const add = page.getByRole("button", { name: "New" });

    await page.goto(`${origin}/vault`);
    await page.getByRole("button", { name: /e2e/ }).click();
    await locked.click();
    await expect(add).toBeVisible();

    await page.reload();
    await expect(add).toBeVisible();
    await expect(locked).toHaveCount(0);

    await page.goto("about:blank");
    await page.goBack();
    await expect(add).toBeVisible();
    await expect(locked).toHaveCount(0);

    // It is the open session, not just its picture: saving works.
    await add.click();
    await vaultField(page, "Name").fill("web/again");
    await vaultField(page, "Password").fill("again-pass");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "web/again" })).toBeVisible();
  } finally {
    await ap.cleanup();
  }
});

test("vault popup: items for the current site first, show and copy behind the passkey", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    const origin = `http://localhost:${ap.port}`;
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin });

    await page.goto(`${origin}/vault`);
    await page.getByRole("button", { name: /e2e/ }).click();
    await page.getByRole("button", { name: "Open with passkey" }).click();
    for (const [name, url, user, pass] of [
      ["mail/fastmail", "https://www.fastmail.com", "leo@example.org", "mail-pass-1"],
      ["web/github", "https://github.com", "octo", "hunter2-pass"],
      ["web/hetzner", "https://accounts.hetzner.com", "ops", "hetzner-pass"],
    ]) {
      await page.getByRole("button", { name: "New" }).click();
      await vaultField(page, "Name").fill(name);
      await vaultField(page, "URL").fill(url);
      await vaultField(page, "Username").fill(user);
      await vaultField(page, "Password").fill(pass);
      await page.getByRole("button", { name: "Save" }).click();
      await expect(page.getByRole("heading", { name })).toBeVisible();
    }

    await page.setViewportSize({ width: 640, height: 460 });
    await page.emulateMedia({ colorScheme: "light" });
    const site = encodeURIComponent("https://github.com/login");
    await page.goto(`${origin}/vault?popup&site=${site}`);
    await page.getByRole("button", { name: /e2e/ }).click();
    await page.getByRole("button", { name: "Open with passkey" }).click();

    // The site's login is first and chosen; editing stays on the full page.
    await expect(page.locator(".vault-group").first()).toContainText("github.com");
    await expect(page.locator(".vault-row").first()).toContainText("web/github");
    await expect(page.getByRole("heading", { name: "web/github" })).toBeVisible();
    await expect(page.getByRole("button", { name: "New" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Edit" })).toHaveCount(0);
    expect(page.url()).toContain("popup");

    const password = page.locator(".vf").filter({ hasText: /^Password/ });
    await expect(password).toContainText("••••");
    await password.getByRole("button", { name: "Show" }).click();
    await expect(password).toContainText("hunter2-pass");
    if (process.env.POPUP_SHOT) await page.screenshot({ path: process.env.POPUP_SHOT });
    await password.getByRole("button", { name: "Copy" }).click();
    await expect(page.getByText("Password copied.")).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("hunter2-pass");

    // The × button leaves the popup like Esc does (Werk Desktop hides its layer on about:blank).
    await page.getByRole("button", { name: "Close" }).click();
    await expect(page).toHaveURL("about:blank");
  } finally {
    await ap.cleanup();
  }
});

test("vault popup save offer: a new login is saved without a passkey, password typed in the popup", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    const origin = `http://localhost:${ap.port}`;

    // An item named like the site exists: the offer picks a free name instead of changing it.
    await page.goto(`${origin}/vault`);
    await page.getByRole("button", { name: /e2e/ }).click();
    await page.getByRole("button", { name: "Open with passkey" }).click();
    await page.getByRole("button", { name: "New" }).click();
    await page.getByRole("button", { name: "Note", exact: true }).click();
    await vaultField(page, "Name").fill("github.com");
    await vaultField(page, "Note").fill("recovery codes");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "github.com" })).toBeVisible();

    const site = encodeURIComponent("https://www.github.com/session?return_to=x");
    await page.goto(`${origin}/vault?popup&save&site=${site}&user=octo%40example.org`);
    // No passkey and no step before the form. One vault: it is named, no dropdown.
    await expect(page.getByRole("heading", { name: "Save login" })).toBeVisible();
    await expect(page.getByRole("button", { name: /passkey/ })).toHaveCount(0);
    await expect(page.locator("select")).toHaveCount(0);
    await expect(vaultField(page, "Name")).toHaveValue("github.com-2");
    await expect(vaultField(page, "URL")).toHaveValue("https://www.github.com");
    await expect(vaultField(page, "Username")).toHaveValue("octo@example.org");
    await expect(vaultField(page, "Password")).toBeFocused();

    // A taken name is refused rather than overwriting that item.
    await vaultField(page, "Name").fill("github.com");
    await vaultField(page, "Password").fill("typed-in-popup");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("An item named github.com exists already.")).toBeVisible();

    await vaultField(page, "Name").fill("web/github");
    if (process.env.SAVE_SHOT) {
      await vaultField(page, "Password").fill("typed-in-popup");
      await page.setViewportSize({ width: 640, height: 460 });
      await page.emulateMedia({ colorScheme: "light" });
      await page.locator(".save-page").evaluate((e) => e.scrollTo(0, 0));
      await page.screenshot({ path: process.env.SAVE_SHOT });
    }
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "Saved" })).toBeVisible();
    await expect(page.getByRole("status")).toContainText("Saved web/github to e2e");
    expect(readFileSync(ap.vault, "utf8")).not.toContain("typed-in-popup");
    expect((await ap.run(["status"])).code, "the vault stays locked").toBe(EXIT_LOCKED);

    // Offered again for the same user: where it is saved, not a second copy.
    // A fresh popup (as Werk Desktop opens it), not a reload of this one.
    await page.goto("about:blank");
    await page.goto(`${origin}/vault?popup&save&site=${site}&user=octo%40example.org`);
    await expect(page.getByRole("heading", { name: "This login is saved already" })).toBeVisible();
    await expect(page.locator(".save-page")).toContainText("web/github");

    // Looking at it is what takes the passkey.
    await page.getByRole("button", { name: "Show it" }).click();
    await page.getByRole("button", { name: "Open with passkey" }).click();
    await expect(page.getByRole("heading", { name: "web/github" })).toBeVisible();
    await expect(page.locator(".vf", { hasText: "octo@example.org" })).toBeVisible();
    const password = page.locator(".vf").filter({ hasText: /^Password/ });
    await password.getByRole("button", { name: "Show" }).click();
    await expect(password).toContainText("typed-in-popup");

    // The way back is the list, not the offer again.
    await page.getByTitle("All sources").click();
    await expect(page.getByPlaceholder("Search every source")).toBeVisible();
    await expect(page.locator(".vault-group").first()).toContainText("github.com");
  } finally {
    await ap.cleanup();
  }
});

test("vault popup save offer: a dropdown of every vault, the one with the site preselected", async ({ page }) => {
  const ap = await sandbox();
  try {
    await virtualAuthenticator(page);
    await setupVault(page, ap);
    const second = join(ap.dir, "company.agentpass.toml");
    const setup = ap.start(["--file", second, "setup", "--name", "Company", "--wait"]);
    await page.goto(await setup.url);
    await page.getByLabel("Label").fill("Second key");
    await page.getByRole("button", { name: "Create vault with security key" }).click();
    await expect(page.getByRole("heading", { name: "All set" })).toBeVisible();
    expect((await setup.done).code).toBe(0);
    const origin = `http://localhost:${ap.port}`;

    // The company vault has a login for the shop: the offer preselects it.
    await page.goto(`${origin}/vault`);
    await page.getByRole("button", { name: /Company/ }).first().click();
    await page.getByRole("button", { name: "Open with passkey" }).click();
    await page.getByRole("button", { name: "New" }).click();
    await vaultField(page, "Name").fill("web/shop");
    await vaultField(page, "URL").fill("https://shop.example.org");
    await vaultField(page, "Username").fill("boss");
    await vaultField(page, "Password").fill("company-secret");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "web/shop" })).toBeVisible();

    const site = encodeURIComponent("https://shop.example.org/login");
    await page.goto("about:blank");
    await page.goto(`${origin}/vault?popup&save&site=${site}&user=octo%40example.org`);
    const select = page.getByLabel("Vault to save into");
    await expect(select.locator("option")).toHaveCount(2);
    await expect(select.locator("option:checked")).toContainText("1 items");
    await expect(page.getByText("Has other logins for this site.")).toBeVisible();
    const chosen = (await select.locator("option:checked").textContent()).split(" · ")[0];

    // Another vault can be picked, and the login lands there.
    const other = select.locator("option:not(:checked)");
    const otherName = (await other.textContent()).split(" · ")[0];
    expect(otherName).not.toBe(chosen);
    await select.selectOption({ index: (await other.evaluate((o) => o.index)) });
    await expect(page.getByText("Has other logins for this site.")).toHaveCount(0);
    await vaultField(page, "Password").fill("octo-secret");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "Saved" })).toBeVisible();
    expect(readFileSync(ap.vault, "utf8")).toContain("octo@example.org");
    expect(readFileSync(second, "utf8")).not.toContain("octo@example.org");

    // The vault page adds without a passkey too.
    await page.goto(`${origin}/vault`);
    await page.getByRole("button", { name: "New" }).click();
    await page.getByRole("button", { name: "Note", exact: true }).click();
    await vaultField(page, "Name").fill("wifi");
    await vaultField(page, "Note").fill("guest network");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name: "Saved" })).toBeVisible();
    await page.getByRole("button", { name: "Show all items" }).click();
    await expect(page.locator(".vault-side .vault-row", { hasText: "wifi" })).toBeVisible();

    // The last choice is remembered for a site no vault has.
    await page.goto("about:blank");
    const unknown = encodeURIComponent("https://nowhere.example.net/");
    await page.goto(`${origin}/vault?popup&save&site=${unknown}`);
    await expect(page.getByLabel("Vault to save into").locator("option:checked")).toContainText(otherName);
    await expect(page.getByText("Where you saved last.")).toBeVisible();
  } finally {
    await ap.cleanup();
  }
});
