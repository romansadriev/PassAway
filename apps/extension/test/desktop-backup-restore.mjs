// Backup and restore, end to end, on throwaway vaults with made-up data:
//   1. create vault A, add a login and a note
//   2. Settings -> Import & backup -> Export encrypted backup
//   3. check the backup file holds no plaintext
//   4. create vault B with a different master password, restore the backup
//   5. check every item, password included, came back
//
//   node test/desktop-backup-restore.mjs
//
// The real vault (%APPDATA%\com.passaway.desktop) is never touched: each app
// runs with its own PASSAWAY_DATA_DIR and the test aborts if that dir already
// holds a vault. The file dialogs are native (PassAway opens them from Rust),
// so they are answered with dialog-type.ps1.

import { chromium } from "playwright-core";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import assert from "node:assert/strict";

const repo = path.resolve(import.meta.dirname, "..", "..", "..");
const desktopExe = path.join(repo, "target", "release", "desktop.exe");
const dialogScript = path.join(import.meta.dirname, "dialog-type.ps1");
const backupDir = await mkdtemp(path.join(tmpdir(), "passaway-backup-"));
const backupFile = path.join(backupDir, "passaway-backup.json");
const csvFile = path.join(backupDir, "passaway-passwords.csv");

const PASSWORD_A = "demo lantern harbor 5512";
const PASSWORD_B = "other velvet meadow 9043";
const LOGIN = { title: "Demo mail", username: "demo@example.com", password: "demo-pass-77", url: "https://mail.example" };
const NOTE = { title: "Demo note", text: "demo-note-text-42" };

const results = [];
async function step(name, fn) {
  const started = Date.now();
  try {
    await fn();
    results.push(`  ✓ ${name} (${Date.now() - started} ms)`);
  } catch (error) {
    results.push(`  ✗ ${name}: ${error.message}`);
    throw error;
  }
}

/** Fills the native Save/Open dialog of `pid` with `filePath` and presses Enter. */
function answerFileDialog(pid, filePath) {
  const run = spawnSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", dialogScript, "-ProcessId", String(pid), "-Text", filePath], {
    encoding: "utf8",
  });
  if (run.status !== 0) throw new Error(`file dialog automation failed: ${run.stderr || run.stdout}`);
}

const running = [];
async function launch(port) {
  const data = await mkdtemp(path.join(tmpdir(), "passaway-backup-data-"));
  const webview = await mkdtemp(path.join(tmpdir(), "passaway-backup-wv-"));
  const child = spawn(desktopExe, [], {
    env: { ...process.env, PASSAWAY_DATA_DIR: data, WEBVIEW2_USER_DATA_FOLDER: webview, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}` },
    stdio: "ignore",
  });
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/json/version`)).ok) break;
    } catch {
      /* starting */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const page = browser.contexts()[0].pages().find((p) => !p.url().startsWith("devtools")) ?? browser.contexts()[0].pages()[0];
  await page.waitForLoadState();
  const app = {
    page,
    pid: child.pid,
    async close() {
      await browser.close().catch(() => undefined);
      child.kill();
      await new Promise((r) => setTimeout(r, 1500));
      await rm(webview, { recursive: true, force: true }).catch(() => undefined);
      await rm(data, { recursive: true, force: true }).catch(() => undefined);
    },
  };
  running.push(app);

  await page.waitForFunction(() => /Create your vault|Unlock your vault/.test(document.body.innerText), null, { timeout: 60_000 });
  const text = await page.evaluate(() => document.body.innerText);
  if (!text.includes("Create your vault") || text.includes("Unlock your vault")) {
    child.kill();
    throw new Error("the app started with an existing vault — refusing to touch what may be a real one");
  }
  return app;
}

async function createVault(page, password) {
  const passwords = page.locator("input[type=password]");
  await passwords.nth(0).fill(password);
  await passwords.nth(1).fill(password);
  await page.getByRole("button", { name: "Create vault" }).click();
  await page.getByText("I've written these words down and stored them safely").click({ timeout: 60_000 });
  await page.getByRole("button", { name: "Continue to my vault" }).click();
  await page.getByText("Select an item, or create a new one.").waitFor();
}

try {
  const a = await launch(9336);

  await step("vault A: create it, add a login and a note", async () => {
    await createVault(a.page, PASSWORD_A);
    await a.page.getByRole("button", { name: "+ New item" }).click();
    await a.page.getByRole("button", { name: "🔑 Login" }).click();
    await a.page.getByLabel("Title").fill(LOGIN.title);
    await a.page.getByLabel("Username").fill(LOGIN.username);
    await a.page.getByLabel(/^Password/).fill(LOGIN.password);
    await a.page.getByLabel("Website").fill(LOGIN.url);
    await a.page.getByRole("button", { name: "Save" }).click();
    await a.page.getByRole("heading", { name: LOGIN.title }).waitFor();

    await a.page.getByRole("button", { name: "+ New item" }).click();
    await a.page.getByRole("button", { name: "📝 Secure note" }).click();
    await a.page.getByLabel("Title").fill(NOTE.title);
    await a.page.getByRole("textbox", { name: "Note", exact: true }).fill(NOTE.text);
    await a.page.getByRole("button", { name: "Save" }).click();
    await a.page.getByRole("heading", { name: NOTE.title }).waitFor();
  });

  await step("vault A: Settings -> Import & backup -> Export encrypted backup", async () => {
    await a.page.getByRole("button", { name: "Settings" }).click();
    await a.page.getByRole("button", { name: "Import & backup" }).click();
    await a.page.getByRole("button", { name: /Export encrypted backup/ }).click();
    answerFileDialog(a.pid, backupFile);
    await a.page.getByText("Encrypted backup saved.").waitFor({ timeout: 60_000 });
  });

  await step("the backup file holds no plaintext", async () => {
    const info = await stat(backupFile);
    assert.ok(info.size > 500, `backup looks too small (${info.size} bytes)`);
    const dump = await readFile(backupFile, "utf8");
    for (const secret of [LOGIN.title, LOGIN.username, LOGIN.password, LOGIN.url, NOTE.title, NOTE.text, PASSWORD_A]) {
      assert.ok(!dump.includes(secret), `plaintext "${secret}" found in the backup file`);
    }
    assert.ok(dump.includes("passaway-encrypted-export"), "backup is a PassAway export");
  });

  await step("vault A: a wrong master password exports no CSV", async () => {
    await a.page.getByPlaceholder("Master password", { exact: true }).fill("definitely not the password");
    await a.page.getByRole("button", { name: /Export passwords as CSV/ }).click();
    await a.page.getByText(/wrong master password/i).waitFor({ timeout: 30_000 });
  });

  await step("vault A: the CSV export is readable, for another password manager", async () => {
    await a.page.getByPlaceholder("Master password", { exact: true }).fill(PASSWORD_A);
    await a.page.getByRole("button", { name: /Export passwords as CSV/ }).click();
    answerFileDialog(a.pid, csvFile);
    await a.page.getByText(/CSV saved/).waitFor({ timeout: 60_000 });
    const csv = await readFile(csvFile, "utf8");
    assert.match(csv, /^folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp/);
    for (const value of [LOGIN.title, LOGIN.username, LOGIN.password, LOGIN.url, NOTE.title, NOTE.text]) {
      assert.ok(csv.includes(value), `CSV is missing ${value}`);
    }
  });

  await a.close();

  const b = await launch(9337);

  await step("vault B: a brand-new vault with a different master password", async () => {
    await createVault(b.page, PASSWORD_B);
  });

  await step("vault B: the wrong password does not open the backup", async () => {
    await b.page.getByRole("button", { name: "Settings" }).click();
    await b.page.getByRole("button", { name: "Import & backup" }).click();
    await b.page.getByPlaceholder("Master password of the backup").fill("definitely not the password");
    await b.page.getByRole("button", { name: /Choose backup/ }).click();
    answerFileDialog(b.pid, backupFile);
    await b.page.getByText(/wrong master password/i).waitFor({ timeout: 60_000 });
  });

  await step("vault B: restoring with the right password brings both items back", async () => {
    await b.page.getByPlaceholder("Master password of the backup").fill(PASSWORD_A);
    await b.page.getByRole("button", { name: /Choose backup/ }).click();
    answerFileDialog(b.pid, backupFile);
    await b.page.getByText(/Imported 2 item\(s\)/).waitFor({ timeout: 60_000 });
    await b.page.getByRole("button", { name: "Close" }).click();
    await b.page.getByText(LOGIN.title).first().click({ timeout: 30_000 });
    await b.page.getByRole("button", { name: "Show" }).click();
    await b.page.getByText(LOGIN.password).waitFor({ timeout: 15_000 });
    await b.page.getByText(NOTE.title).first().click();
    await b.page.getByText(NOTE.text).waitFor({ timeout: 15_000 });
  });

  console.log(`\nBackup & restore passed:\n${results.join("\n")}\n\nThe backup file is kept for inspection: ${backupFile}`);
} catch (error) {
  console.log(`\nBackup & restore FAILED:\n${results.join("\n")}\n`);
  console.error(error);
  process.exitCode = 1;
} finally {
  for (const app of running) await app.close().catch(() => undefined);
}
