// Cross-client end-to-end: the real desktop app (Tauri, native Rust sync)
// and the real extension (wasm sync) share one account through the Firebase
// emulators.
//
// Prerequisites:
//   - desktop built: apps/desktop → npm run tauri build -- --debug
//   - extension built: apps/extension → npm run build
//   - emulators running: firestore/ → firebase emulators:start --only auth,firestore
//
// The desktop runs with a throwaway PASSAWAY_DATA_DIR and WebView2 profile, so
// the user's real vault is never touched. Its UI is driven through WebView2's
// DevTools protocol.

import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import assert from "node:assert/strict";

const repo = path.resolve(import.meta.dirname, "..", "..", "..");
const desktopExe = path.join(repo, "target", "release", "desktop.exe");
const extensionDir = path.join(repo, "apps", "extension", "dist");
const CDP_PORT = 9333;
const MASTER = "cross client jade ridge 3382";
const EMAIL = `sync-${Date.now()}@example.com`;
const EMULATOR_CONFIG = '{"project_id": "demo-passaway", "api_key": "emulator", "emulator_host": "127.0.0.1"}';

const results = [];
async function step(name, fn) {
  const started = Date.now();
  try {
    await fn();
    results.push(`  ✓ ${name} (${Date.now() - started} ms)`);
  } catch (error) {
    results.push(`  ✗ ${name}: ${error.message.split("\n")[0]}`);
    throw error;
  }
}

async function waitForCdp() {
  for (let i = 0; i < 120; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`);
      if (res.ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("desktop WebView2 DevTools endpoint did not come up");
}

const desktopData = await mkdtemp(path.join(tmpdir(), "passaway-desktop-e2e-"));
const webviewData = await mkdtemp(path.join(tmpdir(), "passaway-webview-e2e-"));
const extensionProfile = await mkdtemp(path.join(tmpdir(), "passaway-ext-e2e-"));

const desktop = spawn(desktopExe, [], {
  env: {
    ...process.env,
    PASSAWAY_DATA_DIR: desktopData,
    WEBVIEW2_USER_DATA_FOLDER: webviewData,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${CDP_PORT}`,
  },
  stdio: "ignore",
});

let desktopBrowser;
let extension;
try {
  await waitForCdp();
  desktopBrowser = await chromium.connectOverCDP(`http://127.0.0.1:${CDP_PORT}`);
  const app = desktopBrowser.contexts()[0].pages().find((p) => !p.url().startsWith("devtools")) ?? desktopBrowser.contexts()[0].pages()[0];
  await app.waitForLoadState();

  await step("desktop: runs against the throwaway data dir (safety check)", async () => {
    await app.waitForFunction(() => /Create your vault|Unlock your vault/.test(document.body.innerText), null, { timeout: 30_000 });
    const text = await app.evaluate(() => document.body.innerText);
    if (!text.includes("Create your vault") || text.includes("Unlock your vault")) {
      desktop.kill();
      throw new Error("desktop did not start with an empty data dir — refusing to touch what may be a real vault");
    }
  });

  await step("desktop: create a local vault", async () => {
    const passwords = app.locator("input[type=password]");
    await passwords.nth(0).fill(MASTER);
    await passwords.nth(1).fill(MASTER);
    await app.getByRole("button", { name: "Create vault" }).click();
    await app.getByText("I've written these words down and stored them safely").click({ timeout: 60_000 });
    await app.getByRole("button", { name: "Continue to my vault" }).click();
    await app.getByText("Select an item, or create a new one.").waitFor();
  });

  await step("desktop: add a login with a 2FA secret, and a note", async () => {
    await app.getByRole("button", { name: "+ New item" }).click();
    await app.getByRole("button", { name: "🔑 Login" }).click();
    await app.getByLabel("Title").fill("Shared bank");
    await app.getByLabel("Username").fill("roman");
    await app.getByLabel(/^Password/).fill("desktop-pass-1");
    await app.getByLabel("Website").fill("https://bank.example");
    await app.getByLabel("2FA secret (optional)").fill("JBSWY3DPEHPK3PXP");
    await app.getByRole("button", { name: "Save" }).click();
    await app.getByRole("heading", { name: "Shared bank" }).waitFor();
    await app.getByText("2FA code").waitFor();
    assert.match(await app.locator(".totp").innerText(), /\d{3} \d{3}/);

    await app.getByRole("button", { name: "+ New item" }).click();
    await app.getByRole("button", { name: "📝 Secure note" }).click();
    await app.getByLabel("Title").fill("Wifi");
    await app.getByRole("textbox", { name: "Note", exact: true }).fill("hunter2-wifi");
    await app.getByRole("button", { name: "Save" }).click();
    await app.getByRole("heading", { name: "Wifi" }).waitFor();
  });

  await step("desktop: set up sync, sign in, vault migrates to the account", async () => {
    await app.getByRole("button", { name: "Settings" }).click();
    await app.getByRole("button", { name: "Sync", exact: true }).click();
    await app.getByRole("button", { name: "Use local emulator (testing)" }).click();
    await app.getByRole("button", { name: "Save sync settings" }).click();
    await app.getByRole("button", { name: "Sign in with Google" }).click();
    await app.getByPlaceholder("test-user@example.com").fill(EMAIL);
    await app.getByRole("button", { name: "Sign in", exact: true }).click();
    await app.getByText("now connected to").waitFor({ timeout: 30_000 });
    await app.locator("input[type=password]").fill(MASTER);
    await app.getByRole("button", { name: "Unlock" }).click();
    await app.getByRole("button", { name: /^Synced/ }).waitFor({ timeout: 60_000 });
  });

  await step("server holds only ciphertext", async () => {
    const res = await fetch("http://127.0.0.1:8085/v1/projects/demo-passaway/databases/(default)/documents:runQuery", {
      method: "POST",
      headers: { Authorization: "Bearer owner", "Content-Type": "application/json" },
      body: JSON.stringify({ structuredQuery: { from: [{ collectionId: "items", allDescendants: true }] } }),
    });
    const dump = await res.text();
    assert.ok(dump.includes("ciphertext"), "items were uploaded");
    for (const secret of ["Shared bank", "desktop-pass-1", "hunter2-wifi", "JBSWY3DPEHPK3PXP", "roman"]) {
      assert.ok(!dump.includes(secret), `plaintext "${secret}" found on the server`);
    }
  });

  extension = await chromium.launchPersistentContext(extensionProfile, {
    channel: "chromium",
    headless: !process.env.PASSAWAY_E2E_HEADFUL,
    args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`],
  });
  let [worker] = extension.serviceWorkers();
  worker ??= await extension.waitForEvent("serviceworker");
  const popup = await extension.newPage();
  const popupUrl = `chrome-extension://${new URL(worker.url()).host}/popup.html`;

  await step("extension: set up sync, sign in, join the account vault", async () => {
    await popup.goto(popupUrl);
    await popup.getByText("Set up sync", { exact: true }).click();
    await popup.getByRole("button", { name: "Use local emulator (testing)" }).click();
    await popup.getByRole("button", { name: "Save sync settings" }).click();
    await popup.getByPlaceholder("Test email (emulator)").fill(EMAIL);
    await popup.getByRole("button", { name: "Sign in (emulator)" }).click();
    await popup.getByPlaceholder("Account vault's master password").fill(MASTER, { timeout: 30_000 });
    await popup.getByRole("button", { name: "Unlock account vault" }).click();
    await popup.getByRole("button", { name: /Shared bank/ }).waitFor({ timeout: 60_000 });
    await popup.getByRole("button", { name: /Wifi/ }).waitFor();
  });

  await step("extension: shows the desktop's TOTP code for the same secret", async () => {
    await popup.getByRole("button", { name: /Shared bank/ }).click();
    await popup.getByText("2FA code").waitFor();
    await popup.waitForFunction(() => /\d{6}/.test(document.body.innerText));
  });

  await step("extension → desktop: a login added in the browser appears on the desktop", async () => {
    await popup.goto(popupUrl);
    await popup.getByRole("button", { name: "+ Add login" }).click();
    await popup.getByPlaceholder("Title").fill("From the browser");
    await popup.getByPlaceholder("Username or email").fill("ext-user");
    await popup.getByPlaceholder("Password").fill("browser-pass-2");
    await popup.getByRole("button", { name: "Save" }).click();
    await popup.getByRole("heading", { name: "From the browser" }).waitFor();
    await worker.evaluate(() => new Promise((r) => setTimeout(r, 4500)));

    await app.getByRole("button", { name: "Settings" }).click();
    await app.getByRole("button", { name: "Sync", exact: true }).click();
    await app.getByRole("button", { name: "Sync now" }).click();
    await app.keyboard.press("Escape");
    await app.getByText("From the browser").waitFor({ timeout: 30_000 });
  });

  await step("desktop → extension: an edit on the desktop reaches the browser", async () => {
    await app.getByText("Shared bank").first().click();
    await app.getByRole("button", { name: "Edit" }).click();
    await app.getByLabel(/^Password/).fill("desktop-pass-EDITED");
    await app.getByRole("button", { name: "Save" }).click();
    await app.getByRole("heading", { name: "Shared bank" }).waitFor();
    // Desktop syncs ~2 s after a change.
    await app.waitForTimeout(6000);

    await popup.goto(popupUrl);
    await popup.getByRole("button", { name: "⚙" }).click();
    await popup.getByRole("button", { name: "Sync now" }).click();
    await popup.getByRole("button", { name: /Shared bank/ }).first().click();
    await popup.getByRole("button", { name: "Show" }).click();
    await popup.getByText("desktop-pass-EDITED").waitFor({ timeout: 15_000 });
  });

  console.log(`\nCross-client sync E2E passed:\n${results.join("\n")}`);
} catch (error) {
  console.log(`\nCross-client sync E2E FAILED:\n${results.join("\n")}\n`);
  console.error(error);
  process.exitCode = 1;
} finally {
  await extension?.close().catch(() => undefined);
  await desktopBrowser?.close().catch(() => undefined);
  desktop.kill();
  await new Promise((r) => setTimeout(r, 1500));
  for (const dir of [desktopData, webviewData, extensionProfile]) await rm(dir, { recursive: true, force: true }).catch(() => undefined);
}
