// Cross-platform check: the extension joins an account vault created on
// another client (e.g. the Android app) through the Firebase emulators and
// must see an expected item with a working TOTP code.
//
//   node test/join-account.mjs <emulator-test-email> <master password> <expected item title>
//
// Prerequisites: extension built (npm run build), emulators running.

import { chromium } from "playwright-core";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const [email, password, expectedTitle] = process.argv.slice(2);
if (!email || !password || !expectedTitle) {
  console.error("usage: node test/join-account.mjs <email> <master password> <expected item title>");
  process.exit(2);
}

const extensionDir = path.resolve(import.meta.dirname, "..", "dist");
const profile = await mkdtemp(path.join(tmpdir(), "passaway-join-"));
const results = [];
let context;
try {
  context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: !process.env.PASSAWAY_E2E_HEADFUL,
    args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`],
  });
  let [worker] = context.serviceWorkers();
  worker ??= await context.waitForEvent("serviceworker");
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${new URL(worker.url()).host}/popup.html`);

  await popup.getByText("Set up sync", { exact: true }).click();
  await popup.getByRole("button", { name: "Use local emulator (testing)" }).click();
  await popup.getByRole("button", { name: "Save sync settings" }).click();
  await popup.getByPlaceholder("Test email (emulator)").fill(email);
  await popup.getByRole("button", { name: "Sign in (emulator)" }).click();
  await popup.getByPlaceholder("Account vault's master password").fill(password, { timeout: 30_000 });
  await popup.getByRole("button", { name: "Unlock account vault" }).click();
  results.push("  ✓ extension signed in and unlocked the account vault");

  await popup.getByRole("button", { name: new RegExp(expectedTitle) }).first().waitFor({ timeout: 60_000 });
  results.push(`  ✓ "${expectedTitle}" synced into the extension`);

  await popup.getByRole("button", { name: new RegExp(expectedTitle) }).first().click();
  await popup.getByText("2FA code").waitFor();
  await popup.waitForFunction(() => /\d{6}/.test(document.body.innerText), null, { timeout: 10_000 });
  results.push("  ✓ TOTP code generated from the synced secret");

  console.log(`\nJoin-account E2E passed:\n${results.join("\n")}`);
} catch (error) {
  console.log(`\nJoin-account E2E FAILED:\n${results.join("\n")}\n`);
  console.error(error);
  process.exitCode = 1;
} finally {
  await context?.close();
  await rm(profile, { recursive: true, force: true }).catch(() => undefined);
}
