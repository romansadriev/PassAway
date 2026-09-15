// Compatibility: a vault written by the Phase 1 app/CLI (legacy meta.json byte
// arrays, v1 item sealing, pre-sync SQLite schema) must open in the current
// desktop build, stay readable after the in-place upgrade, and accept edits.
//
//   node test/desktop-legacy-vault.mjs <path-to-legacy-vault-dir> <master password>
//
// Works on a copy in a throwaway PASSAWAY_DATA_DIR; the source is never modified.

import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import { cp, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import assert from "node:assert/strict";

const [legacyDir, password] = process.argv.slice(2);
if (!legacyDir || !password) {
  console.error("usage: node test/desktop-legacy-vault.mjs <legacy-vault-dir> <master password>");
  process.exit(2);
}

const repo = path.resolve(import.meta.dirname, "..", "..", "..");
const desktopExe = path.join(repo, "target", "release", "desktop.exe");
const CDP_PORT = 9334;
const data = await mkdtemp(path.join(tmpdir(), "passaway-legacy-"));
await cp(legacyDir, path.join(data, "vault"), { recursive: true });

async function launch() {
  const webview = await mkdtemp(path.join(tmpdir(), "passaway-legacy-wv-"));
  const child = spawn(desktopExe, [], {
    env: { ...process.env, PASSAWAY_DATA_DIR: data, WEBVIEW2_USER_DATA_FOLDER: webview, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${CDP_PORT}` },
    stdio: "ignore",
  });
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).ok) break;
    } catch {
      /* starting */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${CDP_PORT}`);
  const page = browser.contexts()[0].pages()[0];
  return {
    page,
    async close() {
      await browser.close().catch(() => undefined);
      child.kill();
      await new Promise((r) => setTimeout(r, 1500));
      await rm(webview, { recursive: true, force: true }).catch(() => undefined);
    },
  };
}

const results = [];
let app;
try {
  app = await launch();
  const { page } = app;
  await page.getByRole("heading", { name: "Unlock your vault" }).waitFor({ timeout: 30_000 });
  await page.locator("input[type=password]").fill(password);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.getByText("Legacy GitHub").waitFor({ timeout: 30_000 });
  await page.getByText("Legacy Mail").waitFor();
  results.push("  ✓ Phase 1 vault unlocks and lists its items");

  await page.getByText("Legacy GitHub").click();
  await page.getByRole("button", { name: "Show" }).click();
  await page.getByText("legacy-secret-pw").waitFor();
  results.push("  ✓ legacy (v1-sealed) item decrypts");

  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Notes").fill("edited after upgrade");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByText("edited after upgrade").waitFor();
  results.push("  ✓ legacy item can be edited");

  const meta = JSON.parse(await readFile(path.join(data, "vault", "meta.json"), "utf8"));
  assert.ok(typeof meta.vault_id === "string", "vault_id assigned on unlock");
  results.push("  ✓ meta.json upgraded in place (vault_id added)");
  await app.close();

  app = await launch();
  await app.page.getByRole("heading", { name: "Unlock your vault" }).waitFor({ timeout: 30_000 });
  await app.page.locator("input[type=password]").fill(password);
  await app.page.getByRole("button", { name: "Unlock", exact: true }).click();
  await app.page.getByText("Legacy Mail").click({ timeout: 30_000 });
  await app.page.getByRole("button", { name: "Show" }).click();
  await app.page.getByText("mail-pw-2").waitFor();
  results.push("  ✓ upgraded vault re-opens with every item intact");

  const original = JSON.parse(await readFile(path.join(legacyDir, "meta.json"), "utf8"));
  assert.equal(original.vault_id, undefined, "source vault untouched");
  console.log(`\nLegacy vault compatibility passed:\n${results.join("\n")}`);
} catch (error) {
  console.log(`\nLegacy vault compatibility FAILED:\n${results.join("\n")}\n`);
  console.error(error);
  process.exitCode = 1;
} finally {
  await app?.close();
  await rm(data, { recursive: true, force: true }).catch(() => undefined);
}
