// Unit tests for firestore.rules against the Firestore emulator
// (ТЗ.md: "явная проверка через @firebase/rules-unit-testing в CI").
//
// Run: npm test   (starts the emulator via `firebase emulators:exec`)

import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, it } from "vitest";
import { assertFails, assertSucceeds, initializeTestEnvironment, type RulesTestEnvironment } from "@firebase/rules-unit-testing";
import { Bytes, collection, deleteDoc, doc, getDoc, getDocs, setDoc, type Firestore } from "firebase/firestore";

let env: RulesTestEnvironment;

beforeAll(async () => {
  env = await initializeTestEnvironment({
    projectId: "demo-passaway",
    firestore: { rules: readFileSync(new URL("./firestore.rules", import.meta.url), "utf8"), host: "127.0.0.1", port: 8085 },
  });
});

afterAll(async () => {
  await env?.cleanup();
});

beforeEach(async () => {
  await env.clearFirestore();
});

const bytes = (length: number, fill = 7) => Bytes.fromUint8Array(new Uint8Array(length).fill(fill));

const item = (revision: number, overrides: Record<string, unknown> = {}) => ({
  revision,
  deleted: false,
  updated_at: 1_700_000_000,
  nonce: bytes(24),
  ciphertext: bytes(272),
  ...overrides,
});

const meta = (revision: number, overrides: Record<string, unknown> = {}) => ({
  vault_id: "vault-1",
  revision,
  kdf_profile: "Standard",
  kdf_salt: bytes(16),
  wrapped_keys: [{ method: "MasterPassword", nonce: bytes(24), wrapped: bytes(48) }],
  meta_mac: bytes(32),
  ...overrides,
});

const ITEM = "users/alice/items/0b7e7f2e-1111-4c4c-9d9d-000000000001";
const META = "users/alice/vaultMeta/vault";

const GOOGLE = { firebase: { sign_in_provider: "google.com" }, email_verified: true };

const as = (uid: string | null, token: Record<string, unknown> = GOOGLE): Firestore =>
  (uid ? env.authenticatedContext(uid, token) : env.unauthenticatedContext()).firestore() as unknown as Firestore;

async function seed(path: string, data: Record<string, unknown>) {
  await env.withSecurityRulesDisabled(async (ctx) => {
    await setDoc(doc(ctx.firestore() as unknown as Firestore, path), data);
  });
}

describe("ownership", () => {
  it("lets the owner read and list their items", async () => {
    await seed(ITEM, item(1));
    await assertSucceeds(getDoc(doc(as("alice"), ITEM)));
    await assertSucceeds(getDocs(collection(as("alice"), "users/alice/items")));
  });

  it("denies other users and unauthenticated clients everything", async () => {
    await seed(ITEM, item(1));
    await seed(META, meta(1));
    for (const db of [as("bob"), as(null)]) {
      await assertFails(getDoc(doc(db, ITEM)));
      await assertFails(getDocs(collection(db, "users/alice/items")));
      await assertFails(getDoc(doc(db, META)));
      await assertFails(setDoc(doc(db, ITEM), item(2)));
      await assertFails(setDoc(doc(db, "users/alice/items/new"), item(1)));
      await assertFails(setDoc(doc(db, META), meta(2)));
    }
  });

  it("denies unauthenticated creates even with a valid shape", async () => {
    await assertFails(setDoc(doc(as(null), "users/alice/items/x"), item(1)));
  });

  it("accepts only Google sign-in with a verified e-mail", async () => {
    await seed(ITEM, item(1));
    const anonymous = as("alice", { firebase: { sign_in_provider: "anonymous" } });
    const password = as("alice", { firebase: { sign_in_provider: "password" }, email_verified: true });
    const unverified = as("alice", { firebase: { sign_in_provider: "google.com" }, email_verified: false });
    for (const db of [anonymous, password, unverified]) {
      await assertFails(getDoc(doc(db, ITEM)));
      await assertFails(setDoc(doc(db, ITEM), item(2)));
      await assertFails(setDoc(doc(db, META), meta(1)));
    }
    await assertSucceeds(getDoc(doc(as("alice"), ITEM)));
  });

  it("denies every path outside the schema", async () => {
    await assertFails(setDoc(doc(as("alice"), "users/alice"), { anything: true }));
    await assertFails(getDoc(doc(as("alice"), "users/alice")));
    await assertFails(setDoc(doc(as("alice"), "users/alice/other/x"), item(1)));
    await assertFails(setDoc(doc(as("alice"), "global/x"), { a: 1 }));
  });
});

describe("item revisions", () => {
  it("allows create only at revision 1", async () => {
    await assertFails(setDoc(doc(as("alice"), ITEM), item(2)));
    await assertFails(setDoc(doc(as("alice"), ITEM), item(0)));
    await assertSucceeds(setDoc(doc(as("alice"), ITEM), item(1)));
  });

  it("allows update only to exactly revision + 1", async () => {
    await seed(ITEM, item(1));
    await assertFails(setDoc(doc(as("alice"), ITEM), item(1)));
    await assertFails(setDoc(doc(as("alice"), ITEM), item(3)));
    await assertSucceeds(setDoc(doc(as("alice"), ITEM), item(2)));
    await assertSucceeds(setDoc(doc(as("alice"), ITEM), item(3, { deleted: true })));
  });

  it("never allows deleting a document (tombstones only)", async () => {
    await seed(ITEM, item(1));
    await assertFails(deleteDoc(doc(as("alice"), ITEM)));
  });
});

describe("item shape", () => {
  it("rejects missing, extra and mistyped fields", async () => {
    const db = as("alice");
    const { ciphertext: _omitted, ...missingCiphertext } = item(1);
    await assertFails(setDoc(doc(db, ITEM), missingCiphertext));
    await assertFails(setDoc(doc(db, ITEM), item(1, { title: "plaintext leak" })));
    await assertFails(setDoc(doc(db, ITEM), item(1, { revision: "1" })));
    await assertFails(setDoc(doc(db, ITEM), item(1, { deleted: "false" })));
    await assertFails(setDoc(doc(db, ITEM), item(1, { nonce: bytes(12) })));
    await assertFails(setDoc(doc(db, ITEM), item(1, { ciphertext: bytes(10) })));
    await assertFails(setDoc(doc(db, ITEM), item(1, { ciphertext: "base64-as-string" })));
  });
});

describe("vault meta", () => {
  it("allows creating the singleton at revision 1 only", async () => {
    await assertFails(setDoc(doc(as("alice"), "users/alice/vaultMeta/other"), meta(1)));
    await assertFails(setDoc(doc(as("alice"), META), meta(2)));
    await assertSucceeds(setDoc(doc(as("alice"), META), meta(1)));
  });

  it("allows updates at revision + 1 but never a different vault_id", async () => {
    await seed(META, meta(1));
    await assertFails(setDoc(doc(as("alice"), META), meta(2, { vault_id: "vault-2" })));
    await assertFails(setDoc(doc(as("alice"), META), meta(3)));
    await assertSucceeds(setDoc(doc(as("alice"), META), meta(2)));
  });

  it("validates meta shape", async () => {
    const db = as("alice");
    await assertFails(setDoc(doc(db, META), meta(1, { kdf_profile: "None" })));
    await assertFails(setDoc(doc(db, META), meta(1, { kdf_salt: bytes(4) })));
    await assertFails(setDoc(doc(db, META), meta(1, { wrapped_keys: [] })));
    await assertFails(setDoc(doc(db, META), meta(1, { password_hash: "never" })));
    const { meta_mac: _mac, ...unauthenticated } = meta(1);
    await assertFails(setDoc(doc(db, META), unauthenticated));
    await assertFails(setDoc(doc(db, META), meta(1, { meta_mac: bytes(16) })));
    await assertFails(deleteDoc(doc(db, META)));
  });
});
