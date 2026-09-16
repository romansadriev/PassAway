// Background service worker: the only place the vault exists in the
// extension. Popup and content scripts talk to it via runtime messages; what
// a sender may do is decided from `MessageSender`, never from the payload.
//
// Storage (ТЗ.md section A):
// - chrome.storage.local   — vault meta + encrypted item store, sync config,
//                            Firebase session sealed under the vault key;
// - chrome.storage.session — the vault key while unlocked (memory only,
//                            gone when the browser closes), so the MV3 worker
//                            can be restarted without re-entering the password.

import init, {
  WasmVault,
  emulatorSignIn,
  ensureFreshSession,
  fetchRemoteMeta,
  generatePassword,
  signInWithGoogleIdToken,
  validatePasskeyRequest,
} from "../pkg/passaway_core_wasm.js";
import type {
  ContentRequest,
  FillCommand,
  ItemDetail,
  LoginMatch,
  PasskeyDecision,
  PasskeyRequestInfo,
  PopupRequest,
  SignInNext,
  Status,
  SyncState,
  WebAuthnResult,
} from "./messages";
import { contentSenderOrigin, emptySyncState, type FirebaseConfig, isAuthError, isExtensionPageSender, jwtPayload, normalizeConfig } from "./shared";

const wasmReady = init({ module_or_path: chrome.runtime.getURL("wasm/passaway_core_wasm_bg.wasm") });

const LOCAL = {
  meta: "vault.meta",
  store: "vault.store",
  config: "sync.config",
  sealedSession: "sync.session",
  email: "sync.email",
  lastSync: "sync.lastSuccessAt",
  autoLock: "settings.autoLockMinutes",
} as const;

const SESSION = {
  key: "vault.key",
  lastActivity: "activity.last",
  pendingAuth: "sync.pendingAuth",
  pendingRemoteMeta: "sync.pendingRemoteMeta",
} as const;

const DEFAULT_AUTO_LOCK_MINUTES = 15;
const SYNC_INTERVAL_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_ALARM = "clipboard-clear";

interface AuthSession {
  uid: string;
  email: string | null;
  id_token: string;
  refresh_token: string;
  expires_at: number;
}

let vault: WasmVault | null = null;
let syncing = false;
let lastError: string | null = null;
let conflicts = 0;
let passwordChangedElsewhere = false;

// ---------------------------------------------------------------------------
// Plumbing

let queue: Promise<unknown> = Promise.resolve();
/** All vault access is serialized: the wasm vault is single-threaded and reports "busy" otherwise. */
function serialized<T>(task: () => Promise<T>): Promise<T> {
  const run = queue.then(task, task);
  queue = run.catch(() => undefined);
  return run;
}

async function localGet<T>(key: string): Promise<T | undefined> {
  return (await chrome.storage.local.get(key))[key] as T | undefined;
}

async function sessionGet<T>(key: string): Promise<T | undefined> {
  return (await chrome.storage.session.get(key))[key] as T | undefined;
}

const nowSeconds = () => Math.floor(Date.now() / 1000);

function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  return String(error);
}

async function transport(method: string, url: string, requestJson: string): Promise<string> {
  const request = JSON.parse(requestJson) as { headers: Record<string, string>; body: string | null };
  // Firebase never redirects; refusing redirects keeps bearer/refresh tokens
  // from being forwarded anywhere else. No cookies, no caching of responses.
  const response = await fetch(url, {
    method,
    headers: request.headers,
    body: request.body ?? undefined,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });
  return JSON.stringify({ status: response.status, body: await response.text() });
}

async function touch() {
  await chrome.storage.session.set({ [SESSION.lastActivity]: Date.now() });
}

// ---------------------------------------------------------------------------
// Vault lifecycle

async function restoreVault(): Promise<WasmVault | null> {
  if (vault) return vault;
  await wasmReady;
  const [key, meta, store] = await Promise.all([sessionGet<number[]>(SESSION.key), localGet<string>(LOCAL.meta), localGet<string>(LOCAL.store)]);
  if (!key || !meta) return null;
  try {
    vault = WasmVault.unlockWithSessionKey(meta, store ?? null, new Uint8Array(key));
  } catch {
    await chrome.storage.session.remove(SESSION.key);
    return null;
  }
  return vault;
}

async function requireVault(): Promise<WasmVault> {
  const v = await restoreVault();
  if (!v) throw new Error("PassAway is locked");
  return v;
}

async function persist() {
  if (!vault) return;
  await chrome.storage.local.set({ [LOCAL.meta]: vault.metaJson(), [LOCAL.store]: vault.storeJson() });
}

async function adopt(next: WasmVault) {
  vault?.free();
  vault = next;
  await chrome.storage.session.set({ [SESSION.key]: Array.from(next.sessionKey()) });
  await persist();
  await touch();
  // A Google sign-in that happened while locked is sealed now that we can.
  const pending = await sessionGet<string>(SESSION.pendingAuth);
  if (pending) await saveAuth(JSON.parse(pending));
  scheduleSync(0);
}

async function lock() {
  vault?.free();
  vault = null;
  await chrome.storage.session.remove([SESSION.key, SESSION.lastActivity]);
}

// ---------------------------------------------------------------------------
// Sync

async function loadConfig(): Promise<FirebaseConfig | null> {
  const json = await localGet<string>(LOCAL.config);
  return json ? (JSON.parse(json) as FirebaseConfig) : null;
}

async function loadAuth(): Promise<AuthSession | null> {
  const pending = await sessionGet<string>(SESSION.pendingAuth);
  if (pending) return JSON.parse(pending);
  const sealed = await localGet<string>(LOCAL.sealedSession);
  if (!sealed || !vault) return null;
  try {
    return JSON.parse(vault.openLocalSecret(sealed));
  } catch {
    return null;
  }
}

async function saveAuth(auth: AuthSession) {
  await chrome.storage.local.set({ [LOCAL.email]: auth.email });
  if (vault) {
    await chrome.storage.local.set({ [LOCAL.sealedSession]: vault.sealLocalSecret(JSON.stringify(auth)) });
    await chrome.storage.session.remove(SESSION.pendingAuth);
  } else {
    await chrome.storage.session.set({ [SESSION.pendingAuth]: JSON.stringify(auth) });
  }
}

let syncTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleSync(delayMs = 3000) {
  if (syncTimer) clearTimeout(syncTimer);
  syncTimer = setTimeout(() => {
    syncTimer = null;
    serialized(runSync).catch(() => undefined);
  }, delayMs);
}

async function runSync(): Promise<void> {
  const [v, config] = [await restoreVault(), await loadConfig()];
  if (!v || !config) return;
  const auth = await loadAuth();
  if (!auth) return;
  syncing = true;
  try {
    const configJson = JSON.stringify(config);
    const freshJson = await ensureFreshSession(configJson, JSON.stringify(auth), nowSeconds(), transport);
    const fresh = JSON.parse(freshJson) as AuthSession;
    if (fresh.id_token !== auth.id_token) await saveAuth(fresh);
    const outcome = JSON.parse((await v.sync(configJson, freshJson, transport)) as string);
    await persist();
    await chrome.storage.local.set({ [LOCAL.lastSync]: nowSeconds() });
    conflicts += outcome.report.conflicts.length;
    passwordChangedElsewhere ||= outcome.password_changed_elsewhere;
    lastError = null;
  } catch (error) {
    lastError = errorText(error);
  } finally {
    syncing = false;
  }
}

async function syncState(): Promise<SyncState> {
  const config = await loadConfig();
  const state = emptySyncState();
  state.configured = !!config;
  state.emulator = !!config?.emulator_host;
  state.email = (await localGet<string>(LOCAL.email)) ?? null;
  state.signedIn = !!(await sessionGet<string>(SESSION.pendingAuth)) || !!(await localGet<string>(LOCAL.sealedSession));
  state.syncing = syncing;
  state.lastSuccessAt = (await localGet<number>(LOCAL.lastSync)) ?? null;
  state.lastError = lastError && isAuthError(lastError) ? "Sign in again to keep syncing." : lastError;
  state.conflicts = conflicts;
  state.passwordChangedElsewhere = passwordChangedElsewhere;
  return state;
}

async function googleIdToken(config: FirebaseConfig): Promise<string> {
  if (!config.google_web_client_id) throw new Error("Google sign-in isn't configured: add googleWebClientId to the sync settings");
  const nonce = crypto.randomUUID();
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.search = new URLSearchParams({
    client_id: config.google_web_client_id,
    response_type: "id_token",
    redirect_uri: chrome.identity.getRedirectURL(),
    scope: "openid email profile",
    nonce,
    prompt: "select_account",
  }).toString();
  const redirect = await chrome.identity.launchWebAuthFlow({ url: url.toString(), interactive: true });
  if (!redirect) throw new Error("sign-in was cancelled");
  const params = new URLSearchParams(new URL(redirect).hash.slice(1));
  const idToken = params.get("id_token");
  if (!idToken) throw new Error(`sign-in failed: ${params.get("error") ?? "no ID token"}`);
  if (jwtPayload(idToken).nonce !== nonce) throw new Error("sign-in failed: nonce mismatch");
  return idToken;
}

async function signIn(emulatorEmail: string | null): Promise<SignInNext> {
  await wasmReady;
  const config = await loadConfig();
  if (!config) throw new Error("Set up sync first");
  const configJson = JSON.stringify(config);
  let authJson: string;
  if (config.emulator_host) {
    if (!emulatorEmail?.includes("@")) throw new Error("Enter a test email for the emulator");
    authJson = await emulatorSignIn(configJson, emulatorEmail.replace(/[^A-Za-z0-9]/g, ""), emulatorEmail, nowSeconds(), transport);
  } else {
    authJson = await signInWithGoogleIdToken(configJson, await googleIdToken(config), nowSeconds(), transport);
  }
  const auth = JSON.parse(authJson) as AuthSession;
  const remoteMetaJson = await fetchRemoteMeta(configJson, authJson, transport);
  const localMetaJson = await localGet<string>(LOCAL.meta);
  lastError = null;

  if (remoteMetaJson) {
    const remoteVaultId = JSON.parse(remoteMetaJson).meta.vault_id;
    const localVaultId = localMetaJson ? JSON.parse(localMetaJson).vault_id : null;
    if (remoteVaultId !== localVaultId) {
      await chrome.storage.local.set({ [LOCAL.email]: auth.email });
      await chrome.storage.session.set({ [SESSION.pendingAuth]: authJson, [SESSION.pendingRemoteMeta]: remoteMetaJson });
      return localMetaJson ? "different-vault" : "join";
    }
  }
  await saveAuth(auth);
  if (!localMetaJson) return "create";
  if (!vault) return "unlock";
  scheduleSync(0);
  return "synced";
}

// ---------------------------------------------------------------------------
// Passkeys (see ../README.md: why not chrome.webAuthenticationProxy)

interface PendingPasskey {
  kind: "create" | "get";
  origin: string;
  rpId: string;
  optionsJson: string;
  windowId: number | null;
  resolve: (result: WebAuthnResult) => void;
}

const pendingPasskeys = new Map<string, PendingPasskey>();
const cancelled: WebAuthnResult = { error: { name: "NotAllowedError", message: "The operation either timed out or was not allowed." } };

async function handleWebAuthn(kind: "create" | "get", optionsJson: string, origin: string): Promise<WebAuthnResult> {
  await wasmReady;
  let rpId: string;
  try {
    rpId = validatePasskeyRequest(kind, optionsJson, origin);
  } catch {
    // Not a request PassAway can serve safely (bad rp_id for this origin):
    // let the browser's own implementation apply its checks and errors.
    return { fallback: true };
  }
  // One approval window per site at a time: a page can't stack prompts.
  if ([...pendingPasskeys.values()].some((p) => p.origin === origin)) return cancelled;

  if (kind === "get") {
    const v = await restoreVault();
    if (v) {
      const candidates = JSON.parse(v.passkeyCandidates(optionsJson, origin)) as unknown[];
      if (candidates.length === 0) return { fallback: true };
    }
  }

  const requestId = crypto.randomUUID();
  return new Promise<WebAuthnResult>((resolve) => {
    const timeout = setTimeout(() => finish(cancelled), 3 * 60 * 1000);
    const finish = (result: WebAuthnResult) => {
      const entry = pendingPasskeys.get(requestId);
      if (!entry) return;
      pendingPasskeys.delete(requestId);
      clearTimeout(timeout);
      if (entry.windowId !== null) chrome.windows.remove(entry.windowId).catch(() => undefined);
      resolve(result);
    };
    pendingPasskeys.set(requestId, { kind, origin, rpId, optionsJson, windowId: null, resolve: finish });
    chrome.windows
      .create({ url: chrome.runtime.getURL(`popup.html#passkey=${requestId}`), type: "popup", width: 400, height: 600, focused: true })
      .then((w) => {
        const entry = pendingPasskeys.get(requestId);
        if (entry) entry.windowId = w?.id ?? null;
      })
      .catch(() => finish({ fallback: true }));
  });
}

chrome.windows.onRemoved.addListener((windowId) => {
  for (const entry of pendingPasskeys.values()) {
    if (entry.windowId === windowId) entry.resolve(cancelled);
  }
});

async function passkeyInfo(requestId: string): Promise<PasskeyRequestInfo> {
  const entry = pendingPasskeys.get(requestId);
  if (!entry) throw new Error("This passkey request is no longer active.");
  const v = await restoreVault();
  let userName: string | null = null;
  const options = JSON.parse(entry.optionsJson);
  if (entry.kind === "create") {
    userName = options.user?.name ?? options.user?.displayName ?? null;
  }
  const requiresVerification =
    (entry.kind === "create" ? options.authenticatorSelection?.userVerification : options.userVerification) === "required";
  const candidates = v && entry.kind === "get" ? (JSON.parse(v.passkeyCandidates(entry.optionsJson, entry.origin)) as { id: string; username: string | null }[]) : [];
  return {
    kind: entry.kind,
    origin: entry.origin,
    rpId: entry.rpId,
    userName,
    locked: !v,
    requiresVerification,
    candidates: candidates.map((c) => ({ id: c.id, username: c.username })),
  };
}

async function passkeyDecision(requestId: string, decision: PasskeyDecision): Promise<void> {
  const entry = pendingPasskeys.get(requestId);
  if (!entry) throw new Error("This passkey request is no longer active.");
  if (decision.action === "native") return entry.resolve({ fallback: true });
  if (decision.action === "cancel") return entry.resolve(cancelled);
  const v = await requireVault();
  // User verification = re-entering the master password for this request.
  // A wrong password throws here and the request stays pending.
  let userVerified = false;
  if (decision.password) {
    v.verifyMasterPassword(decision.password);
    userVerified = true;
  }
  try {
    const responseJson =
      decision.action === "create"
        ? v.passkeyRegister(entry.optionsJson, entry.origin, userVerified)
        : v.passkeyAssert(entry.optionsJson, entry.origin, decision.itemId, userVerified);
    if (decision.action === "create") {
      await persist();
      scheduleSync();
    }
    await touch();
    entry.resolve({ response: JSON.parse(responseJson) });
  } catch (error) {
    const message = errorText(error);
    entry.resolve({ error: { name: message.includes("InvalidStateError") ? "InvalidStateError" : "NotAllowedError", message } });
  }
}

// ---------------------------------------------------------------------------
// Clipboard auto-clear (30 s, via an offscreen document)

async function clearClipboardSoon() {
  await chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, { delayInMinutes: 0.5 });
}

async function clearClipboardNow() {
  const url = chrome.runtime.getURL("offscreen.html");
  const contexts = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] });
  if (contexts.length === 0) {
    await chrome.offscreen.createDocument({ url, reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Clear copied passwords from the clipboard" });
  }
  await chrome.runtime.sendMessage({ type: "offscreen-clear-clipboard" });
  await chrome.offscreen.closeDocument();
}

// ---------------------------------------------------------------------------
// Diagnostics

/** Plain-text bug report from non-secret fields only: no e-mail, no item contents. */
async function diagnosticReport(): Promise<string> {
  const v = await restoreVault();
  const sync = await syncState();
  const chromeVersion = /Chrome\/([\d.]+)/.exec(navigator.userAgent)?.[1] ?? "unknown";
  const lines = [
    "PassAway diagnostic report (no passwords, item names, usernames, URLs or notes)",
    `app: PassAway extension ${chrome.runtime.getManifest().version} (Chrome ${chromeVersion})`,
    `vault: ${v ? "unlocked" : (await localGet<string>(LOCAL.meta)) ? "locked" : "not created"}`,
    `auto-lock: ${(await localGet<number>(LOCAL.autoLock)) ?? DEFAULT_AUTO_LOCK_MINUTES} min`,
    `sync: ${!sync.configured ? "not configured" : sync.emulator ? "local emulator" : "Firebase"}, signed in: ${sync.signedIn}`,
    `last sync: ${sync.lastSuccessAt ? `${nowSeconds() - sync.lastSuccessAt} s ago` : "never"}`,
    `sync error: ${sync.lastError ?? "none"}`,
    `unresolved conflicts: ${sync.conflicts}`,
  ];
  if (v) {
    const d = JSON.parse(v.diagnostics()) as {
      core_version: string;
      logins: number;
      notes: number;
      cards: number;
      passkeys: number;
      unreadable_items: number;
      kdf_profile: string;
      unlock_methods: string[];
      metadata_authenticated: boolean;
    };
    lines.push(`items: ${d.logins} logins, ${d.notes} notes, ${d.cards} cards, ${d.passkeys} passkeys, ${d.unreadable_items} unreadable`);
    lines.push(`core ${d.core_version}: KDF ${d.kdf_profile}, unlock methods ${d.unlock_methods.join(", ")}, metadata authenticated: ${d.metadata_authenticated}`);
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Message handlers

async function handlePopup(message: PopupRequest): Promise<unknown> {
  await wasmReady;
  switch (message.type) {
    case "status": {
      const v = await restoreVault();
      const hasMeta = !!(await localGet<string>(LOCAL.meta));
      const pendingRemote = await sessionGet<string>(SESSION.pendingRemoteMeta);
      const status: Status = {
        state: v ? "unlocked" : hasMeta ? "locked" : "no-vault",
        pendingJoin: !!pendingRemote && !hasMeta,
        differentVault: !!pendingRemote && hasMeta,
        autoLockMinutes: (await localGet<number>(LOCAL.autoLock)) ?? DEFAULT_AUTO_LOCK_MINUTES,
        sync: await syncState(),
      };
      return status;
    }
    case "create": {
      if (await localGet<string>(LOCAL.meta)) throw new Error("A vault already exists in this browser");
      const created = WasmVault.create(message.password, false);
      const words = created.takeRecoveryWords();
      await adopt(created);
      return words;
    }
    case "unlock": {
      const meta = await localGet<string>(LOCAL.meta);
      if (!meta) throw new Error("No vault in this browser yet");
      await adopt(WasmVault.unlock(meta, (await localGet<string>(LOCAL.store)) ?? null, message.password));
      return null;
    }
    case "lock":
      await lock();
      return null;
    case "recover": {
      const meta = await localGet<string>(LOCAL.meta);
      if (!meta) throw new Error("No vault in this browser yet");
      await adopt(WasmVault.recover(meta, (await localGet<string>(LOCAL.store)) ?? null, message.words, message.newPassword));
      return null;
    }
    case "join": {
      const remoteMeta = await sessionGet<string>(SESSION.pendingRemoteMeta);
      if (!remoteMeta) throw new Error("Sign in first");
      const joined = WasmVault.join(remoteMeta, message.password);
      await chrome.storage.session.remove(SESSION.pendingRemoteMeta);
      await adopt(joined);
      await runSync();
      return null;
    }
    case "useAccountVault": {
      // Replaces this browser's local-only vault with the account's vault.
      await lock();
      await chrome.storage.local.remove([LOCAL.meta, LOCAL.store, LOCAL.sealedSession, LOCAL.lastSync]);
      return null;
    }
    case "signIn":
      return signIn(message.emulatorEmail);
    case "signOut":
      await chrome.storage.local.remove([LOCAL.sealedSession, LOCAL.email, LOCAL.lastSync]);
      await chrome.storage.session.remove([SESSION.pendingAuth, SESSION.pendingRemoteMeta]);
      lastError = null;
      return null;
    case "setSyncConfig": {
      const config = normalizeConfig(message.json);
      await chrome.storage.local.set({ [LOCAL.config]: JSON.stringify(config) });
      return null;
    }
    case "clearSyncConfig":
      await chrome.storage.local.remove([LOCAL.config, LOCAL.sealedSession, LOCAL.email, LOCAL.lastSync]);
      return null;
    case "syncNow":
      await runSync();
      conflicts = lastError ? conflicts : conflicts;
      return syncState();
    case "setAutoLock":
      await chrome.storage.local.set({ [LOCAL.autoLock]: Math.max(1, Math.min(240, Math.round(message.minutes))) });
      return null;
    case "diagnostics":
      return diagnosticReport();
    case "generatePassword":
      return generatePassword(Math.max(8, Math.min(64, message.length)), true, true, true, message.symbols);
    case "copied":
      await clearClipboardSoon();
      return null;
    case "passkeyRequestInfo":
      return passkeyInfo(message.requestId);
    case "passkeyDecision":
      await passkeyDecision(message.requestId, message.decision);
      return null;
    default:
      break;
  }

  // Everything below needs the unlocked vault and counts as activity.
  const v = await requireVault();
  await touch();
  switch (message.type) {
    case "list":
      conflicts = 0;
      passwordChangedElsewhere = false;
      return JSON.parse(v.list());
    case "get":
      return JSON.parse(v.get(message.id));
    case "add": {
      const id = v.add(JSON.stringify(message.input));
      await persist();
      scheduleSync();
      return id;
    }
    case "update":
      v.update(message.id, JSON.stringify(message.input));
      await persist();
      scheduleSync();
      return null;
    case "delete":
      v.deleteItem(message.id);
      await persist();
      scheduleSync();
      return null;
    case "totp":
      return JSON.parse(v.totp(message.id, nowSeconds()));
    case "importFile": {
      const summary = JSON.parse(v.importFile(message.content));
      await persist();
      scheduleSync();
      return summary;
    }
    case "exportEncrypted":
      return v.exportEncrypted();
    case "exportCsv":
      return v.exportCsv(message.password);
    case "activeTabMatches": {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url || !/^https?:/.test(tab.url)) return { url: null, matches: [] };
      return { url: tab.url, matches: JSON.parse(v.matchLogins(tab.url)) as LoginMatch[] };
    }
    case "fillActiveTab": {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || !tab.url) throw new Error("No page to fill");
      const matches = JSON.parse(v.matchLogins(tab.url)) as LoginMatch[];
      if (!matches.some((m) => m.id === message.id)) throw new Error("This login isn't saved for this site");
      const item = JSON.parse(v.get(message.id)) as ItemDetail;
      if (item.kind !== "login") throw new Error("Not a login");
      const command: FillCommand = { type: "fill", origin: new URL(tab.url).origin, username: item.username, password: item.password };
      await chrome.tabs.sendMessage(tab.id, command, { frameId: 0 });
      return null;
    }
  }
  throw new Error("unknown request");
}

async function handleContent(message: ContentRequest, origin: string, url: string): Promise<unknown> {
  await wasmReady;
  if (message.type === "webauthn") return handleWebAuthn(message.kind, message.optionsJson, origin);

  return serialized(async () => {
    const v = await restoreVault();
    if (message.type === "autofillMatches") {
      if (!v) return { locked: !!(await localGet<string>(LOCAL.meta)), matches: [] };
      const matches = (JSON.parse(v.matchLogins(url)) as LoginMatch[]).map(({ id, title, username }) => ({ id, title, username }));
      return { locked: false, matches };
    }
    // autofillCredentials: re-checked against the browser-reported URL of
    // the requesting frame, so a page can only ever get its own logins.
    if (!v) throw new Error("PassAway is locked");
    const matches = JSON.parse(v.matchLogins(url)) as LoginMatch[];
    if (!matches.some((m) => m.id === message.id)) throw new Error("This login isn't saved for this site");
    const item = JSON.parse(v.get(message.id)) as ItemDetail;
    if (item.kind !== "login") throw new Error("Not a login");
    await touch();
    return { username: item.username, password: item.password };
  });
}

const CONTENT_TYPES = new Set(["autofillMatches", "autofillCredentials", "webauthn"]);

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const extensionId = chrome.runtime.id;
  let work: Promise<unknown>;
  if (message?.type === "offscreen-clear-clipboard") return false;
  if (isExtensionPageSender(sender, extensionId)) {
    const request = message as PopupRequest;
    work = request.type === "passkeyDecision" || request.type === "signIn" ? handlePopup(request) : serialized(() => handlePopup(request));
  } else {
    const origin = contentSenderOrigin(sender, extensionId);
    if (!origin || !sender.url || !CONTENT_TYPES.has(message?.type)) {
      sendResponse({ ok: false, error: "request not allowed from this context" });
      return false;
    }
    work = handleContent(message as ContentRequest, origin, sender.url);
  }
  work.then(
    (result) => sendResponse({ ok: true, result }),
    (error) => sendResponse({ ok: false, error: errorText(error) }),
  );
  return true;
});

// ---------------------------------------------------------------------------
// Timers

async function ensureAlarms() {
  if (!(await chrome.alarms.get("tick"))) await chrome.alarms.create("tick", { periodInMinutes: 1 });
}

chrome.runtime.onInstalled.addListener(() => {
  ensureAlarms();
  chrome.storage.session.setAccessLevel({ accessLevel: chrome.storage.AccessLevel.TRUSTED_CONTEXTS });
});
chrome.runtime.onStartup.addListener(ensureAlarms);

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === CLIPBOARD_CLEAR_ALARM) {
    await clearClipboardNow().catch(() => undefined);
    return;
  }
  if (alarm.name !== "tick") return;
  const key = await sessionGet<number[]>(SESSION.key);
  if (!key) return;
  const last = (await sessionGet<number>(SESSION.lastActivity)) ?? 0;
  const minutes = (await localGet<number>(LOCAL.autoLock)) ?? DEFAULT_AUTO_LOCK_MINUTES;
  if (Date.now() - last > minutes * 60_000) {
    await serialized(lock);
    return;
  }
  const lastSync = ((await localGet<number>(LOCAL.lastSync)) ?? 0) * 1000;
  if (Date.now() - lastSync > SYNC_INTERVAL_MS) await serialized(runSync);
});

chrome.idle.onStateChanged.addListener((state) => {
  if (state === "locked") serialized(lock);
});
