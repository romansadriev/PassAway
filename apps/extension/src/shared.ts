// Pure helpers shared by background and tests (no chrome.* access here).

import type { SyncState } from "./messages";

export interface FirebaseConfig {
  project_id: string;
  api_key: string;
  emulator_host?: string | null;
  emulator_firestore_port?: number | null;
  emulator_auth_port?: number | null;
  google_desktop_client_id?: string | null;
  google_desktop_client_secret?: string | null;
  google_web_client_id?: string | null;
}

/** Accepts PassAway's own config shape or the Firebase console web snippet (apiKey, projectId, …). */
export function normalizeConfig(json: string): FirebaseConfig {
  let value: Record<string, unknown>;
  try {
    value = JSON.parse(json.trim());
  } catch {
    throw new Error("Sync settings are not valid JSON");
  }
  const text = (...keys: string[]) => {
    for (const k of keys) {
      const v = value[k];
      if (typeof v === "string" && v.length > 0) return v;
    }
    return null;
  };
  const config: FirebaseConfig = {
    project_id: text("project_id", "projectId") ?? "",
    api_key: text("api_key", "apiKey") ?? "",
    emulator_host: text("emulator_host", "emulatorHost"),
    emulator_firestore_port: typeof value.emulator_firestore_port === "number" ? value.emulator_firestore_port : null,
    emulator_auth_port: typeof value.emulator_auth_port === "number" ? value.emulator_auth_port : null,
    google_desktop_client_id: text("google_desktop_client_id", "googleDesktopClientId"),
    google_desktop_client_secret: text("google_desktop_client_secret", "googleDesktopClientSecret"),
    google_web_client_id: text("google_web_client_id", "googleWebClientId"),
  };
  if (!/^[A-Za-z0-9-]{1,64}$/.test(config.project_id)) throw new Error("projectId is missing or invalid");
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(config.api_key)) throw new Error("apiKey is missing or invalid");
  // The emulator switches sync to plain HTTP: it may only point at this computer.
  if (config.emulator_host && !["127.0.0.1", "localhost", "::1", "[::1]"].includes(config.emulator_host)) {
    throw new Error("emulatorHost must be 127.0.0.1 or localhost");
  }
  for (const id of [config.google_web_client_id, config.google_desktop_client_id]) {
    if (id && !/^[A-Za-z0-9._-]{1,256}$/.test(id)) throw new Error("OAuth client id is invalid");
  }
  return config;
}

/** Decodes a JWT payload without verifying it (Firebase verifies the signature server-side; we only check our nonce). */
export function jwtPayload(token: string): Record<string, unknown> {
  const part = token.split(".")[1];
  if (!part) throw new Error("malformed ID token");
  const base64 = part.replace(/-/g, "+").replace(/_/g, "/");
  const json = atob(base64 + "===".slice((base64.length + 3) % 4));
  return JSON.parse(json);
}

/** Extension pages (popup, approval window) vs. anything else. */
export function isExtensionPageSender(sender: chrome.runtime.MessageSender, extensionId: string): boolean {
  return sender.id === extensionId && typeof sender.url === "string" && sender.url.startsWith(`chrome-extension://${extensionId}/`);
}

/** The origin of a content-script sender, as reported by the browser (not by the page). */
export function contentSenderOrigin(sender: chrome.runtime.MessageSender, extensionId: string): string | null {
  if (sender.id !== extensionId || !sender.tab || typeof sender.url !== "string") return null;
  if (sender.url.startsWith("chrome-extension://")) return null;
  try {
    const origin = sender.origin ?? new URL(sender.url).origin;
    return origin === "null" ? null : origin;
  } catch {
    return null;
  }
}

export const emptySyncState = (): SyncState => ({
  configured: false,
  emulator: false,
  email: null,
  signedIn: false,
  syncing: false,
  lastSuccessAt: null,
  lastError: null,
  conflicts: 0,
  passwordChangedElsewhere: false,
});

export function isAuthError(message: string): boolean {
  return /sign in again|not signed in|Unauthenticated/i.test(message);
}
