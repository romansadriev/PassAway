// Message shapes between the popup / content scripts and the background
// service worker. The background decides what a sender may do from
// `chrome.runtime.MessageSender` (extension page vs. web page frame) — never
// from anything inside the message itself.

export type ItemKind = "login" | "note" | "card" | "passkey";

export interface ItemSummary {
  id: string;
  kind: ItemKind;
  title: string;
  subtitle: string;
  url: string | null;
  has_totp: boolean;
  updated_at: number;
}

export type ItemDetail =
  | { kind: "login"; id: string; title: string; username: string; password: string; url: string | null; totp_secret: string | null; notes: string | null; updated_at: number }
  | { kind: "note"; id: string; title: string; content: string; updated_at: number }
  | { kind: "card"; id: string; title: string; cardholder_name: string; number: string; expiry: string; cvv: string; notes: string | null; updated_at: number }
  | { kind: "passkey"; id: string; rp_id: string; username: string | null; credential_id: string; created_at: number; updated_at: number };

export type ItemInput =
  | { kind: "login"; title: string; username: string; password: string; url: string | null; totp_secret: string | null; notes: string | null }
  | { kind: "note"; title: string; content: string };

export interface LoginMatch {
  id: string;
  title: string;
  username: string;
  url: string | null;
  exact: boolean;
}

export interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
}

export interface ImportSummary {
  imported: number;
  duplicates: number;
  skipped: string[];
}

export interface SyncState {
  configured: boolean;
  emulator: boolean;
  email: string | null;
  signedIn: boolean;
  syncing: boolean;
  lastSuccessAt: number | null;
  lastError: string | null;
  conflicts: number;
  passwordChangedElsewhere: boolean;
}

export interface Status {
  state: "no-vault" | "locked" | "unlocked";
  pendingJoin: boolean;
  differentVault: boolean;
  autoLockMinutes: number;
  sync: SyncState;
}

export type SignInNext = "join" | "create" | "unlock" | "synced" | "different-vault";

export interface PasskeyRequestInfo {
  kind: "create" | "get";
  origin: string;
  rpId: string;
  userName: string | null;
  locked: boolean;
  /** The site demands user verification: the master password must be re-entered. */
  requiresVerification: boolean;
  candidates: { id: string; username: string | null }[];
}

export type PasskeyDecision =
  | { action: "create"; password?: string }
  | { action: "use"; itemId: string; password?: string }
  | { action: "native" }
  | { action: "cancel" };

export type PopupRequest =
  | { type: "status" }
  | { type: "create"; password: string }
  | { type: "unlock"; password: string }
  | { type: "lock" }
  | { type: "recover"; words: string; newPassword: string }
  | { type: "list" }
  | { type: "get"; id: string }
  | { type: "add"; input: ItemInput }
  | { type: "update"; id: string; input: ItemInput }
  | { type: "delete"; id: string }
  | { type: "totp"; id: string }
  | { type: "activeTabMatches" }
  | { type: "fillActiveTab"; id: string }
  | { type: "generatePassword"; length: number; symbols: boolean }
  | { type: "copied" }
  | { type: "importFile"; content: string }
  | { type: "exportEncrypted" }
  | { type: "exportCsv"; password: string }
  | { type: "setSyncConfig"; json: string }
  | { type: "clearSyncConfig" }
  | { type: "signIn"; emulatorEmail: string | null }
  | { type: "join"; password: string }
  | { type: "useAccountVault" }
  | { type: "signOut" }
  | { type: "syncNow" }
  | { type: "setAutoLock"; minutes: number }
  | { type: "diagnostics" }
  | { type: "passkeyRequestInfo"; requestId: string }
  | { type: "passkeyDecision"; requestId: string; decision: PasskeyDecision };

export type ContentRequest =
  | { type: "autofillMatches" }
  | { type: "autofillCredentials"; id: string }
  | { type: "webauthn"; kind: "create" | "get"; optionsJson: string };

/** Background → content script (top frame). */
export interface FillCommand {
  type: "fill";
  origin: string;
  username: string;
  password: string;
}

export type WebAuthnResult = { response: unknown } | { fallback: true } | { error: { name: string; message: string } };

export type Reply<T> = { ok: true; result: T } | { ok: false; error: string };
