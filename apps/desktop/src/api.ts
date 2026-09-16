import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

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
  | {
      kind: "login";
      id: string;
      title: string;
      username: string;
      password: string;
      url: string | null;
      totp_secret: string | null;
      notes: string | null;
      updated_at: number;
    }
  | { kind: "note"; id: string; title: string; content: string; updated_at: number }
  | {
      kind: "card";
      id: string;
      title: string;
      cardholder_name: string;
      number: string;
      expiry: string;
      cvv: string;
      notes: string | null;
      updated_at: number;
    }
  | { kind: "passkey"; id: string; rp_id: string; username: string | null; credential_id: string; created_at: number; updated_at: number };

export type ItemInput =
  | { kind: "login"; title: string; username: string; password: string; url: string | null; totp_secret: string | null; notes: string | null }
  | { kind: "note"; title: string; content: string }
  | { kind: "card"; title: string; cardholder_name: string; number: string; expiry: string; cvv: string; notes: string | null };

export interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
}

export interface PasswordPolicyInput {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
}

export interface ProfileInfo {
  id: string;
  label: string;
  kind: "local" | "account";
  email: string | null;
  has_vault: boolean;
}

export interface AppStatus {
  profiles: ProfileInfo[];
  active_profile: string;
  active_is_account: boolean;
  vault_exists: boolean;
  unlocked: boolean;
  local_vault_exists: boolean;
  sync_configured: boolean;
  emulator: boolean;
  quick_unlock_enabled: boolean;
  quick_unlock_isolated: boolean;
}

export interface ImportSummary {
  imported: number;
  duplicates: number;
  skipped: string[];
}

export interface FirebaseConfig {
  project_id: string;
  api_key: string;
  emulator_host: string | null;
  google_desktop_client_id: string | null;
  google_desktop_client_secret: string | null;
  google_web_client_id: string | null;
}

export type ConflictKind = "BothEdited" | "EditedLocallyDeletedRemotely" | "DeletedLocallyEditedRemotely";

export interface ConflictView {
  item_id: string;
  copy_id: string | null;
  title: string;
  kind: ConflictKind;
}

export interface SyncStatus {
  syncing: boolean;
  last_success_at: number | null;
  last_error: string | null;
  needs_sign_in: boolean;
  last_pulled: number;
  last_pushed: number;
  conflicts: ConflictView[];
  password_changed_elsewhere: boolean;
}

export interface ConnectResult {
  profile_id: string;
  email: string | null;
  next: "unlock" | "migrated" | "create";
  local_vault_exists: boolean;
}

export const api = {
  appStatus: () => invoke<AppStatus>("app_status"),
  switchProfile: (id: string) => invoke<void>("switch_profile", { id }),

  initVault: (password: string) => invoke<string>("init_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  lock: () => invoke<void>("lock"),
  recoverWithKit: (mnemonic: string, newPassword: string) => invoke<void>("recover_with_kit", { mnemonic, newPassword }),
  changeMasterPassword: (current: string, newPassword: string) => invoke<void>("change_master_password", { current, newPassword }),

  listItems: () => invoke<ItemSummary[]>("list_items"),
  getItem: (id: string) => invoke<ItemDetail>("get_item", { id }),
  addItem: (input: ItemInput) => invoke<string>("add_item", { input }),
  updateItem: (id: string, input: ItemInput) => invoke<void>("update_item", { id, input }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  totpCode: (id: string) => invoke<TotpCode>("totp_code", { id }),

  generatePassword: (input: PasswordPolicyInput) => invoke<string>("generate_password_cmd", { input }),
  generatePassphrase: (wordCount: number) => invoke<string>("generate_passphrase_cmd", { wordCount }),
  copyToClipboard: (text: string) => invoke<void>("copy_to_clipboard", { text }),

  getAutoLockSeconds: () => invoke<number>("get_auto_lock_seconds"),
  setAutoLockSeconds: (seconds: number) => invoke<void>("set_auto_lock_seconds", { seconds }),

  enableQuickUnlock: () => invoke<void>("enable_quick_unlock"),
  disableQuickUnlock: () => invoke<void>("disable_quick_unlock"),
  quickUnlock: () => invoke<void>("quick_unlock"),

  setAutotypeSelection: (id: string) => invoke<void>("set_autotype_selection", { id }),

  // File dialogs run in the Rust backend; the UI never handles file paths.
  importFile: () => invoke<ImportSummary | null>("import_file"),
  importEncryptedFile: (password: string) => invoke<ImportSummary | null>("import_encrypted_file", { password }),
  exportEncryptedFile: () => invoke<boolean>("export_encrypted_file"),
  /** Readable CSV for another password manager; needs the master password again. */
  exportCsvFile: (password: string) => invoke<boolean>("export_csv_file", { password }),

  getSyncConfig: () => invoke<FirebaseConfig | null>("get_sync_config"),
  setSyncConfig: (configJson: string) => invoke<FirebaseConfig>("set_sync_config", { configJson }),
  clearSyncConfig: () => invoke<void>("clear_sync_config"),
  syncStatus: () => invoke<SyncStatus>("sync_status"),
  syncNow: () => invoke<void>("sync_now"),
  dismissSyncNotices: () => invoke<void>("dismiss_sync_notices"),
  signIn: (emulatorEmail: string | null) => invoke<ConnectResult>("sign_in", { emulatorEmail }),
  mergeLocalVault: (localPassword: string) => invoke<ImportSummary>("merge_local_vault", { localPassword }),
  signOut: (profileId: string, force: boolean) => invoke<void>("sign_out", { profileId, force }),

  /** Versions, settings, counts and sync errors for a bug report; no item contents. */
  diagnosticReport: () => invoke<string>("diagnostic_report"),
};

export function errorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

export type BackendEvent = "vault-locked" | "vault-changed" | "sync-status";

/** Subscribes to a backend event; returns an unsubscribe function usable as a React effect cleanup. */
export function onBackendEvent(name: BackendEvent, handler: () => void): () => void {
  let unlisten: UnlistenFn | null = null;
  let disposed = false;
  listen(name, () => handler()).then((u) => {
    if (disposed) u();
    else unlisten = u;
  });
  return () => {
    disposed = true;
    unlisten?.();
  };
}

export function formatAgo(unixSeconds: number): string {
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - unixSeconds);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return new Date(unixSeconds * 1000).toLocaleDateString();
}
