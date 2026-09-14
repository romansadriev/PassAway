import { invoke } from "@tauri-apps/api/core";

export interface ItemSummary {
  id: string;
  kind: "login" | "note" | "card" | "passkey";
  title: string;
  subtitle: string;
}

export type ItemDetail =
  | { kind: "login"; title: string; username: string; password: string; url: string | null; notes: string | null }
  | { kind: "note"; title: string; content: string }
  | { kind: "card"; title: string; cardholder_name: string; number: string; expiry: string; cvv: string; notes: string | null }
  | { kind: "passkey"; rp_id: string; username: string | null };

export interface LoginInput {
  title: string;
  username: string;
  password: string;
  url: string | null;
  notes: string | null;
}

export interface PasswordPolicyInput {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
}

export const api = {
  vaultExists: () => invoke<boolean>("vault_exists"),
  isUnlocked: () => invoke<boolean>("is_unlocked"),
  initVault: (password: string) => invoke<string>("init_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  lock: () => invoke<void>("lock"),

  listItems: () => invoke<ItemSummary[]>("list_items"),
  getItem: (id: string) => invoke<ItemDetail>("get_item", { id }),
  addLogin: (input: LoginInput) => invoke<string>("add_login", { input }),
  updateLogin: (id: string, input: LoginInput) => invoke<void>("update_login", { id, input }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),

  generatePassword: (input: PasswordPolicyInput) => invoke<string>("generate_password_cmd", { input }),
  generatePassphrase: (wordCount: number) => invoke<string>("generate_passphrase_cmd", { wordCount }),

  copyToClipboard: (text: string) => invoke<void>("copy_to_clipboard", { text }),

  getAutoLockSeconds: () => invoke<number>("get_auto_lock_seconds"),
  setAutoLockSeconds: (seconds: number) => invoke<void>("set_auto_lock_seconds", { seconds }),

  recoverWithKit: (mnemonic: string, newPassword: string) => invoke<void>("recover_with_kit", { mnemonic, newPassword: newPassword }),

  dpapiQuickUnlockAvailable: () => invoke<boolean>("dpapi_quick_unlock_available"),
  enableDpapiQuickUnlock: () => invoke<void>("enable_dpapi_quick_unlock"),
  disableDpapiQuickUnlock: () => invoke<void>("disable_dpapi_quick_unlock"),
  quickUnlockWithDpapi: () => invoke<void>("quick_unlock_with_dpapi"),

  setAutotypeSelection: (id: string) => invoke<void>("set_autotype_selection", { id }),
};
