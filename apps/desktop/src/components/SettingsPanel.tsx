import { useEffect, useState } from "react";
import { api, type AppStatus, errorMessage, type ImportSummary } from "../api";
import { Modal, PasswordField } from "./Common";
import { SyncPanel } from "./SyncPanel";

export type SettingsTab = "security" | "sync" | "data" | "autotype" | "diagnostics";

const TABS: { id: SettingsTab; label: string }[] = [
  { id: "security", label: "Security" },
  { id: "sync", label: "Sync" },
  { id: "data", label: "Import & backup" },
  { id: "autotype", label: "Auto-type" },
  { id: "diagnostics", label: "Diagnostics" },
];

const TIMEOUT_OPTIONS = [
  { label: "1 minute", seconds: 60 },
  { label: "5 minutes", seconds: 300 },
  { label: "15 minutes", seconds: 900 },
  { label: "30 minutes", seconds: 1800 },
];

export function SettingsPanel({
  status,
  initialTab,
  onClose,
  onStatusChange,
}: {
  status: AppStatus;
  initialTab: SettingsTab;
  onClose: () => void;
  onStatusChange: (notice?: string) => void;
}) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  return (
    <Modal title="Settings" onClose={onClose} wide>
      <div className="tab-row">
        {TABS.map((t) => (
          <button key={t.id} type="button" className={tab === t.id ? "tab active" : "tab"} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>
      {tab === "security" && <SecuritySettings status={status} onStatusChange={onStatusChange} />}
      {tab === "sync" && <SyncPanel status={status} onStatusChange={onStatusChange} />}
      {tab === "data" && <DataSettings />}
      {tab === "autotype" && <AutotypeHelp />}
      {tab === "diagnostics" && <DiagnosticsPanel />}
    </Modal>
  );
}

function SecuritySettings({ status, onStatusChange }: { status: AppStatus; onStatusChange: (notice?: string) => void }) {
  const [autoLockSeconds, setAutoLockSeconds] = useState(300);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [passwordMessage, setPasswordMessage] = useState<string | null>(null);

  useEffect(() => {
    api.getAutoLockSeconds().then(setAutoLockSeconds).catch(() => {});
  }, []);

  async function toggleQuickUnlock() {
    setError(null);
    setBusy(true);
    try {
      if (status.quick_unlock_enabled) await api.disableQuickUnlock();
      else await api.enableQuickUnlock();
      onStatusChange();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function changePassword(e: React.FormEvent) {
    e.preventDefault();
    setPasswordMessage(null);
    setError(null);
    if (next !== confirm) {
      setError("New passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await api.changeMasterPassword(current, next);
      setCurrent("");
      setNext("");
      setConfirm("");
      setPasswordMessage(
        status.active_is_account
          ? "Master password changed. Your other devices switch to it after their next sync."
          : "Master password changed.",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <label>
        Lock automatically after inactivity
        <select
          value={autoLockSeconds}
          onChange={async (e) => {
            const seconds = Number(e.target.value);
            setAutoLockSeconds(seconds);
            await api.setAutoLockSeconds(seconds);
          }}
        >
          {TIMEOUT_OPTIONS.map((opt) => (
            <option key={opt.seconds} value={opt.seconds}>
              {opt.label}
            </option>
          ))}
        </select>
      </label>

      <div>
        <label className="checkbox-row">
          <input type="checkbox" checked={status.quick_unlock_enabled} onChange={toggleQuickUnlock} disabled={busy || !status.quick_unlock_isolated} />
          Quick unlock on this PC (Windows account protection, DPAPI)
        </label>
        <p className="muted small">
          {status.quick_unlock_isolated
            ? "DPAPI is tied to your Windows login, not to PassAway. Anyone who can sign in to this Windows account can quick-unlock — leave this off on a shared Windows account."
            : "Unavailable: several vaults live in this Windows account, and DPAPI can't keep them apart. Give each person their own Windows account to use quick unlock."}
        </p>
      </div>

      <form className="card inset" onSubmit={changePassword}>
        <h2>Change master password</h2>
        <label>
          Current password
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} />
        </label>
        <label>
          New password
          <PasswordField value={next} onChange={setNext} />
        </label>
        <label>
          Confirm new password
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {passwordMessage && <div className="success">{passwordMessage}</div>}
        <button type="submit" disabled={busy || !current || !next}>
          {busy ? "Working…" : "Change password"}
        </button>
      </form>
      {error && <div className="error">{error}</div>}
    </div>
  );
}

function summaryText(summary: ImportSummary): string {
  const parts = [`Imported ${summary.imported} item(s).`];
  if (summary.duplicates) parts.push(`${summary.duplicates} already in the vault were skipped.`);
  if (summary.skipped.length) parts.push(`${summary.skipped.length} entries couldn't be imported.`);
  return parts.join(" ");
}

function DataSettings() {
  const [message, setMessage] = useState<string | null>(null);
  const [skipped, setSkipped] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [backupPassword, setBackupPassword] = useState("");
  const [csvPassword, setCsvPassword] = useState("");

  async function run(action: () => Promise<void>) {
    setMessage(null);
    setError(null);
    setSkipped([]);
    setBusy(true);
    try {
      await action();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <section>
        <h2>Import from another password manager</h2>
        <p className="muted small">
          Bitwarden (unencrypted .json, including passkeys), Chrome/Edge (.csv), KeePass 2 / KeePassXC (.xml or .csv) and most
          other CSV exports. Items already in the vault are skipped.
        </p>
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            run(async () => {
              const summary = await api.importFile();
              if (!summary) return;
              setMessage(`${summaryText(summary)} Delete the export file now: it contains your passwords in plain text.`);
              setSkipped(summary.skipped);
            })
          }
        >
          Choose export file…
        </button>
      </section>

      <section>
        <h2>Encrypted backup</h2>
        <p className="muted small">
          A single file with your items, still encrypted. Opening it needs the master password that was current when it was
          made. It's safe from casual snooping, but store it deliberately — not in a folder that silently syncs everywhere.
        </p>
        <div className="button-row left">
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() =>
              run(async () => {
                if (await api.exportEncryptedFile()) setMessage("Encrypted backup saved.");
              })
            }
          >
            Export encrypted backup…
          </button>
        </div>
        <label>
          Restore from a backup (items are added, duplicates skipped)
          <div className="input-with-buttons">
            <input type="password" placeholder="Master password of the backup" value={backupPassword} onChange={(e) => setBackupPassword(e.target.value)} />
            <button
              type="button"
              className="secondary"
              disabled={busy || !backupPassword}
              onClick={() =>
                run(async () => {
                  const summary = await api.importEncryptedFile(backupPassword);
                  if (!summary) return;
                  setMessage(summaryText(summary));
                  setBackupPassword("");
                })
              }
            >
              Choose backup…
            </button>
          </div>
        </label>
      </section>

      <section>
        <h2>Move to another password manager</h2>
        <p className="muted small">
          A readable CSV file (Bitwarden's column layout, which Bitwarden, KeePassXC and 1Password import). Anyone who opens this
          file sees every password, so save it somewhere you control and delete it once the other manager has imported it.
          Passkeys can't be exported — create them again in the new manager.
        </p>
        <label>
          Master password
          <div className="input-with-buttons">
            <input type="password" placeholder="Master password" value={csvPassword} onChange={(e) => setCsvPassword(e.target.value)} />
            <button
              type="button"
              className="secondary"
              disabled={busy || !csvPassword}
              onClick={() =>
                run(async () => {
                  const saved = await api.exportCsvFile(csvPassword);
                  setCsvPassword("");
                  if (saved) setMessage("CSV saved. It contains your passwords in plain text — delete it after importing.");
                })
              }
            >
              Export passwords as CSV…
            </button>
          </div>
        </label>
      </section>

      {busy && <div className="muted">Working…</div>}
      {message && <div className="success">{message}</div>}
      {skipped.length > 0 && (
        <details>
          <summary>Not imported ({skipped.length})</summary>
          <ul className="small">
            {skipped.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </details>
      )}
      {error && <div className="error">{error}</div>}
    </div>
  );
}

function DiagnosticsPanel() {
  const [report, setReport] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  async function show() {
    setError(null);
    setCopied(false);
    try {
      setReport(await api.diagnosticReport());
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="stack">
      <p>
        Found a bug? Share this report instead of screenshots. It lists versions, settings, item counts and sync errors — never
        your master password, recovery words, item names, usernames, passwords, URLs or notes.
      </p>
      <p className="muted small">
        Nobody helping you — support, a developer or an AI assistant — ever needs your master password, recovery words or a
        password from the vault. PassAway's window is hidden from screenshots and screen sharing for the same reason.
      </p>
      <div className="button-row left">
        <button type="button" onClick={show}>
          {report ? "Refresh report" : "Show report"}
        </button>
        {report && (
          <button
            type="button"
            className="secondary"
            onClick={async () => {
              await api.copyToClipboard(report);
              setCopied(true);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        )}
      </div>
      {report && <textarea readOnly rows={16} value={report} style={{ fontFamily: "monospace", width: "100%" }} />}
      {error && <div className="error">{error}</div>}
    </div>
  );
}

function AutotypeHelp() {
  return (
    <div className="stack">
      <p>
        Auto-type fills a login into any Windows app or browser: open the login in PassAway, click <strong>Set for auto-type</strong>,
        click into the username field of the target window, then press <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>\</kbd>.
      </p>
      <p className="muted small">
        PassAway types the username, Tab and the password. To make keyloggers' job harder, part of the characters go through the
        clipboard instead of keystrokes (and the clipboard is wiped right after). If the focused window changes while typing,
        auto-type stops instead of sending your password somewhere else.
      </p>
    </div>
  );
}
