import { useCallback, useEffect, useState } from "react";
import { api, type AppStatus, errorMessage, formatAgo, onBackendEvent, type SyncStatus } from "../api";
import { SignInButton } from "./Common";

const EXAMPLE_CONFIG = `{
  "apiKey": "AIza…",
  "projectId": "your-project-id",
  "googleDesktopClientId": "123-abc.apps.googleusercontent.com",
  "googleDesktopClientSecret": "GOCSPX-…"
}`;

const EMULATOR_CONFIG = `{
  "project_id": "demo-passaway",
  "api_key": "emulator",
  "emulator_host": "127.0.0.1"
}`;

export function SyncSetup({ onSaved }: { onSaved: () => void }) {
  const [json, setJson] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSyncConfig()
      .then((config) => config && setJson(JSON.stringify(config, null, 2)))
      .catch(() => {});
  }, []);

  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        setError(null);
        try {
          await api.setSyncConfig(json);
          onSaved();
        } catch (err) {
          setError(errorMessage(err));
        }
      }}
    >
      <p className="muted small">
        Sync stores only encrypted data in your own Firebase project. Create it once by following <code>docs/SYNC-SETUP.md</code>{" "}
        (about 10 minutes), then paste its configuration here — the web config snippet from the Firebase console plus the
        Desktop OAuth client id and secret. None of these values are secret passwords.
      </p>
      <textarea rows={9} value={json} onChange={(e) => setJson(e.target.value)} placeholder={EXAMPLE_CONFIG} spellCheck={false} className="mono" />
      {error && <div className="error">{error}</div>}
      <div className="button-row">
        <button type="button" className="link" onClick={() => setJson(EMULATOR_CONFIG)}>
          Use local emulator (testing)
        </button>
        <button type="submit" disabled={!json.trim()}>
          Save sync settings
        </button>
      </div>
    </form>
  );
}

export function SyncPanel({ status, onStatusChange }: { status: AppStatus; onStatusChange: (notice?: string) => void }) {
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [editing, setEditing] = useState(false);
  const [localPassword, setLocalPassword] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setSync(await api.syncStatus());
    } catch {
      /* locked */
    }
  }, []);

  useEffect(() => {
    refresh();
    return onBackendEvent("sync-status", refresh);
  }, [refresh]);

  if (!status.sync_configured || editing) {
    return (
      <SyncSetup
        onSaved={() => {
          setEditing(false);
          onStatusChange();
        }}
      />
    );
  }

  const active = status.profiles.find((p) => p.id === status.active_profile);

  async function run(action: () => Promise<void>) {
    setMessage(null);
    setError(null);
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
      {status.active_is_account ? (
        <section className="stack-tight">
          <h2>{active?.label}</h2>
          <p className="small">
            {sync?.syncing
              ? "Syncing now…"
              : sync?.last_success_at
                ? `Last synced ${formatAgo(sync.last_success_at)} (${sync.last_pulled} received, ${sync.last_pushed} sent).`
                : "Not synced yet."}
          </p>
          {sync?.last_error && <div className="error">{sync.last_error}</div>}
          <div className="button-row left">
            <button type="button" onClick={() => run(async () => { await api.syncNow(); setMessage("Sync started."); })} disabled={busy || sync?.syncing}>
              Sync now
            </button>
          </div>
          {sync?.needs_sign_in && <SignInButton status={status} onChanged={onStatusChange} label="Sign in again" />}

          {status.local_vault_exists && (
            <div className="card inset">
              <h3>Copy items from this PC's local vault</h3>
              <p className="muted small">This PC also has a vault that isn't connected to any account. Copy its items into this account's vault (duplicates are skipped; the local vault stays as it is).</p>
              <div className="input-with-buttons">
                <input type="password" placeholder="Local vault's master password" value={localPassword} onChange={(e) => setLocalPassword(e.target.value)} />
                <button
                  type="button"
                  className="secondary"
                  disabled={busy || !localPassword}
                  onClick={() =>
                    run(async () => {
                      const summary = await api.mergeLocalVault(localPassword);
                      setLocalPassword("");
                      setMessage(`Copied ${summary.imported} item(s); ${summary.duplicates} were already there.`);
                    })
                  }
                >
                  Copy items
                </button>
              </div>
            </div>
          )}

          <button
            type="button"
            className="danger"
            disabled={busy}
            onClick={() =>
              run(async () => {
                if (!window.confirm("Sign out and remove this account's data from this PC? It stays in your account and on your other devices.")) return;
                try {
                  await api.signOut(status.active_profile, false);
                } catch (err) {
                  const text = errorMessage(err);
                  if (!text.includes("haven't synced") || !window.confirm(`${text}. Remove anyway and lose those changes?`)) throw err;
                  await api.signOut(status.active_profile, true);
                }
                onStatusChange("Signed out. This account's data was removed from this PC.");
              })
            }
          >
            Sign out of this account on this PC
          </button>
        </section>
      ) : (
        <section className="stack-tight">
          <h2>This vault is stored on this PC only</h2>
          <p className="muted small">
            Sign in with Google to sync it. If that account doesn't have a vault yet, this one is connected to it and uploaded
            (still encrypted). If the account already has a vault, PassAway switches to it and you can copy this PC's items
            into it afterwards.
          </p>
          <SignInButton status={status} onChanged={onStatusChange} />
        </section>
      )}

      {message && <div className="success">{message}</div>}
      {error && <div className="error">{error}</div>}

      <div className="button-row left">
        <button type="button" className="link" onClick={() => setEditing(true)}>
          Change sync settings
        </button>
        <button
          type="button"
          className="link"
          onClick={() =>
            run(async () => {
              if (!window.confirm("Turn off sync on this PC? Vaults already downloaded stay here, but stop syncing.")) return;
              await api.clearSyncConfig();
              onStatusChange();
            })
          }
        >
          Turn off sync on this PC
        </button>
      </div>
    </div>
  );
}
