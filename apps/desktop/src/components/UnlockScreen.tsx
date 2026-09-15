import { useState } from "react";
import { api, type AppStatus, errorMessage } from "../api";
import { ProfileSwitcher } from "./Common";

export function UnlockScreen({
  status,
  notice,
  onUnlocked,
  onWantRecover,
  onStatusChange,
}: {
  status: AppStatus;
  notice: string | null;
  onUnlocked: () => void;
  onWantRecover: () => void;
  onStatusChange: (notice?: string) => void;
}) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const active = status.profiles.find((p) => p.id === status.active_profile);

  async function run(action: () => Promise<void>) {
    setError(null);
    setBusy(true);
    try {
      await action();
      onUnlocked();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="centered-screen">
      <div className="welcome">
        <div className="brand">PassAway</div>
        {notice && <div className="notice">{notice}</div>}
        <form
          className="card"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => api.unlock(password));
          }}
        >
          <h1>Unlock your vault</h1>
          {active && status.profiles.length === 1 && active.kind === "account" && <p className="muted">{active.label}</p>}
          <ProfileSwitcher status={status} onChanged={onStatusChange} />
          <label>
            Master password
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
          </label>
          {error && <div className="error">{error}</div>}
          <button type="submit" disabled={busy || password.length === 0}>
            {busy ? "Unlocking…" : "Unlock"}
          </button>
          {status.quick_unlock_enabled && (
            <button type="button" className="secondary" onClick={() => run(api.quickUnlock)} disabled={busy}>
              Quick unlock (this PC)
            </button>
          )}
          <button type="button" className="link" onClick={onWantRecover}>
            Forgot your master password?
          </button>
        </form>
      </div>
    </div>
  );
}
