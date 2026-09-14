import { useEffect, useState } from "react";
import { api } from "../api";

export function UnlockScreen({ onUnlocked, onWantRecover }: { onUnlocked: () => void; onWantRecover: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [quickUnlockAvailable, setQuickUnlockAvailable] = useState(false);

  useEffect(() => {
    api.dpapiQuickUnlockAvailable().then(setQuickUnlockAvailable).catch(() => {});
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.unlock(password);
      onUnlocked();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleQuickUnlock() {
    setError(null);
    setBusy(true);
    try {
      await api.quickUnlockWithDpapi();
      onUnlocked();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="centered-screen">
      <form className="card" onSubmit={handleSubmit}>
        <h1>Unlock your vault</h1>
        <label>
          Master password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </label>
        {error && <div className="error">{error}</div>}
        <button type="submit" disabled={busy}>
          {busy ? "Unlocking…" : "Unlock"}
        </button>
        {quickUnlockAvailable && (
          <button type="button" className="secondary" onClick={handleQuickUnlock} disabled={busy}>
            Quick unlock (this device)
          </button>
        )}
        <button type="button" className="link" onClick={onWantRecover}>
          Forgot your master password?
        </button>
      </form>
    </div>
  );
}
