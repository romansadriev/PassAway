import { useState } from "react";
import { api } from "../api";

export function RecoverScreen({ onRecovered, onCancel }: { onRecovered: () => void; onCancel: () => void }) {
  const [mnemonic, setMnemonic] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    if (password.length < 8) {
      setError("Master password must be at least 8 characters.");
      return;
    }
    setBusy(true);
    try {
      await api.recoverWithKit(mnemonic.trim(), password);
      onRecovered();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="centered-screen">
      <form className="card wide" onSubmit={handleSubmit}>
        <h1>Recover your vault</h1>
        <p className="muted">Enter your 12 recovery words, separated by spaces, then choose a new master password.</p>
        <label>
          Recovery words
          <textarea rows={3} value={mnemonic} onChange={(e) => setMnemonic(e.target.value)} autoFocus />
        </label>
        <label>
          New master password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label>
          Confirm new password
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {error && <div className="error">{error}</div>}
        <div className="button-row">
          <button type="button" className="secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" disabled={busy}>
            {busy ? "Recovering…" : "Reset master password"}
          </button>
        </div>
      </form>
    </div>
  );
}
