import { useState } from "react";
import { api } from "../api";

export function InitScreen({ onCreated }: { onCreated: (mnemonic: string) => void }) {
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
      const mnemonic = await api.initVault(password);
      onCreated(mnemonic);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="centered-screen">
      <form className="card" onSubmit={handleSubmit}>
        <h1>Create your vault</h1>
        <p className="muted">
          Choose a strong master password. It never leaves this device and is never sent anywhere — if you forget
          it, only your recovery kit (shown once, right after this) can get you back in.
        </p>
        <label>
          Master password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </label>
        <label>
          Confirm password
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {error && <div className="error">{error}</div>}
        <button type="submit" disabled={busy}>
          {busy ? "Creating…" : "Create vault"}
        </button>
      </form>
    </div>
  );
}
