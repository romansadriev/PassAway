import { useState } from "react";
import { api, errorMessage } from "../api";
import { PasswordField } from "./Common";

export function InitScreen({ title, onCreated }: { title: string; onCreated: (mnemonic: string) => void }) {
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
    if ([...password].length < 12) {
      setError("Master password must be at least 12 characters.");
      return;
    }
    setBusy(true);
    try {
      onCreated(await api.initVault(password));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={handleSubmit}>
      <h1>{title}</h1>
      <p className="muted">
        Choose a strong master password. It never leaves this device and is never sent anywhere — if you forget it, only
        your recovery kit (shown once, right after this) can get you back in.
      </p>
      <p className="muted small">Use at least 12 characters, ideally four or more unrelated words. PassAway rejects passwords that are easy to guess.</p>
      <label>
        Master password
        <PasswordField value={password} onChange={setPassword} autoFocus />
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
  );
}
