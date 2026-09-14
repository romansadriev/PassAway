import { useState } from "react";
import { api, LoginInput } from "../api";
import { GeneratorPanel } from "./GeneratorPanel";

export function LoginForm({
  initial,
  onSaved,
  onCancel,
}: {
  initial?: LoginInput & { id: string };
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [username, setUsername] = useState(initial?.username ?? "");
  const [password, setPassword] = useState(initial?.password ?? "");
  const [url, setUrl] = useState(initial?.url ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [showGenerator, setShowGenerator] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }
    setBusy(true);
    const input: LoginInput = { title, username, password, url: url || null, notes: notes || null };
    try {
      if (initial) {
        await api.updateLogin(initial.id, input);
      } else {
        await api.addLogin(input);
      }
      onSaved();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onCancel}>
      <form className="card wide" onClick={(e) => e.stopPropagation()} onSubmit={handleSubmit}>
        <h1>{initial ? "Edit login" : "New login"}</h1>
        <label>
          Title
          <input value={title} onChange={(e) => setTitle(e.target.value)} autoFocus />
        </label>
        <label>
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          Password
          <div className="input-with-buttons">
            <input type={showPassword ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} />
            <button type="button" className="secondary" onClick={() => setShowPassword((v) => !v)}>
              {showPassword ? "Hide" : "Show"}
            </button>
            <button type="button" className="secondary" onClick={() => setShowGenerator(true)}>
              Generate
            </button>
          </div>
        </label>
        <label>
          URL
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" />
        </label>
        <label>
          Notes
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </label>
        {error && <div className="error">{error}</div>}
        <div className="button-row">
          <button type="button" className="secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
      {showGenerator && (
        <GeneratorPanel
          onUse={(generated) => setPassword(generated)}
          onClose={() => setShowGenerator(false)}
        />
      )}
    </div>
  );
}
