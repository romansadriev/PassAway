import { useState } from "react";
import { api, errorMessage, type ItemDetail, type ItemInput } from "../api";
import { Modal, PasswordField } from "./Common";
import { GeneratorPanel } from "./GeneratorPanel";

export type EditableKind = "login" | "note" | "card";

const TITLES: Record<EditableKind, [string, string]> = {
  login: ["New login", "Edit login"],
  note: ["New secure note", "Edit note"],
  card: ["New payment card", "Edit card"],
};

export function ItemForm({
  kind,
  initial,
  onSaved,
  onCancel,
}: {
  kind: EditableKind;
  initial?: ItemDetail;
  onSaved: (id: string) => void;
  onCancel: () => void;
}) {
  const login = initial?.kind === "login" ? initial : undefined;
  const note = initial?.kind === "note" ? initial : undefined;
  const card = initial?.kind === "card" ? initial : undefined;

  const [title, setTitle] = useState(login?.title ?? note?.title ?? card?.title ?? "");
  const [username, setUsername] = useState(login?.username ?? "");
  const [password, setPassword] = useState(login?.password ?? "");
  const [url, setUrl] = useState(login?.url ?? "");
  const [totp, setTotp] = useState(login?.totp_secret ?? "");
  const [notes, setNotes] = useState(login?.notes ?? card?.notes ?? "");
  const [content, setContent] = useState(note?.content ?? "");
  const [cardholder, setCardholder] = useState(card?.cardholder_name ?? "");
  const [number, setNumber] = useState(card?.number ?? "");
  const [expiry, setExpiry] = useState(card?.expiry ?? "");
  const [cvv, setCvv] = useState(card?.cvv ?? "");
  const [showGenerator, setShowGenerator] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function buildInput(): ItemInput {
    switch (kind) {
      case "login":
        return { kind, title, username, password, url: url || null, totp_secret: totp || null, notes: notes || null };
      case "note":
        return { kind, title, content };
      case "card":
        return { kind, title, cardholder_name: cardholder, number, expiry, cvv, notes: notes || null };
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }
    setBusy(true);
    try {
      if (initial) {
        await api.updateItem(initial.id, buildInput());
        onSaved(initial.id);
      } else {
        onSaved(await api.addItem(buildInput()));
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={TITLES[kind][initial ? 1 : 0]} onClose={onCancel} wide>
      <form onSubmit={handleSubmit} className="form">
        <label>
          Title
          <input value={title} onChange={(e) => setTitle(e.target.value)} autoFocus />
        </label>

        {kind === "login" && (
          <>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" spellCheck={false} />
            </label>
            <label>
              Password
              <div className="input-with-buttons">
                <PasswordField value={password} onChange={setPassword} ariaLabel="Password" />
                <button type="button" className="secondary" onClick={() => setShowGenerator(true)}>
                  Generate
                </button>
              </div>
            </label>
            <label>
              Website
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" spellCheck={false} />
            </label>
            <label>
              2FA secret (optional)
              <input value={totp} onChange={(e) => setTotp(e.target.value)} placeholder="Base32 secret or otpauth:// link" spellCheck={false} />
              <span className="muted small">
                Keeping the 2FA secret next to the password is convenient, but anyone who unlocks this vault then has both factors.
              </span>
            </label>
          </>
        )}

        {kind === "note" && (
          <label>
            Note
            <textarea rows={12} value={content} onChange={(e) => setContent(e.target.value)} />
          </label>
        )}

        {kind === "card" && (
          <>
            <label>
              Cardholder name
              <input value={cardholder} onChange={(e) => setCardholder(e.target.value)} />
            </label>
            <label>
              Card number
              <input value={number} onChange={(e) => setNumber(e.target.value)} inputMode="numeric" autoComplete="off" />
            </label>
            <div className="two-columns">
              <label>
                Expiry
                <input value={expiry} onChange={(e) => setExpiry(e.target.value)} placeholder="MM/YY" />
              </label>
              <label>
                CVV
                <input value={cvv} onChange={(e) => setCvv(e.target.value)} inputMode="numeric" autoComplete="off" />
              </label>
            </div>
          </>
        )}

        {kind !== "note" && (
          <label>
            Notes
            <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
          </label>
        )}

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
      {showGenerator && <GeneratorPanel onUse={setPassword} onClose={() => setShowGenerator(false)} />}
    </Modal>
  );
}
