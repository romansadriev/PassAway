import { useEffect, useState, type ReactNode } from "react";
import { api, type AppStatus, type ConnectResult, errorMessage } from "../api";

export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className={wide ? "card modal wide" : "card modal"} onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-label={title}>
        <div className="modal-header">
          <h1>{title}</h1>
          <button type="button" className="icon-button" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** A button that copies a secret (auto-cleared from the clipboard after 30 s) and briefly confirms. */
export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);
  return (
    <button
      type="button"
      className="secondary"
      onClick={async () => {
        await api.copyToClipboard(value);
        setCopied(true);
      }}
    >
      {copied ? "Copied ✓" : label}
    </button>
  );
}

export function connectNotice(result: ConnectResult): string {
  const who = result.email ?? "your account";
  switch (result.next) {
    case "unlock":
      return (
        `Signed in as ${who}. Enter that account's master password to unlock its vault.` +
        (result.local_vault_exists ? " Afterwards you can copy the items from this PC's local vault in Settings → Sync." : "")
      );
    case "migrated":
      return `This PC's vault is now connected to ${who}. Unlock it with your usual master password; it uploads on the first sync.`;
    case "create":
      return `Signed in as ${who}. This account has no vault yet: create one below.`;
  }
}

export function SignInButton({ status, onChanged, label }: { status: AppStatus; onChanged: (notice?: string) => void; label?: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [askEmail, setAskEmail] = useState(false);
  const [email, setEmail] = useState("");

  async function run(emulatorEmail: string | null) {
    setBusy(true);
    setError(null);
    try {
      const result = await api.signIn(emulatorEmail);
      onChanged(connectNotice(result));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (!status.sync_configured) return null;
  return (
    <div className="stack-tight">
      {askEmail ? (
        <form
          className="input-with-buttons"
          onSubmit={(e) => {
            e.preventDefault();
            run(email);
          }}
        >
          <input type="email" placeholder="test-user@example.com" value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
          <button type="submit" disabled={busy || !email.includes("@")}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
      ) : (
        <button type="button" disabled={busy} onClick={() => (status.emulator ? setAskEmail(true) : run(null))}>
          {busy ? "Finish signing in in your browser…" : (label ?? "Sign in with Google")}
        </button>
      )}
      {status.emulator && <p className="muted small">Emulator mode: any test email signs in to the local Firebase emulator.</p>}
      {error && <div className="error">{error}</div>}
    </div>
  );
}

export function ProfileSwitcher({ status, onChanged }: { status: AppStatus; onChanged: (notice?: string) => void }) {
  const [error, setError] = useState<string | null>(null);
  if (status.profiles.length < 2) return null;
  return (
    <label className="profile-switcher">
      Vault
      <select
        value={status.active_profile}
        onChange={async (e) => {
          setError(null);
          try {
            await api.switchProfile(e.target.value);
            onChanged("");
          } catch (err) {
            setError(errorMessage(err));
          }
        }}
      >
        {status.profiles.map((p) => (
          <option key={p.id} value={p.id}>
            {p.label}
            {p.has_vault ? "" : " (no vault yet)"}
          </option>
        ))}
      </select>
      {error && <div className="error">{error}</div>}
    </label>
  );
}

export function PasswordField({
  value,
  onChange,
  autoFocus,
  placeholder,
  ariaLabel,
}: {
  value: string;
  onChange: (value: string) => void;
  autoFocus?: boolean;
  placeholder?: string;
  /** Needed when the surrounding <label> also contains buttons. */
  ariaLabel?: string;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="input-with-buttons">
      <input
        aria-label={ariaLabel}
        type={visible ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoFocus={autoFocus}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
      />
      <button type="button" className="secondary" onClick={() => setVisible((v) => !v)}>
        {visible ? "Hide" : "Show"}
      </button>
    </div>
  );
}
