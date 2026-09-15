import { useEffect, useState, type ReactNode } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api, errorMessage, type ItemDetail, type TotpCode } from "../api";
import { CopyButton } from "./Common";

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field-row">
      <span className="field-label">{label}</span>
      {children}
    </div>
  );
}

function SecretValue({ value, format }: { value: string; format?: (v: string) => string }) {
  const [shown, setShown] = useState(false);
  useEffect(() => setShown(false), [value]);
  return (
    <>
      <span className="field-value mono">{shown ? (format ? format(value) : value) : "•".repeat(Math.min(16, Math.max(8, value.length)))}</span>
      <button type="button" className="secondary" onClick={() => setShown((v) => !v)}>
        {shown ? "Hide" : "Show"}
      </button>
      <CopyButton value={value} />
    </>
  );
}

function webUrl(url: string): string | null {
  const candidate = url.includes("://") ? url : `https://${url}`;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function TotpDisplay({ id }: { id: string }) {
  const [code, setCode] = useState<TotpCode | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      try {
        const next = await api.totpCode(id);
        if (!cancelled) {
          setCode(next);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      }
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [id]);

  if (error) return <span className="error inline">{error}</span>;
  if (!code) return <span className="muted">…</span>;
  const grouped = code.code.length === 6 ? `${code.code.slice(0, 3)} ${code.code.slice(3)}` : code.code;
  return (
    <>
      <span className="field-value mono totp">
        {grouped}
        <span className="totp-timer" title={`${code.remaining_seconds}s left`}>
          <span className="totp-timer-bar" style={{ width: `${(code.remaining_seconds / code.period) * 100}%` }} />
        </span>
      </span>
      <CopyButton value={code.code} />
    </>
  );
}

function Actions({ children }: { children: ReactNode }) {
  return <div className="button-row">{children}</div>;
}

export function ItemDetailView({
  detail,
  armed,
  onArm,
  onEdit,
  onDelete,
}: {
  detail: ItemDetail;
  armed: boolean;
  onArm: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const updated = <p className="muted small">Last changed {new Date(detail.updated_at * 1000).toLocaleString()}</p>;
  const editDelete = (
    <>
      <button type="button" className="secondary" onClick={onEdit}>
        Edit
      </button>
      <button type="button" className="danger" onClick={onDelete}>
        Delete
      </button>
    </>
  );

  switch (detail.kind) {
    case "login": {
      const link = detail.url ? webUrl(detail.url) : null;
      return (
        <div className="detail-card">
          <h2>{detail.title}</h2>
          <Field label="Username">
            <span className="field-value">{detail.username}</span>
            {detail.username && <CopyButton value={detail.username} />}
          </Field>
          <Field label="Password">
            <SecretValue value={detail.password} />
          </Field>
          {detail.totp_secret && (
            <Field label="2FA code">
              <TotpDisplay id={detail.id} />
            </Field>
          )}
          {detail.url && (
            <Field label="Website">
              <span className="field-value">{detail.url}</span>
              {link && (
                <button type="button" className="secondary" onClick={() => openUrl(link)}>
                  Open
                </button>
              )}
            </Field>
          )}
          {detail.notes && (
            <Field label="Notes">
              <span className="field-value pre">{detail.notes}</span>
            </Field>
          )}
          {armed && (
            <p className="muted small">
              Armed for one use within 2 minutes. Switch to the target window, click into the username field, then press <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>\</kbd>.
            </p>
          )}
          <Actions>
            <button type="button" className="secondary" onClick={onArm}>
              {armed ? "Armed for auto-type ✓" : "Set for auto-type"}
            </button>
            {editDelete}
          </Actions>
          {updated}
        </div>
      );
    }
    case "note":
      return (
        <div className="detail-card">
          <h2>{detail.title}</h2>
          <div className="note-content pre">{detail.content}</div>
          <Actions>
            <CopyButton value={detail.content} label="Copy text" />
            {editDelete}
          </Actions>
          {updated}
        </div>
      );
    case "card":
      return (
        <div className="detail-card">
          <h2>{detail.title}</h2>
          <Field label="Cardholder">
            <span className="field-value">{detail.cardholder_name}</span>
          </Field>
          <Field label="Number">
            <SecretValue value={detail.number} format={(v) => v.replace(/(\d{4})(?=\d)/g, "$1 ")} />
          </Field>
          <Field label="Expiry">
            <span className="field-value">{detail.expiry}</span>
          </Field>
          <Field label="CVV">
            <SecretValue value={detail.cvv} />
          </Field>
          {detail.notes && (
            <Field label="Notes">
              <span className="field-value pre">{detail.notes}</span>
            </Field>
          )}
          <Actions>{editDelete}</Actions>
          {updated}
        </div>
      );
    case "passkey":
      return (
        <div className="detail-card">
          <h2>{detail.rp_id}</h2>
          <Field label="Account">
            <span className="field-value">{detail.username ?? "—"}</span>
          </Field>
          <Field label="Created">
            <span className="field-value">{detail.created_at ? new Date(detail.created_at * 1000).toLocaleString() : "—"}</span>
          </Field>
          <p className="muted small">
            Passkeys sign in through the PassAway Chrome extension and Android app. The private key never leaves the encrypted
            vault and is never shown.
          </p>
          <Actions>
            <button type="button" className="danger" onClick={onDelete}>
              Delete
            </button>
          </Actions>
          {updated}
        </div>
      );
  }
}
