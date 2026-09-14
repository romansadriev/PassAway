import { useEffect, useState } from "react";
import { api } from "../api";

const TIMEOUT_OPTIONS = [
  { label: "1 minute", seconds: 60 },
  { label: "5 minutes", seconds: 300 },
  { label: "15 minutes", seconds: 900 },
  { label: "30 minutes", seconds: 1800 },
];

export function SettingsPanel({ onClose }: { onClose: () => void }) {
  const [autoLockSeconds, setAutoLockSeconds] = useState(300);
  const [quickUnlockEnabled, setQuickUnlockEnabled] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.getAutoLockSeconds().then(setAutoLockSeconds).catch(() => {});
    api.dpapiQuickUnlockAvailable().then(setQuickUnlockEnabled).catch(() => {});
  }, []);

  async function handleTimeoutChange(seconds: number) {
    setAutoLockSeconds(seconds);
    await api.setAutoLockSeconds(seconds);
  }

  async function toggleQuickUnlock() {
    setError(null);
    setBusy(true);
    try {
      if (quickUnlockEnabled) {
        await api.disableDpapiQuickUnlock();
        setQuickUnlockEnabled(false);
      } else {
        await api.enableDpapiQuickUnlock();
        setQuickUnlockEnabled(true);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="card wide" onClick={(e) => e.stopPropagation()}>
        <h1>Settings</h1>

        <label>
          Auto-lock after inactivity
          <select value={autoLockSeconds} onChange={(e) => handleTimeoutChange(Number(e.target.value))}>
            {TIMEOUT_OPTIONS.map((opt) => (
              <option key={opt.seconds} value={opt.seconds}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>

        <label className="checkbox-row">
          <input type="checkbox" checked={quickUnlockEnabled} onChange={toggleQuickUnlock} disabled={busy} />
          Quick unlock on this device (Windows credentials, DPAPI)
        </label>
        <p className="muted small">
          DPAPI is tied to your Windows login, not to this app. If multiple people share one Windows account on this
          PC, quick-unlock gives no real isolation between them — use separate Windows accounts, or leave this off.
        </p>

        <p className="muted small">
          Auto-type hotkey: <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>\</kbd> — select an item and click "Set for auto-type"
          first, then focus the target field and press the hotkey.
        </p>

        {error && <div className="error">{error}</div>}
        <div className="button-row">
          <button type="button" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
