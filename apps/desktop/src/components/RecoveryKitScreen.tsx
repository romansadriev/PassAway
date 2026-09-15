import { useState } from "react";

export function RecoveryKitScreen({ mnemonic, onDone }: { mnemonic: string; onDone: () => void }) {
  const [confirmed, setConfirmed] = useState(false);
  const words = mnemonic.split(" ");

  return (
    <div className="centered-screen">
      <div className="card wide recovery-kit">
        <h1>Your recovery kit</h1>
        <p className="muted">
          Write these {words.length} words down on paper (or print this page) and store them somewhere safe and offline. This
          is the <strong>only</strong> copy — it will not be shown again. Anyone with these words gets full access to your
          vault, same as your master password.
        </p>
        <ol className="recovery-words">
          {words.map((word, i) => (
            <li key={i} className="recovery-word">
              <span className="recovery-word-index">{i + 1}</span>
              {word}
            </li>
          ))}
        </ol>
        <div className="no-print">
          <button type="button" className="secondary" onClick={() => window.print()}>
            Print
          </button>
          <label className="checkbox-row">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            I've written these words down and stored them safely
          </label>
          <button disabled={!confirmed} onClick={onDone}>
            Continue to my vault
          </button>
        </div>
      </div>
    </div>
  );
}
