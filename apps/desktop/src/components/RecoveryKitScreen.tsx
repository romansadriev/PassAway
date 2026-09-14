import { useState } from "react";

export function RecoveryKitScreen({ mnemonic, onDone }: { mnemonic: string; onDone: () => void }) {
  const [confirmed, setConfirmed] = useState(false);
  const words = mnemonic.split(" ");

  return (
    <div className="centered-screen">
      <div className="card wide">
        <h1>Your recovery kit</h1>
        <p className="muted">
          Write these {words.length} words down on paper and store them somewhere safe and offline. This is the{" "}
          <strong>only</strong> copy — it will not be shown again. Anyone with these words gets full access to your
          vault, same as your master password.
        </p>
        <div className="recovery-words">
          {words.map((word, i) => (
            <div key={i} className="recovery-word">
              <span className="recovery-word-index">{i + 1}</span>
              {word}
            </div>
          ))}
        </div>
        <label className="checkbox-row">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          I've written these words down and stored them safely
        </label>
        <button disabled={!confirmed} onClick={onDone}>
          Continue to my vault
        </button>
      </div>
    </div>
  );
}
