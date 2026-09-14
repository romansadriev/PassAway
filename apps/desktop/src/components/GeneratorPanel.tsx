import { useEffect, useState } from "react";
import { api } from "../api";

export function GeneratorPanel({ onUse, onClose }: { onUse?: (password: string) => void; onClose: () => void }) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [wordCount, setWordCount] = useState(6);
  const [value, setValue] = useState("");

  async function regenerate() {
    const result =
      mode === "password"
        ? await api.generatePassword({ length, lowercase, uppercase, digits, symbols })
        : await api.generatePassphrase(wordCount);
    setValue(result);
  }

  useEffect(() => {
    regenerate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, length, lowercase, uppercase, digits, symbols, wordCount]);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="card wide" onClick={(e) => e.stopPropagation()}>
        <h1>Generate a password</h1>
        <div className="tab-row">
          <button className={mode === "password" ? "tab active" : "tab"} onClick={() => setMode("password")}>
            Password
          </button>
          <button className={mode === "passphrase" ? "tab active" : "tab"} onClick={() => setMode("passphrase")}>
            Passphrase
          </button>
        </div>

        <div className="generated-value">
          <code>{value}</code>
          <button type="button" onClick={() => api.copyToClipboard(value)}>
            Copy
          </button>
        </div>

        {mode === "password" ? (
          <>
            <label>
              Length: {length}
              <input type="range" min={8} max={64} value={length} onChange={(e) => setLength(Number(e.target.value))} />
            </label>
            <label className="checkbox-row">
              <input type="checkbox" checked={lowercase} onChange={(e) => setLowercase(e.target.checked)} /> lowercase (a-z)
            </label>
            <label className="checkbox-row">
              <input type="checkbox" checked={uppercase} onChange={(e) => setUppercase(e.target.checked)} /> UPPERCASE (A-Z)
            </label>
            <label className="checkbox-row">
              <input type="checkbox" checked={digits} onChange={(e) => setDigits(e.target.checked)} /> digits (0-9)
            </label>
            <label className="checkbox-row">
              <input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} /> symbols (!#$…)
            </label>
          </>
        ) : (
          <label>
            Words: {wordCount}
            <input type="range" min={3} max={10} value={wordCount} onChange={(e) => setWordCount(Number(e.target.value))} />
          </label>
        )}

        <div className="button-row">
          <button type="button" className="secondary" onClick={regenerate}>
            Regenerate
          </button>
          {onUse && (
            <button
              type="button"
              onClick={() => {
                onUse(value);
                onClose();
              }}
            >
              Use this password
            </button>
          )}
          <button type="button" className="secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
