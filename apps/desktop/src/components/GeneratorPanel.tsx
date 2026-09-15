import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api";
import { CopyButton, Modal } from "./Common";

export function GeneratorPanel({ onUse, onClose }: { onUse?: (password: string) => void; onClose: () => void }) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [wordCount, setWordCount] = useState(6);
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  const regenerate = useCallback(async () => {
    setError(null);
    try {
      setValue(
        mode === "password" ? await api.generatePassword({ length, lowercase, uppercase, digits, symbols }) : await api.generatePassphrase(wordCount),
      );
    } catch (err) {
      setValue("");
      setError(errorMessage(err));
    }
  }, [mode, length, lowercase, uppercase, digits, symbols, wordCount]);

  useEffect(() => {
    regenerate();
  }, [regenerate]);

  return (
    <Modal title="Generate a password" onClose={onClose}>
      <div className="tab-row">
        <button type="button" className={mode === "password" ? "tab active" : "tab"} onClick={() => setMode("password")}>
          Password
        </button>
        <button type="button" className={mode === "passphrase" ? "tab active" : "tab"} onClick={() => setMode("passphrase")}>
          Passphrase
        </button>
      </div>

      <div className="generated-value">
        <code>{value}</code>
        {value && <CopyButton value={value} />}
      </div>
      {error && <div className="error">{error}</div>}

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
            disabled={!value}
            onClick={() => {
              onUse(value);
              onClose();
            }}
          >
            Use this password
          </button>
        )}
      </div>
    </Modal>
  );
}
