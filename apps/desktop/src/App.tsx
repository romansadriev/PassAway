import { useCallback, useEffect, useState } from "react";
import { api, type AppStatus, errorMessage, onBackendEvent } from "./api";
import { WelcomeScreen } from "./components/WelcomeScreen";
import { RecoveryKitScreen } from "./components/RecoveryKitScreen";
import { UnlockScreen } from "./components/UnlockScreen";
import { RecoverScreen } from "./components/RecoverScreen";
import { VaultView } from "./components/VaultView";
import "./App.css";

type Overlay = { kind: "recovery-words"; words: string } | { kind: "recover" } | null;

function App() {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [overlay, setOverlay] = useState<Overlay>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refresh = useCallback(async (nextNotice?: string) => {
    if (nextNotice !== undefined) setNotice(nextNotice);
    try {
      setStatus(await api.appStatus());
    } catch (err) {
      setNotice(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    refresh();
    return onBackendEvent("vault-locked", () => refresh());
  }, [refresh]);

  if (!status) {
    return <div className="centered-screen muted">Loading…</div>;
  }
  if (overlay?.kind === "recovery-words") {
    return (
      <RecoveryKitScreen
        mnemonic={overlay.words}
        onDone={() => {
          setOverlay(null);
          refresh("");
        }}
      />
    );
  }
  if (overlay?.kind === "recover") {
    return (
      <RecoverScreen
        onRecovered={() => {
          setOverlay(null);
          refresh("");
        }}
        onCancel={() => setOverlay(null)}
      />
    );
  }
  if (status.unlocked) {
    return <VaultView status={status} onStatusChange={refresh} />;
  }
  if (!status.vault_exists) {
    return (
      <WelcomeScreen
        status={status}
        notice={notice}
        onCreated={(words) => setOverlay({ kind: "recovery-words", words })}
        onStatusChange={refresh}
      />
    );
  }
  return (
    <UnlockScreen
      status={status}
      notice={notice}
      onUnlocked={() => refresh("")}
      onWantRecover={() => setOverlay({ kind: "recover" })}
      onStatusChange={refresh}
    />
  );
}

export default App;
