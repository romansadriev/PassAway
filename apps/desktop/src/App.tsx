import { useEffect, useState } from "react";
import { api } from "./api";
import { InitScreen } from "./components/InitScreen";
import { RecoveryKitScreen } from "./components/RecoveryKitScreen";
import { UnlockScreen } from "./components/UnlockScreen";
import { RecoverScreen } from "./components/RecoverScreen";
import { VaultView } from "./components/VaultView";
import "./App.css";

type Screen = "loading" | "init" | "recovery-display" | "unlock" | "recover" | "vault";

function App() {
  const [screen, setScreen] = useState<Screen>("loading");
  const [pendingMnemonic, setPendingMnemonic] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      const exists = await api.vaultExists();
      if (!exists) {
        setScreen("init");
        return;
      }
      const unlocked = await api.isUnlocked();
      setScreen(unlocked ? "vault" : "unlock");
    })();
  }, []);

  if (screen === "loading") {
    return <div className="centered-screen muted">Loading…</div>;
  }
  if (screen === "init") {
    return (
      <InitScreen
        onCreated={(mnemonic) => {
          setPendingMnemonic(mnemonic);
          setScreen("recovery-display");
        }}
      />
    );
  }
  if (screen === "recovery-display" && pendingMnemonic) {
    return (
      <RecoveryKitScreen
        mnemonic={pendingMnemonic}
        onDone={() => {
          setPendingMnemonic(null);
          setScreen("vault");
        }}
      />
    );
  }
  if (screen === "unlock") {
    return <UnlockScreen onUnlocked={() => setScreen("vault")} onWantRecover={() => setScreen("recover")} />;
  }
  if (screen === "recover") {
    return <RecoverScreen onRecovered={() => setScreen("vault")} onCancel={() => setScreen("unlock")} />;
  }
  return <VaultView onLocked={() => setScreen("unlock")} />;
}

export default App;
