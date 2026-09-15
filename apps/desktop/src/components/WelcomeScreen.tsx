import { useState } from "react";
import type { AppStatus } from "../api";
import { Modal, ProfileSwitcher, SignInButton } from "./Common";
import { InitScreen } from "./InitScreen";
import { SyncSetup } from "./SyncPanel";

export function WelcomeScreen({
  status,
  notice,
  onCreated,
  onStatusChange,
}: {
  status: AppStatus;
  notice: string | null;
  onCreated: (words: string) => void;
  onStatusChange: (notice?: string) => void;
}) {
  const [showSetup, setShowSetup] = useState(false);
  const active = status.profiles.find((p) => p.id === status.active_profile);
  const isAccount = active?.kind === "account";

  return (
    <div className="centered-screen">
      <div className="welcome">
        <div className="brand">PassAway</div>
        {notice && <div className="notice">{notice}</div>}
        <ProfileSwitcher status={status} onChanged={onStatusChange} />
        <InitScreen title={isAccount ? `Create a vault for ${active?.label}` : "Create your vault"} onCreated={onCreated} />
        {!isAccount && (
          <div className="card">
            <h2>Already use PassAway on another device?</h2>
            {status.sync_configured ? (
              <>
                <p className="muted">Sign in with the Google account your vault syncs with, then unlock it with its master password.</p>
                <SignInButton status={status} onChanged={onStatusChange} />
              </>
            ) : (
              <>
                <p className="muted">
                  Sync runs on your own Firebase project (free tier). Set it up once, then sign in with Google on every device.
                </p>
                <button type="button" className="secondary" onClick={() => setShowSetup(true)}>
                  Set up sync…
                </button>
              </>
            )}
          </div>
        )}
      </div>
      {showSetup && (
        <Modal title="Set up sync" onClose={() => setShowSetup(false)} wide>
          <SyncSetup
            onSaved={() => {
              setShowSetup(false);
              onStatusChange();
            }}
          />
        </Modal>
      )}
    </div>
  );
}
