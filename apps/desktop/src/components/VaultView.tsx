import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type AppStatus,
  type ConflictView,
  errorMessage,
  formatAgo,
  type ItemDetail,
  type ItemKind,
  type ItemSummary,
  onBackendEvent,
  type SyncStatus,
} from "../api";
import { GeneratorPanel } from "./GeneratorPanel";
import { ItemDetailView } from "./ItemDetailView";
import { ItemForm, type EditableKind } from "./ItemForm";
import { SettingsPanel, type SettingsTab } from "./SettingsPanel";

const FILTERS: { kind: ItemKind | "all"; label: string }[] = [
  { kind: "all", label: "All" },
  { kind: "login", label: "Logins" },
  { kind: "note", label: "Notes" },
  { kind: "card", label: "Cards" },
  { kind: "passkey", label: "Passkeys" },
];

export const KIND_ICON: Record<ItemKind, string> = { login: "🔑", note: "📝", card: "💳", passkey: "🛡️" };

type Editor = { mode: "add"; kind: EditableKind } | { mode: "edit"; detail: ItemDetail } | null;

function describeConflict(c: ConflictView): string {
  switch (c.kind) {
    case "BothEdited":
      return `“${c.title}” was edited here and on another device. The other device's version was kept, and yours is saved as a “(conflict copy)” item.`;
    case "EditedLocallyDeletedRemotely":
      return `“${c.title}” was deleted on another device after you edited it here. Your edit is saved as a copy.`;
    case "DeletedLocallyEditedRemotely":
      return `“${c.title}” was edited on another device, so it was restored after you deleted it here.`;
  }
}

function SyncBadge({ status, sync, onOpen }: { status: AppStatus; sync: SyncStatus | null; onOpen: () => void }) {
  if (!status.active_is_account) {
    return (
      <button type="button" className="badge" onClick={onOpen} title="Stored on this PC only. Open Settings → Sync to sync it.">
        Local only
      </button>
    );
  }
  if (!sync) return null;
  let text = "Not synced yet";
  let tone = "";
  if (sync.syncing) {
    text = "Syncing…";
    tone = "busy";
  } else if (sync.needs_sign_in) {
    text = "Sign in to sync";
    tone = "warn";
  } else if (sync.last_error) {
    text = "Sync problem";
    tone = "warn";
  } else if (sync.last_success_at) {
    text = `Synced ${formatAgo(sync.last_success_at)}`;
    tone = "ok";
  }
  return (
    <button type="button" className={`badge ${tone}`} onClick={onOpen} title={sync.last_error ?? undefined}>
      {text}
    </button>
  );
}

export function VaultView({ status, onStatusChange }: { status: AppStatus; onStatusChange: (notice?: string) => void }) {
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [filter, setFilter] = useState<ItemKind | "all">("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ItemDetail | null>(null);
  const [editor, setEditor] = useState<Editor>(null);
  const [showAddMenu, setShowAddMenu] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab | null>(null);
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [armedId, setArmedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [, setTick] = useState(0);

  const refreshItems = useCallback(async () => {
    try {
      setItems(await api.listItems());
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);

  const refreshSync = useCallback(async () => {
    try {
      setSync(await api.syncStatus());
    } catch {
      // Locked meanwhile; App switches screens on the vault-locked event.
    }
  }, []);

  const loadDetail = useCallback(async (id: string | null) => {
    if (!id) {
      setDetail(null);
      return;
    }
    try {
      setDetail(await api.getItem(id));
    } catch {
      setDetail(null);
      setSelectedId(null);
    }
  }, []);

  useEffect(() => {
    refreshItems();
    refreshSync();
    const ticker = setInterval(() => setTick((t) => t + 1), 30_000);
    return () => clearInterval(ticker);
  }, [refreshItems, refreshSync]);

  useEffect(() => {
    loadDetail(selectedId);
  }, [selectedId, loadDetail]);

  useEffect(() => onBackendEvent("sync-status", refreshSync), [refreshSync]);

  useEffect(
    () =>
      onBackendEvent("vault-changed", () => {
        refreshItems();
        if (selectedId) loadDetail(selectedId);
      }),
    [refreshItems, loadDetail, selectedId],
  );

  const visible = useMemo(() => {
    const query = search.trim().toLowerCase();
    return items.filter(
      (item) =>
        (filter === "all" || item.kind === filter) &&
        (!query ||
          item.title.toLowerCase().includes(query) ||
          item.subtitle.toLowerCase().includes(query) ||
          (item.url ?? "").toLowerCase().includes(query)),
    );
  }, [items, filter, search]);

  const activeProfile = status.profiles.find((p) => p.id === status.active_profile);

  async function handleLock() {
    await api.lock();
    onStatusChange("");
  }

  async function handleDelete(id: string, title: string) {
    if (!window.confirm(`Delete “${title}”? On synced devices it disappears after their next sync.`)) return;
    try {
      await api.deleteItem(id);
      setSelectedId(null);
      refreshItems();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function handleArm(id: string) {
    try {
      await api.setAutotypeSelection(id);
      setArmedId(id);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="vault-layout">
      <aside className="sidebar">
        <div className="sidebar-header">
          <input className="search" placeholder="Search…" value={search} onChange={(e) => setSearch(e.target.value)} />
          <div className="chips">
            {FILTERS.map((f) => (
              <button key={f.kind} type="button" className={filter === f.kind ? "chip active" : "chip"} onClick={() => setFilter(f.kind)}>
                {f.label}
              </button>
            ))}
          </div>
        </div>
        <ul className="item-list">
          {visible.map((item) => (
            <li key={item.id} className={item.id === selectedId ? "selected" : ""} onClick={() => setSelectedId(item.id)}>
              <span className="item-icon" aria-hidden>
                {KIND_ICON[item.kind]}
              </span>
              <div className="item-text">
                <div className="item-title">{item.title}</div>
                <div className="item-subtitle">{item.subtitle || " "}</div>
              </div>
            </li>
          ))}
          {visible.length === 0 && <li className="muted empty">{items.length === 0 ? "No items yet." : "Nothing matches."}</li>}
        </ul>
        <div className="sidebar-footer">
          <div className="add-menu">
            <button type="button" onClick={() => setShowAddMenu((v) => !v)}>
              + New item
            </button>
            {showAddMenu && (
              <div className="menu" onMouseLeave={() => setShowAddMenu(false)}>
                {(["login", "note", "card"] as EditableKind[]).map((kind) => (
                  <button
                    key={kind}
                    type="button"
                    className="menu-item"
                    onClick={() => {
                      setShowAddMenu(false);
                      setEditor({ mode: "add", kind });
                    }}
                  >
                    {KIND_ICON[kind]} {kind === "login" ? "Login" : kind === "note" ? "Secure note" : "Payment card"}
                  </button>
                ))}
              </div>
            )}
          </div>
          <div className="button-row compact">
            <button type="button" className="secondary" onClick={() => setShowGenerator(true)}>
              Generator
            </button>
            <button type="button" className="secondary" onClick={() => setSettingsTab("security")}>
              Settings
            </button>
            <button type="button" className="secondary" onClick={handleLock}>
              Lock
            </button>
          </div>
        </div>
      </aside>

      <main className="detail-pane">
        <div className="topbar">
          <span className="muted small">{activeProfile?.label}</span>
          <SyncBadge status={status} sync={sync} onOpen={() => setSettingsTab("sync")} />
        </div>

        {sync && (sync.conflicts.length > 0 || sync.password_changed_elsewhere) && (
          <div className="notice">
            {sync.password_changed_elsewhere && <p>Your master password was changed on another device. Use the new one next time you unlock.</p>}
            {sync.conflicts.length > 0 && (
              <ul className="conflicts">
                {sync.conflicts.map((c, i) => (
                  <li key={`${c.item_id}-${i}`}>
                    {describeConflict(c)}{" "}
                    {c.copy_id && (
                      <button type="button" className="link" onClick={() => setSelectedId(c.copy_id)}>
                        Review
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <button
              type="button"
              className="secondary"
              onClick={async () => {
                await api.dismissSyncNotices();
                refreshSync();
              }}
            >
              Dismiss
            </button>
          </div>
        )}

        {error && (
          <div className="error" onClick={() => setError(null)}>
            {error}
          </div>
        )}
        {!detail && <div className="muted centered-fill">Select an item, or create a new one.</div>}
        {detail && (
          <ItemDetailView
            detail={detail}
            armed={armedId === detail.id}
            onArm={() => handleArm(detail.id)}
            onEdit={() => setEditor({ mode: "edit", detail })}
            onDelete={() => handleDelete(detail.id, detail.kind === "passkey" ? detail.rp_id : detail.title)}
          />
        )}
      </main>

      {editor && (
        <ItemForm
          kind={editor.mode === "add" ? editor.kind : (editor.detail.kind as EditableKind)}
          initial={editor.mode === "edit" ? editor.detail : undefined}
          onCancel={() => setEditor(null)}
          onSaved={(id) => {
            setEditor(null);
            refreshItems();
            setSelectedId(id);
            loadDetail(id);
          }}
        />
      )}
      {showGenerator && <GeneratorPanel onClose={() => setShowGenerator(false)} />}
      {settingsTab && (
        <SettingsPanel status={status} initialTab={settingsTab} onClose={() => setSettingsTab(null)} onStatusChange={onStatusChange} />
      )}
    </div>
  );
}
