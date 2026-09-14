import { useEffect, useState } from "react";
import { api, ItemDetail, ItemSummary } from "../api";
import { LoginForm } from "./LoginForm";
import { GeneratorPanel } from "./GeneratorPanel";
import { SettingsPanel } from "./SettingsPanel";

export function VaultView({ onLocked }: { onLocked: () => void }) {
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ItemDetail | null>(null);
  const [search, setSearch] = useState("");
  const [showAdd, setShowAdd] = useState(false);
  const [showEdit, setShowEdit] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [autotypeArmedFor, setAutotypeArmedFor] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refreshItems() {
    try {
      setItems(await api.listItems());
    } catch (err) {
      setError(String(err));
    }
  }

  useEffect(() => {
    refreshItems();
  }, []);

  useEffect(() => {
    setShowPassword(false);
    if (!selectedId) {
      setDetail(null);
      return;
    }
    api
      .getItem(selectedId)
      .then(setDetail)
      .catch((err) => setError(String(err)));
  }, [selectedId]);

  const filtered = items.filter(
    (item) => item.title.toLowerCase().includes(search.toLowerCase()) || item.subtitle.toLowerCase().includes(search.toLowerCase()),
  );

  async function handleLock() {
    await api.lock();
    onLocked();
  }

  async function handleDelete(id: string) {
    if (!confirm("Delete this item?")) return;
    await api.deleteItem(id);
    setSelectedId(null);
    refreshItems();
  }

  async function handleSetAutotype(id: string) {
    try {
      await api.setAutotypeSelection(id);
      setAutotypeArmedFor(id);
    } catch (err) {
      setError(String(err));
    }
  }

  return (
    <div className="vault-layout">
      <aside className="sidebar">
        <div className="sidebar-header">
          <input className="search" placeholder="Search…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <ul className="item-list">
          {filtered.map((item) => (
            <li key={item.id} className={item.id === selectedId ? "selected" : ""} onClick={() => setSelectedId(item.id)}>
              <div className="item-title">{item.title}</div>
              <div className="item-subtitle">{item.subtitle}</div>
            </li>
          ))}
          {filtered.length === 0 && <li className="muted empty">No items yet.</li>}
        </ul>
        <div className="sidebar-footer">
          <button onClick={() => setShowAdd(true)}>+ Add login</button>
          <button className="secondary" onClick={() => setShowGenerator(true)}>
            Generator
          </button>
          <button className="secondary" onClick={() => setShowSettings(true)}>
            Settings
          </button>
          <button className="secondary" onClick={handleLock}>
            Lock
          </button>
        </div>
      </aside>

      <main className="detail-pane">
        {error && <div className="error">{error}</div>}
        {!detail && <div className="muted centered-fill">Select an item, or add a new one.</div>}
        {detail && detail.kind === "login" && (
          <div className="detail-card">
            <h2>{detail.title}</h2>
            <div className="field-row">
              <span className="field-label">Username</span>
              <span className="field-value">{detail.username}</span>
              <button className="secondary" onClick={() => api.copyToClipboard(detail.username)}>
                Copy
              </button>
            </div>
            <div className="field-row">
              <span className="field-label">Password</span>
              <span className="field-value">{showPassword ? detail.password : "••••••••••••"}</span>
              <button className="secondary" onClick={() => setShowPassword((v) => !v)}>
                {showPassword ? "Hide" : "Show"}
              </button>
              <button className="secondary" onClick={() => api.copyToClipboard(detail.password)}>
                Copy
              </button>
            </div>
            {detail.url && (
              <div className="field-row">
                <span className="field-label">URL</span>
                <span className="field-value">{detail.url}</span>
              </div>
            )}
            {detail.notes && (
              <div className="field-row">
                <span className="field-label">Notes</span>
                <span className="field-value">{detail.notes}</span>
              </div>
            )}

            {autotypeArmedFor === selectedId && (
              <p className="muted small">
                Armed. Switch to the target window, click into the field, then press <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+
                <kbd>\</kbd>.
              </p>
            )}
            <div className="button-row">
              <button className="secondary" onClick={() => selectedId && handleSetAutotype(selectedId)}>
                {autotypeArmedFor === selectedId ? "Armed for auto-type ✓" : "Set for auto-type"}
              </button>
              <button className="secondary" onClick={() => setShowEdit(true)}>
                Edit
              </button>
              <button className="danger" onClick={() => selectedId && handleDelete(selectedId)}>
                Delete
              </button>
            </div>
          </div>
        )}
        {detail && detail.kind === "note" && (
          <div className="detail-card">
            <h2>{detail.title}</h2>
            <p>{detail.content}</p>
            <div className="button-row">
              <button className="danger" onClick={() => selectedId && handleDelete(selectedId)}>
                Delete
              </button>
            </div>
          </div>
        )}
        {detail && detail.kind === "card" && (
          <div className="detail-card">
            <h2>{detail.title}</h2>
            <div className="field-row">
              <span className="field-label">Cardholder</span>
              <span className="field-value">{detail.cardholder_name}</span>
            </div>
            <div className="field-row">
              <span className="field-label">Number</span>
              <span className="field-value">{detail.number}</span>
              <button className="secondary" onClick={() => api.copyToClipboard(detail.number)}>
                Copy
              </button>
            </div>
            <div className="field-row">
              <span className="field-label">Expiry</span>
              <span className="field-value">{detail.expiry}</span>
            </div>
            <div className="button-row">
              <button className="danger" onClick={() => selectedId && handleDelete(selectedId)}>
                Delete
              </button>
            </div>
          </div>
        )}
      </main>

      {showAdd && (
        <LoginForm
          onSaved={() => {
            setShowAdd(false);
            refreshItems();
          }}
          onCancel={() => setShowAdd(false)}
        />
      )}
      {showEdit && detail && detail.kind === "login" && selectedId && (
        <LoginForm
          initial={{ id: selectedId, title: detail.title, username: detail.username, password: detail.password, url: detail.url, notes: detail.notes }}
          onSaved={() => {
            setShowEdit(false);
            refreshItems();
            api.getItem(selectedId).then(setDetail);
          }}
          onCancel={() => setShowEdit(false)}
        />
      )}
      {showGenerator && <GeneratorPanel onClose={() => setShowGenerator(false)} />}
      {showSettings && <SettingsPanel onClose={() => setShowSettings(false)} />}
    </div>
  );
}
