//! Local cache of `SealedItem`s plus the per-item sync bookkeeping the
//! engine needs (`core::sync::engine`). Stores only ciphertext: not itself a
//! security boundary.
//!
//! [`ItemStore`] has two implementations: [`LocalStore`] (SQLite, desktop and
//! Android) and [`MemoryStore`](super::MemoryStore) (browser extension, which
//! persists a JSON snapshot in `chrome.storage.local`).

#[cfg(feature = "sqlite")]
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::StoreError;
use crate::vault::model::SealedItem;

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct SyncState {
    /// Revision of this item currently on the server as far as we know; `0`
    /// if it was never pushed. Pushes write `synced_revision + 1`.
    pub synced_revision: u64,
    /// Changed on this device since the last successful push.
    pub dirty: bool,
    /// Firestore `updateTime` of `synced_revision`, used as the
    /// compare-and-swap precondition of the next push.
    pub remote_update_time: Option<String>,
    /// Bumped on every content change, so a push that raced with a newer
    /// local edit doesn't mark that edit as synced.
    pub local_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredItem {
    pub sealed: SealedItem,
    pub sync: SyncState,
}

pub trait ItemStore {
    fn get_with_state(&self, id: Uuid) -> Result<Option<StoredItem>, StoreError>;
    fn list_all_with_state(&self) -> Result<Vec<StoredItem>, StoreError>;

    /// A change made on this device (create, edit, delete): stores the new
    /// ciphertext and marks the item dirty.
    fn save_local(&self, item: &SealedItem) -> Result<(), StoreError>;
    /// Replaces ciphertext without touching sync state (format upgrades).
    fn replace_sealed(&self, item: &SealedItem) -> Result<(), StoreError>;
    /// Stores a server version as the current, clean state -- but only if
    /// the local row is still exactly as the caller last read it
    /// (`expected_local_seq`; `None` = must not exist locally). Returns
    /// `false` without writing if a local edit slipped in meanwhile.
    fn apply_remote(&self, item: &SealedItem, update_time: &str, expected_local_seq: Option<u64>) -> Result<bool, StoreError>;
    /// Records a successful push. If the item changed locally since the push
    /// was prepared (`local_seq` moved on), it stays dirty.
    fn mark_pushed(&self, pushed: &SealedItem, update_time: &str, expected_local_seq: u64) -> Result<(), StoreError>;
    fn set_remote_update_time(&self, id: Uuid, update_time: &str) -> Result<(), StoreError>;
    /// Forget the server state: the item will be pushed as a new document.
    fn reset_sync_state(&self, id: Uuid) -> Result<(), StoreError>;
    /// Hard delete from the local cache only (e.g. wiping a profile). Not a
    /// tombstone — nothing syncs.
    fn delete_permanently(&self, id: Uuid) -> Result<(), StoreError>;

    fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError>;
    fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError>;

    fn get(&self, id: Uuid) -> Result<Option<SealedItem>, StoreError> {
        Ok(self.get_with_state(id)?.map(|s| s.sealed))
    }

    /// All non-deleted items. Tombstones are kept (ТЗ: no cleanup in MVP).
    fn list_active(&self) -> Result<Vec<SealedItem>, StoreError> {
        Ok(self
            .list_all_with_state()?
            .into_iter()
            .filter(|s| !s.sealed.deleted)
            .map(|s| s.sealed)
            .collect())
    }

    fn list_all(&self) -> Result<Vec<SealedItem>, StoreError> {
        Ok(self.list_all_with_state()?.into_iter().map(|s| s.sealed).collect())
    }
}

#[cfg(feature = "sqlite")]
pub struct LocalStore {
    conn: Connection,
}

#[cfg(feature = "sqlite")]
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS items (
    id                  TEXT PRIMARY KEY,
    revision            INTEGER NOT NULL,
    deleted             INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    nonce               BLOB NOT NULL,
    ciphertext          BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);
";

/// Columns added in Phase 2. Rows from a Phase 1 vault get `dirty = 1`
/// (never pushed) through the column default.
#[cfg(feature = "sqlite")]
const SYNC_COLUMNS: [(&str, &str); 4] = [
    ("synced_revision", "INTEGER NOT NULL DEFAULT 0"),
    ("dirty", "INTEGER NOT NULL DEFAULT 1"),
    ("remote_update_time", "TEXT"),
    ("local_seq", "INTEGER NOT NULL DEFAULT 0"),
];

#[cfg(feature = "sqlite")]
const SELECT_COLUMNS: &str = "id, revision, deleted, updated_at, nonce, ciphertext, synced_revision, dirty, remote_update_time, local_seq";

#[cfg(feature = "sqlite")]
impl LocalStore {
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        // Desktop syncs on a second connection in a background thread.
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(SCHEMA)?;
        let existing: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(items)")?;
            let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
            names.collect::<Result<_, _>>()?
        };
        for (name, definition) in SYNC_COLUMNS {
            if !existing.iter().any(|c| c == name) {
                conn.execute_batch(&format!("ALTER TABLE items ADD COLUMN {name} {definition}"))?;
            }
        }
        Ok(Self { conn })
    }
}

#[cfg(feature = "sqlite")]
impl ItemStore for LocalStore {
    fn get_with_state(&self, id: Uuid) -> Result<Option<StoredItem>, StoreError> {
        self.conn
            .query_row(&format!("SELECT {SELECT_COLUMNS} FROM items WHERE id = ?1"), params![id.to_string()], row_to_stored)
            .optional()
            .map_err(StoreError::from)
    }

    fn list_all_with_state(&self) -> Result<Vec<StoredItem>, StoreError> {
        let mut stmt = self.conn.prepare(&format!("SELECT {SELECT_COLUMNS} FROM items"))?;
        let rows = stmt.query_map([], row_to_stored)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    fn save_local(&self, item: &SealedItem) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO items (id, revision, deleted, updated_at, nonce, ciphertext, synced_revision, dirty, remote_update_time, local_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, NULL, 1)
             ON CONFLICT(id) DO UPDATE SET
                revision = excluded.revision,
                deleted = excluded.deleted,
                updated_at = excluded.updated_at,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                dirty = 1,
                local_seq = items.local_seq + 1",
            params![item.id.to_string(), item.revision as i64, item.deleted, item.updated_at, item.nonce, item.ciphertext],
        )?;
        Ok(())
    }

    fn replace_sealed(&self, item: &SealedItem) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE items SET revision = ?2, deleted = ?3, updated_at = ?4, nonce = ?5, ciphertext = ?6, local_seq = local_seq + 1 WHERE id = ?1",
            params![item.id.to_string(), item.revision as i64, item.deleted, item.updated_at, item.nonce, item.ciphertext],
        )?;
        Ok(())
    }

    fn apply_remote(&self, item: &SealedItem, update_time: &str, expected_local_seq: Option<u64>) -> Result<bool, StoreError> {
        let changed = match expected_local_seq {
            None => self.conn.execute(
                "INSERT INTO items (id, revision, deleted, updated_at, nonce, ciphertext, synced_revision, dirty, remote_update_time, local_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?2, 0, ?7, 1)
                 ON CONFLICT(id) DO NOTHING",
                params![item.id.to_string(), item.revision as i64, item.deleted, item.updated_at, item.nonce, item.ciphertext, update_time],
            )?,
            Some(seq) => self.conn.execute(
                "UPDATE items SET revision = ?2, deleted = ?3, updated_at = ?4, nonce = ?5, ciphertext = ?6,
                    synced_revision = ?2, dirty = 0, remote_update_time = ?7, local_seq = local_seq + 1
                 WHERE id = ?1 AND local_seq = ?8",
                params![
                    item.id.to_string(),
                    item.revision as i64,
                    item.deleted,
                    item.updated_at,
                    item.nonce,
                    item.ciphertext,
                    update_time,
                    seq as i64
                ],
            )?,
        };
        Ok(changed == 1)
    }

    fn mark_pushed(&self, pushed: &SealedItem, update_time: &str, expected_local_seq: u64) -> Result<(), StoreError> {
        // SET expressions all see the pre-update row, so `local_seq` below is
        // the value the push was prepared from.
        self.conn.execute(
            "UPDATE items SET
                synced_revision = ?2,
                remote_update_time = ?3,
                revision = CASE WHEN local_seq = ?4 THEN ?2 ELSE revision END,
                deleted = CASE WHEN local_seq = ?4 THEN ?5 ELSE deleted END,
                updated_at = CASE WHEN local_seq = ?4 THEN ?6 ELSE updated_at END,
                nonce = CASE WHEN local_seq = ?4 THEN ?7 ELSE nonce END,
                ciphertext = CASE WHEN local_seq = ?4 THEN ?8 ELSE ciphertext END,
                dirty = CASE WHEN local_seq = ?4 THEN 0 ELSE 1 END
             WHERE id = ?1",
            params![
                pushed.id.to_string(),
                pushed.revision as i64,
                update_time,
                expected_local_seq as i64,
                pushed.deleted,
                pushed.updated_at,
                pushed.nonce,
                pushed.ciphertext
            ],
        )?;
        Ok(())
    }

    fn set_remote_update_time(&self, id: Uuid, update_time: &str) -> Result<(), StoreError> {
        self.conn
            .execute("UPDATE items SET remote_update_time = ?2 WHERE id = ?1", params![id.to_string(), update_time])?;
        Ok(())
    }

    fn reset_sync_state(&self, id: Uuid) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE items SET synced_revision = 0, remote_update_time = NULL, dirty = 1 WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(())
    }

    fn delete_permanently(&self, id: Uuid) -> Result<(), StoreError> {
        self.conn.execute("DELETE FROM items WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }

    fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        self.conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |row| row.get(0))
            .optional()
            .map_err(StoreError::from)
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
fn row_to_stored(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredItem> {
    let id_str: String = row.get(0)?;
    Ok(StoredItem {
        sealed: SealedItem {
            id: Uuid::parse_str(&id_str).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?,
            revision: row.get::<_, i64>(1)? as u64,
            deleted: row.get(2)?,
            updated_at: row.get(3)?,
            nonce: row.get(4)?,
            ciphertext: row.get(5)?,
        },
        sync: SyncState {
            synced_revision: row.get::<_, i64>(6)? as u64,
            dirty: row.get(7)?,
            remote_update_time: row.get(8)?,
            local_seq: row.get::<_, i64>(9)? as u64,
        },
    })
}

/// Shared behavioural tests, run against every `ItemStore` implementation.
#[cfg(test)]
pub(crate) mod contract {
    use super::*;

    pub fn sample(id: Uuid, revision: u64) -> SealedItem {
        SealedItem {
            id,
            revision,
            deleted: false,
            updated_at: 1_700_000_000,
            nonce: vec![1, 2, 3],
            ciphertext: vec![4, 5, 6, 7],
        }
    }

    pub fn run_all(store: &dyn ItemStore) {
        save_and_get_round_trip(store);
        list_active_excludes_tombstones(store);
        sync_state_lifecycle(store);
        push_racing_with_local_edit_stays_dirty(store);
        settings_round_trip(store);
    }

    fn save_and_get_round_trip(store: &dyn ItemStore) {
        let id = Uuid::new_v4();
        store.save_local(&sample(id, 1)).unwrap();
        store.save_local(&sample(id, 2)).unwrap();
        let stored = store.get_with_state(id).unwrap().unwrap();
        assert_eq!(stored.sealed, sample(id, 2));
        assert!(stored.sync.dirty);
        assert_eq!(stored.sync.synced_revision, 0);
        assert_eq!(store.get(Uuid::new_v4()).unwrap(), None);
        store.delete_permanently(id).unwrap();
        assert_eq!(store.get(id).unwrap(), None);
    }

    fn list_active_excludes_tombstones(store: &dyn ItemStore) {
        let before_all = store.list_all().unwrap().len();
        let before_active = store.list_active().unwrap().len();
        let mut tombstone = sample(Uuid::new_v4(), 2);
        tombstone.deleted = true;
        store.save_local(&sample(Uuid::new_v4(), 1)).unwrap();
        store.save_local(&tombstone).unwrap();
        assert_eq!(store.list_active().unwrap().len(), before_active + 1);
        assert_eq!(store.list_all().unwrap().len(), before_all + 2);
    }

    fn sync_state_lifecycle(store: &dyn ItemStore) {
        let id = Uuid::new_v4();
        assert!(store.apply_remote(&sample(id, 3), "t3", None).unwrap());
        assert!(!store.apply_remote(&sample(id, 3), "t3", None).unwrap(), "None must not overwrite an existing item");
        let stored = store.get_with_state(id).unwrap().unwrap();
        assert_eq!((stored.sync.synced_revision, stored.sync.dirty), (3, false));
        assert_eq!(stored.sync.remote_update_time.as_deref(), Some("t3"));

        store.save_local(&sample(id, 4)).unwrap();
        let dirty = store.get_with_state(id).unwrap().unwrap();
        assert!(dirty.sync.dirty);
        assert_eq!(dirty.sync.synced_revision, 3, "local edits keep the server base revision");
        assert!(
            !store.apply_remote(&sample(id, 9), "t9", Some(stored.sync.local_seq)).unwrap(),
            "a stale local_seq must not overwrite a newer local edit"
        );
        assert_eq!(store.get(id).unwrap().unwrap(), sample(id, 4));

        store.mark_pushed(&sample(id, 4), "t4", dirty.sync.local_seq).unwrap();
        let clean = store.get_with_state(id).unwrap().unwrap();
        assert_eq!((clean.sync.synced_revision, clean.sync.dirty, clean.sealed.revision), (4, false, 4));

        store.set_remote_update_time(id, "t4b").unwrap();
        store.reset_sync_state(id).unwrap();
        let reset = store.get_with_state(id).unwrap().unwrap();
        assert_eq!((reset.sync.synced_revision, reset.sync.dirty, reset.sync.remote_update_time), (0, true, None));
    }

    fn push_racing_with_local_edit_stays_dirty(store: &dyn ItemStore) {
        let id = Uuid::new_v4();
        store.save_local(&sample(id, 1)).unwrap();
        let prepared = store.get_with_state(id).unwrap().unwrap();
        store.save_local(&sample(id, 2)).unwrap();
        store.mark_pushed(&sample(id, 1), "t1", prepared.sync.local_seq).unwrap();
        let after = store.get_with_state(id).unwrap().unwrap();
        assert!(after.sync.dirty);
        assert_eq!(after.sealed, sample(id, 2), "the newer local edit is kept");
        assert_eq!(after.sync.synced_revision, 1);
        assert_eq!(after.sync.remote_update_time.as_deref(), Some("t1"));
    }

    fn settings_round_trip(store: &dyn ItemStore) {
        assert_eq!(store.get_setting("missing").unwrap(), None);
        store.set_setting("k", "v1").unwrap();
        store.set_setting("k", "v2").unwrap();
        assert_eq!(store.get_setting("k").unwrap().as_deref(), Some("v2"));
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn sqlite_store_satisfies_contract() {
        contract::run_all(&LocalStore::open_in_memory().unwrap());
    }

    #[test]
    fn phase1_database_is_migrated_with_items_marked_dirty() {
        let dir = std::env::temp_dir().join(format!("passaway-migrate-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("items.db");
        let id = Uuid::new_v4();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE items (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, deleted INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO items VALUES (?1, 5, 0, 1, X'01', X'02')",
                params![id.to_string()],
            )
            .unwrap();
        }
        let store = LocalStore::open(&path).unwrap();
        let stored = store.get_with_state(id).unwrap().unwrap();
        assert_eq!(stored.sealed.revision, 5);
        assert!(stored.sync.dirty);
        assert_eq!(stored.sync.synced_revision, 0);
        drop(store);
        // Re-opening an already-migrated database is a no-op.
        assert!(LocalStore::open(&path).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
