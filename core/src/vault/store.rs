//! Local on-disk cache of `SealedItem`s (SQLite via `rusqlite`, bundled
//! driver). Deliberately dumb: no conflict resolution, no sync logic lives
//! here — that's Firestore's job (Phase 2, native transactions), driven by
//! the platform-specific sync layer. This store only ever holds already
//! -encrypted bytes; it is not itself a security boundary, just a cache.

use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::StoreError;
use crate::vault::model::SealedItem;

pub struct LocalStore {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS items (
    id          TEXT PRIMARY KEY,
    revision    INTEGER NOT NULL,
    deleted     INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL
);
";

impl LocalStore {
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    /// Inserts or overwrites an item by id. Callers (sync layer) are
    /// responsible for only calling this with a monotonically increasing
    /// `revision` per id; this layer does not enforce that itself.
    pub fn upsert(&self, item: &SealedItem) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO items (id, revision, deleted, updated_at, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                revision = excluded.revision,
                deleted = excluded.deleted,
                updated_at = excluded.updated_at,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext",
            params![
                item.id.to_string(),
                item.revision as i64,
                item.deleted,
                item.updated_at,
                item.nonce,
                item.ciphertext,
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, id: Uuid) -> Result<Option<SealedItem>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, revision, deleted, updated_at, nonce, ciphertext FROM items WHERE id = ?1",
                params![id.to_string()],
                row_to_item,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// All non-deleted items. Tombstones are kept in the DB (per ТЗ: no
    /// scheduled cleanup in MVP) but excluded from normal listing.
    pub fn list_active(&self) -> Result<Vec<SealedItem>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, revision, deleted, updated_at, nonce, ciphertext FROM items WHERE deleted = 0")?;
        let rows = stmt.query_map([], row_to_item)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    pub fn list_all(&self) -> Result<Vec<SealedItem>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, revision, deleted, updated_at, nonce, ciphertext FROM items")?;
        let rows = stmt.query_map([], row_to_item)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    /// Hard delete from the local cache only — not the same as a tombstone,
    /// which is a sync-visible revision. Used e.g. when wiping local state
    /// on sign-out.
    pub fn delete_permanently(&self, id: Uuid) -> Result<(), StoreError> {
        self.conn.execute("DELETE FROM items WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }
}

fn row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<SealedItem> {
    let id_str: String = row.get(0)?;
    Ok(SealedItem {
        id: Uuid::parse_str(&id_str).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?,
        revision: row.get::<_, i64>(1)? as u64,
        deleted: row.get(2)?,
        updated_at: row.get(3)?,
        nonce: row.get(4)?,
        ciphertext: row.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: Uuid, revision: u64) -> SealedItem {
        SealedItem {
            id,
            revision,
            deleted: false,
            updated_at: 1_700_000_000,
            nonce: vec![1, 2, 3],
            ciphertext: vec![4, 5, 6, 7],
        }
    }

    #[test]
    fn upsert_and_get_round_trip() {
        let store = LocalStore::open_in_memory().unwrap();
        let id = Uuid::new_v4();
        let item = sample(id, 1);
        store.upsert(&item).unwrap();
        assert_eq!(store.get(id).unwrap(), Some(item));
    }

    #[test]
    fn upsert_overwrites_same_id() {
        let store = LocalStore::open_in_memory().unwrap();
        let id = Uuid::new_v4();
        store.upsert(&sample(id, 1)).unwrap();
        store.upsert(&sample(id, 2)).unwrap();
        assert_eq!(store.get(id).unwrap().unwrap().revision, 2);
    }

    #[test]
    fn missing_item_returns_none() {
        let store = LocalStore::open_in_memory().unwrap();
        assert_eq!(store.get(Uuid::new_v4()).unwrap(), None);
    }

    #[test]
    fn list_active_excludes_tombstones() {
        let store = LocalStore::open_in_memory().unwrap();
        let active_id = Uuid::new_v4();
        let mut tombstone = sample(Uuid::new_v4(), 2);
        tombstone.deleted = true;
        tombstone.nonce.clear();
        tombstone.ciphertext.clear();

        store.upsert(&sample(active_id, 1)).unwrap();
        store.upsert(&tombstone).unwrap();

        let active = store.list_active().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, active_id);
        assert_eq!(store.list_all().unwrap().len(), 2);
    }

    #[test]
    fn delete_permanently_removes_row() {
        let store = LocalStore::open_in_memory().unwrap();
        let id = Uuid::new_v4();
        store.upsert(&sample(id, 1)).unwrap();
        store.delete_permanently(id).unwrap();
        assert_eq!(store.get(id).unwrap(), None);
    }
}
