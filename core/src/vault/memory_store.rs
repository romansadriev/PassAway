//! In-memory `ItemStore` for targets without SQLite (the browser extension).
//! The host persists it by saving [`MemoryStore::to_json`] (ciphertext and
//! sync bookkeeping only) and restoring with [`MemoryStore::from_json`].

use std::cell::RefCell;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::store::{ItemStore, StoredItem, SyncState};
use crate::error::StoreError;
use crate::vault::model::SealedItem;

#[derive(Default)]
pub struct MemoryStore {
    items: RefCell<BTreeMap<Uuid, StoredItem>>,
    settings: RefCell<BTreeMap<String, String>>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    items: Vec<StoredItem>,
    settings: BTreeMap<String, String>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&Snapshot {
            items: self.items.borrow().values().cloned().collect(),
            settings: self.settings.borrow().clone(),
        })
        .expect("snapshot serialization is infallible")
    }

    pub fn from_json(json: &str) -> Result<Self, StoreError> {
        let snapshot: Snapshot = serde_json::from_str(json).map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Self {
            items: RefCell::new(snapshot.items.into_iter().map(|i| (i.sealed.id, i)).collect()),
            settings: RefCell::new(snapshot.settings),
        })
    }

    fn update(&self, id: Uuid, f: impl FnOnce(&mut StoredItem)) {
        if let Some(item) = self.items.borrow_mut().get_mut(&id) {
            f(item);
        }
    }
}

impl ItemStore for MemoryStore {
    fn get_with_state(&self, id: Uuid) -> Result<Option<StoredItem>, StoreError> {
        Ok(self.items.borrow().get(&id).cloned())
    }

    fn list_all_with_state(&self) -> Result<Vec<StoredItem>, StoreError> {
        Ok(self.items.borrow().values().cloned().collect())
    }

    fn save_local(&self, item: &SealedItem) -> Result<(), StoreError> {
        let mut items = self.items.borrow_mut();
        let entry = items.entry(item.id).or_insert_with(|| StoredItem {
            sealed: item.clone(),
            sync: SyncState::default(),
        });
        entry.sealed = item.clone();
        entry.sync.dirty = true;
        entry.sync.local_seq += 1;
        Ok(())
    }

    fn replace_sealed(&self, item: &SealedItem) -> Result<(), StoreError> {
        self.update(item.id, |stored| {
            stored.sealed = item.clone();
            stored.sync.local_seq += 1;
        });
        Ok(())
    }

    fn apply_remote(&self, item: &SealedItem, update_time: &str, expected_local_seq: Option<u64>) -> Result<bool, StoreError> {
        let mut items = self.items.borrow_mut();
        let current_seq = items.get(&item.id).map(|s| s.sync.local_seq);
        if current_seq != expected_local_seq {
            return Ok(false);
        }
        let local_seq = current_seq.unwrap_or(0) + 1;
        items.insert(
            item.id,
            StoredItem {
                sealed: item.clone(),
                sync: SyncState {
                    synced_revision: item.revision,
                    dirty: false,
                    remote_update_time: Some(update_time.to_string()),
                    local_seq,
                },
            },
        );
        Ok(true)
    }

    fn mark_pushed(&self, pushed: &SealedItem, update_time: &str, expected_local_seq: u64) -> Result<(), StoreError> {
        self.update(pushed.id, |stored| {
            stored.sync.synced_revision = pushed.revision;
            stored.sync.remote_update_time = Some(update_time.to_string());
            if stored.sync.local_seq == expected_local_seq {
                stored.sealed = pushed.clone();
                stored.sync.dirty = false;
            }
        });
        Ok(())
    }

    fn set_remote_update_time(&self, id: Uuid, update_time: &str) -> Result<(), StoreError> {
        self.update(id, |stored| stored.sync.remote_update_time = Some(update_time.to_string()));
        Ok(())
    }

    fn reset_sync_state(&self, id: Uuid) -> Result<(), StoreError> {
        self.update(id, |stored| {
            stored.sync.synced_revision = 0;
            stored.sync.remote_update_time = None;
            stored.sync.dirty = true;
        });
        Ok(())
    }

    fn delete_permanently(&self, id: Uuid) -> Result<(), StoreError> {
        self.items.borrow_mut().remove(&id);
        Ok(())
    }

    fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self.settings.borrow().get(key).cloned())
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.settings.borrow_mut().insert(key.to_string(), value.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::store::contract;

    #[test]
    fn memory_store_satisfies_contract() {
        contract::run_all(&MemoryStore::new());
    }

    #[test]
    fn json_snapshot_round_trip() {
        let store = MemoryStore::new();
        let id = Uuid::new_v4();
        store.apply_remote(&contract::sample(id, 2), "t2", None).unwrap();
        store.set_setting("sync.meta.synced_revision", "1").unwrap();
        let restored = MemoryStore::from_json(&store.to_json()).unwrap();
        assert_eq!(restored.get_with_state(id).unwrap(), store.get_with_state(id).unwrap());
        assert_eq!(restored.get_setting("sync.meta.synced_revision").unwrap().as_deref(), Some("1"));
        assert!(MemoryStore::from_json("not json").is_err());
    }
}
