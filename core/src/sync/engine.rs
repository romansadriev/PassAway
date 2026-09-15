//! Reconciliation between the local encrypted store and Firestore.
//!
//! One sync round:
//! 1. **Pull** every remote item and reconcile it against local state;
//! 2. **Push** every locally-dirty item as `revision = synced_revision + 1`
//!    with an `updateTime` precondition (compare-and-swap);
//! 3. if any push was rejected (someone else wrote in between), repeat —
//!    the next pull turns that race into a regular, explicit conflict.
//!
//! Conflicts are never resolved by silently dropping data (ТЗ.md section
//! B): whenever both sides changed the same item, the remote version keeps
//! the id and the local version survives as a separate "(conflict copy)"
//! item the user can review. Local deletes lose to remote edits (restoring
//! the item is recoverable; losing an edit is not).
//!
//! Every remote item is authenticated under the vault key *before* it may
//! overwrite anything local, so a corrupted document or a write from
//! something that doesn't hold the key can't destroy local data.

use uuid::Uuid;

use super::{CommitOutcome, ConflictInfo, ConflictKind, Precondition, Remote, RemoteItem, RemoteMeta, SyncError, SyncReport};
use crate::crypto::{VaultKey, WrapMethod};
use crate::vault::{self, ItemStore, StoredItem, VaultItem, VaultMeta, VaultRecord};

const MAX_ROUNDS: usize = 4;
const CONFLICT_SUFFIX: &str = " (conflict copy)";

const META_SYNCED_REVISION: &str = "sync.meta.synced_revision";
const META_UPDATE_TIME: &str = "sync.meta.update_time";
const META_DIRTY: &str = "sync.meta.dirty";

pub async fn sync_items<S: ItemStore, R: Remote>(store: &S, vault_key: &VaultKey, remote: &R) -> Result<SyncReport, SyncError> {
    let mut report = SyncReport::default();
    vault::upgrade_legacy_items(store, vault_key)?;

    for _ in 0..MAX_ROUNDS {
        let remote_items = remote.list_items().await?;
        reconcile(store, vault_key, &remote_items, &mut report)?;

        let pending: Vec<StoredItem> = store.list_all_with_state()?.into_iter().filter(|i| i.sync.dirty).collect();
        let mut any_rejected = false;
        for item in pending {
            let revision = item.sync.synced_revision + 1;
            // The revision is authenticated (AAD v3), so the outgoing version
            // is re-sealed at exactly the revision it will have on the server.
            let mut record = vault::unseal_item(vault_key, &item.sealed)?;
            record.revision = revision;
            let outgoing = vault::seal_item(vault_key, &record)?;
            let precondition = match (&item.sync.remote_update_time, item.sync.synced_revision) {
                (Some(update_time), synced) if synced > 0 => Precondition::UpdateTime(update_time.clone()),
                _ => Precondition::MustNotExist,
            };
            match remote.commit_item(&outgoing, &precondition).await? {
                CommitOutcome::Committed { update_time } => {
                    store.mark_pushed(&outgoing, &update_time, item.sync.local_seq)?;
                    report.pushed += 1;
                }
                CommitOutcome::Rejected => any_rejected = true,
            }
        }
        if !any_rejected {
            return Ok(report);
        }
    }
    Err(SyncError::TooManyRetries)
}

fn reconcile<S: ItemStore>(store: &S, vault_key: &VaultKey, remote_items: &[RemoteItem], report: &mut SyncReport) -> Result<(), SyncError> {
    let mut seen_remote = std::collections::HashSet::new();

    for remote in remote_items {
        seen_remote.insert(remote.sealed.id);
        if vault::unseal_item_strict(vault_key, &remote.sealed).is_err() {
            report.rejected_remote += 1;
            continue;
        }

        let Some(local) = store.get_with_state(remote.sealed.id)? else {
            if store.apply_remote(&remote.sealed, &remote.update_time, None)? {
                report.pulled += 1;
            }
            continue;
        };
        let synced = local.sync.synced_revision;

        if remote.sealed.revision < synced {
            // Firestore rules make revisions monotonic; a lower one means a
            // rolled-back or replayed document. Never move backwards.
            report.rejected_remote += 1;
            continue;
        }

        if !local.sync.dirty {
            if remote.sealed.revision > synced {
                if store.apply_remote(&remote.sealed, &remote.update_time, Some(local.sync.local_seq))? {
                    report.pulled += 1;
                }
            } else if local.sync.remote_update_time.as_deref() != Some(remote.update_time.as_str()) {
                store.set_remote_update_time(remote.sealed.id, &remote.update_time)?;
            }
            continue;
        }

        if remote.sealed.revision == synced {
            // Nobody else touched it since our base: our push will apply.
            if local.sync.remote_update_time.as_deref() != Some(remote.update_time.as_str()) {
                store.set_remote_update_time(remote.sealed.id, &remote.update_time)?;
            }
            continue;
        }

        // remote.revision > synced && local dirty: a real conflict.
        resolve_conflict(store, vault_key, &local, remote, report)?;
    }

    // Local items the server doesn't have (never pushed, or the remote
    // copy was removed out-of-band): push them as new documents. The
    // `MustNotExist` precondition makes a wrong guess harmless.
    for local in store.list_all_with_state()? {
        if local.sync.synced_revision > 0 && !seen_remote.contains(&local.sealed.id) {
            store.reset_sync_state(local.sealed.id)?;
        }
    }
    Ok(())
}

fn resolve_conflict<S: ItemStore>(
    store: &S,
    vault_key: &VaultKey,
    local: &StoredItem,
    remote: &RemoteItem,
    report: &mut SyncReport,
) -> Result<(), SyncError> {
    let id = remote.sealed.id;
    let local_record = vault::unseal_item(vault_key, &local.sealed)?;
    let remote_record = vault::unseal_item(vault_key, &remote.sealed)?;

    // If the user edited the item again after `local` was read, leave it
    // dirty: the next round compares against that newer edit instead.
    if !store.apply_remote(&remote.sealed, &remote.update_time, Some(local.sync.local_seq))? {
        return Ok(());
    }
    report.pulled += 1;

    match (&local_record.item, &remote_record.item) {
        // Both deleted: nothing to preserve.
        (None, None) => {}
        // Deleted here, edited there: the remote edit (now applied) wins.
        (None, Some(_)) => report.conflicts.push(ConflictInfo {
            item_id: id,
            copy_id: None,
            kind: ConflictKind::DeletedLocallyEditedRemotely,
        }),
        (Some(local_item), remote_item) => {
            if remote_item.as_ref() != Some(local_item) {
                let copy_id = save_conflict_copy(store, vault_key, local_item)?;
                report.conflicts.push(ConflictInfo {
                    item_id: id,
                    copy_id,
                    kind: if remote_item.is_some() {
                        ConflictKind::BothEdited
                    } else {
                        ConflictKind::EditedLocallyDeletedRemotely
                    },
                });
            }
        }
    }
    Ok(())
}

/// Stores the losing local version as a brand-new item. Passkeys are
/// copied as-is (their `rp_id` must stay intact to keep working).
fn save_conflict_copy<S: ItemStore>(store: &S, vault_key: &VaultKey, item: &VaultItem) -> Result<Option<Uuid>, SyncError> {
    let renamed = match item.clone() {
        VaultItem::Login { title, username, password, url, totp_secret, notes } => VaultItem::Login {
            title: format!("{title}{CONFLICT_SUFFIX}"),
            username,
            password,
            url,
            totp_secret,
            notes,
        },
        VaultItem::Note { title, content } => VaultItem::Note {
            title: format!("{title}{CONFLICT_SUFFIX}"),
            content,
        },
        VaultItem::Card { title, cardholder_name, number, expiry, cvv, notes } => VaultItem::Card {
            title: format!("{title}{CONFLICT_SUFFIX}"),
            cardholder_name,
            number,
            expiry,
            cvv,
            notes,
        },
        passkey @ VaultItem::Passkey { .. } => passkey,
    };
    let record = VaultRecord::new(renamed);
    let sealed = vault::seal_item(vault_key, &record)?;
    store.save_local(&sealed)?;
    Ok(Some(record.id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaSyncOutcome {
    Unchanged,
    /// Local meta was uploaded (first device, or a local password/recovery
    /// change was pushed).
    Uploaded,
    /// Remote wrappings replaced the local synced wrappings (password changed
    /// on another device). Caller must persist `local`.
    Adopted,
    /// Both sides changed the synced wrappings; the remote change was kept
    /// (the local one was discarded). Caller must persist `local`.
    ConflictRemoteKept,
}

/// Marks the synced parts of the local `VaultMeta` (master-password and
/// recovery wrappings, KDF params) as changed, e.g. after a password reset.
pub fn mark_meta_dirty<S: ItemStore>(store: &S) -> Result<(), SyncError> {
    store.set_setting(META_DIRTY, "1")?;
    Ok(())
}

/// Records a remote meta the caller has just adopted wholesale (a new
/// device joining an existing account vault).
pub fn record_adopted_meta<S: ItemStore>(store: &S, remote: &RemoteMeta) -> Result<(), SyncError> {
    store.set_setting(META_SYNCED_REVISION, &remote.revision.to_string())?;
    store.set_setting(META_UPDATE_TIME, &remote.update_time)?;
    store.set_setting(META_DIRTY, "0")?;
    Ok(())
}

fn replace_synced_wrappings(local: &mut VaultMeta, remote: &VaultMeta) {
    local.kdf_params = remote.kdf_params.clone();
    local.meta_mac = remote.meta_mac.clone();
    local
        .wrapped_keys
        .retain(|w| !matches!(w.method, WrapMethod::MasterPassword | WrapMethod::RecoveryKey));
    local.wrapped_keys.extend(
        remote
            .wrapped_keys
            .iter()
            .filter(|w| matches!(w.method, WrapMethod::MasterPassword | WrapMethod::RecoveryKey))
            .cloned(),
    );
}

/// Syncs the vault meta. Everything uploaded is MAC'd under the vault key;
/// remote meta is only adopted if its MAC verifies under the same key.
pub async fn sync_meta<S: ItemStore, R: Remote>(store: &S, local: &mut VaultMeta, vault_key: &VaultKey, remote: &R) -> Result<MetaSyncOutcome, SyncError> {
    let local_vault_id = local
        .vault_id
        .clone()
        .ok_or_else(|| SyncError::Protocol("local vault has no vault_id".into()))?;
    let synced_revision: u64 = store.get_setting(META_SYNCED_REVISION)?.and_then(|s| s.parse().ok()).unwrap_or(0);
    let dirty = store.get_setting(META_DIRTY)?.as_deref() == Some("1");

    for _ in 0..MAX_ROUNDS {
        let Some(current) = remote.get_meta().await? else {
            local.seal_mac(vault_key);
            match remote.commit_meta(local, 1, &Precondition::MustNotExist).await? {
                CommitOutcome::Committed { update_time } => {
                    store.set_setting(META_SYNCED_REVISION, "1")?;
                    store.set_setting(META_UPDATE_TIME, &update_time)?;
                    store.set_setting(META_DIRTY, "0")?;
                    return Ok(MetaSyncOutcome::Uploaded);
                }
                CommitOutcome::Rejected => continue,
            }
        };

        if current.meta.vault_id.as_deref() != Some(local_vault_id.as_str()) {
            return Err(SyncError::DifferentVault {
                remote_vault_id: current.meta.vault_id.unwrap_or_default(),
            });
        }

        if current.revision > synced_revision {
            if !current.meta.verify_mac(vault_key) {
                return Err(SyncError::MetaAuthentication);
            }
            replace_synced_wrappings(local, &current.meta);
            record_adopted_meta(store, &current)?;
            return Ok(if dirty { MetaSyncOutcome::ConflictRemoteKept } else { MetaSyncOutcome::Adopted });
        }

        if !dirty {
            if store.get_setting(META_UPDATE_TIME)?.as_deref() != Some(current.update_time.as_str()) {
                store.set_setting(META_UPDATE_TIME, &current.update_time)?;
            }
            return Ok(MetaSyncOutcome::Unchanged);
        }

        let revision = current.revision + 1;
        local.seal_mac(vault_key);
        match remote.commit_meta(local, revision, &Precondition::UpdateTime(current.update_time.clone())).await? {
            CommitOutcome::Committed { update_time } => {
                store.set_setting(META_SYNCED_REVISION, &revision.to_string())?;
                store.set_setting(META_UPDATE_TIME, &update_time)?;
                store.set_setting(META_DIRTY, "0")?;
                return Ok(MetaSyncOutcome::Uploaded);
            }
            CommitOutcome::Rejected => continue,
        }
    }
    Err(SyncError::TooManyRetries)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;
    use crate::crypto::{envelope, KdfParams, KdfProfile, MasterKey};
    use crate::vault::{LocalStore, MemoryStore, SealedItem};

    type CommitHook = Box<dyn FnOnce(&FakeFirestore)>;

    /// In-memory Firestore with the same write semantics as production:
    /// `updateTime` preconditions plus the `firestore.rules` revision checks.
    #[derive(Default)]
    struct FakeFirestore {
        items: RefCell<BTreeMap<Uuid, RemoteItem>>,
        meta: RefCell<Option<RemoteMeta>>,
        clock: RefCell<u64>,
        /// Test hook: runs right before the next item commit is applied.
        before_commit: RefCell<Option<CommitHook>>,
    }

    impl FakeFirestore {
        fn tick(&self) -> String {
            let mut clock = self.clock.borrow_mut();
            *clock += 1;
            format!("t{clock:06}")
        }

        fn check(existing: Option<(&str, u64)>, revision: u64, precondition: &Precondition) -> bool {
            match (existing, precondition) {
                (None, Precondition::MustNotExist) => revision == 1,
                (Some((time, prev)), Precondition::UpdateTime(expected)) => time == expected && revision == prev + 1,
                _ => false,
            }
        }
    }

    impl Remote for FakeFirestore {
        async fn list_items(&self) -> Result<Vec<RemoteItem>, SyncError> {
            Ok(self.items.borrow().values().cloned().collect())
        }

        async fn commit_item(&self, item: &SealedItem, precondition: &Precondition) -> Result<CommitOutcome, SyncError> {
            let hook = self.before_commit.borrow_mut().take();
            if let Some(hook) = hook {
                hook(self);
            }
            let existing = self.items.borrow().get(&item.id).map(|r| (r.update_time.clone(), r.sealed.revision));
            if !Self::check(existing.as_ref().map(|(t, r)| (t.as_str(), *r)), item.revision, precondition) {
                return Ok(CommitOutcome::Rejected);
            }
            let update_time = self.tick();
            self.items.borrow_mut().insert(
                item.id,
                RemoteItem {
                    sealed: item.clone(),
                    update_time: update_time.clone(),
                },
            );
            Ok(CommitOutcome::Committed { update_time })
        }

        async fn get_meta(&self) -> Result<Option<RemoteMeta>, SyncError> {
            Ok(self.meta.borrow().clone())
        }

        async fn commit_meta(&self, meta: &VaultMeta, revision: u64, precondition: &Precondition) -> Result<CommitOutcome, SyncError> {
            let existing = self.meta.borrow().as_ref().map(|m| (m.update_time.clone(), m.revision));
            if !Self::check(existing.as_ref().map(|(t, r)| (t.as_str(), *r)), revision, precondition) {
                return Ok(CommitOutcome::Rejected);
            }
            let mut synced_only = meta.clone();
            synced_only
                .wrapped_keys
                .retain(|w| matches!(w.method, WrapMethod::MasterPassword | WrapMethod::RecoveryKey));
            let update_time = self.tick();
            *self.meta.borrow_mut() = Some(RemoteMeta {
                meta: synced_only,
                revision,
                update_time: update_time.clone(),
            });
            Ok(CommitOutcome::Committed { update_time })
        }
    }

    fn key() -> VaultKey {
        VaultKey::new([42u8; 32])
    }

    fn login(title: &str, password: &str) -> VaultItem {
        VaultItem::Login {
            title: title.into(),
            username: "user".into(),
            password: password.into(),
            url: None,
            totp_secret: None,
            notes: None,
        }
    }

    fn add(store: &impl ItemStore, item: VaultItem) -> Uuid {
        let record = VaultRecord::new(item);
        store.save_local(&vault::seal_item(&key(), &record).unwrap()).unwrap();
        record.id
    }

    fn edit(store: &impl ItemStore, id: Uuid, item: VaultItem) {
        let current = vault::unseal_item(&key(), &store.get(id).unwrap().unwrap()).unwrap();
        store.save_local(&vault::seal_item(&key(), &current.updated(item)).unwrap()).unwrap();
    }

    fn delete(store: &impl ItemStore, id: Uuid) {
        let current = vault::unseal_item(&key(), &store.get(id).unwrap().unwrap()).unwrap();
        store.save_local(&vault::seal_item(&key(), &current.tombstoned()).unwrap()).unwrap();
    }

    fn active_titles(store: &impl ItemStore) -> Vec<String> {
        let mut titles: Vec<String> = store
            .list_active()
            .unwrap()
            .iter()
            .map(|s| match vault::unseal_item(&key(), s).unwrap().item.unwrap() {
                VaultItem::Login { title, password, .. } => format!("{title}={password}"),
                VaultItem::Note { title, .. } | VaultItem::Card { title, .. } => title,
                VaultItem::Passkey { rp_id, .. } => rp_id,
            })
            .collect();
        titles.sort();
        titles
    }

    fn sync(store: &impl ItemStore, remote: &FakeFirestore) -> SyncReport {
        pollster::block_on(sync_items(store, &key(), remote)).unwrap()
    }

    #[test]
    fn items_propagate_between_devices() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = LocalStore::open_in_memory().unwrap();

        add(&a, login("GitHub", "one"));
        add(&a, VaultItem::Note { title: "Wifi".into(), content: "x".into() });
        assert_eq!(sync(&a, &remote).pushed, 2);
        assert_eq!(sync(&b, &remote).pulled, 2);
        assert_eq!(active_titles(&a), active_titles(&b));

        // Nothing dirty on either side: a second sync is a no-op.
        let again = sync(&a, &remote);
        assert_eq!((again.pulled, again.pushed), (0, 0));
    }

    #[test]
    fn edits_and_deletes_propagate_with_monotonic_revisions() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = MemoryStore::new();
        let id = add(&a, login("Mail", "v1"));
        sync(&a, &remote);
        sync(&b, &remote);

        // Several offline edits collapse into a single revision bump.
        edit(&a, id, login("Mail", "v2"));
        edit(&a, id, login("Mail", "v3"));
        sync(&a, &remote);
        assert_eq!(remote.items.borrow()[&id].sealed.revision, 2);
        sync(&b, &remote);
        assert_eq!(active_titles(&b), vec!["Mail=v3"]);

        delete(&b, id);
        sync(&b, &remote);
        sync(&a, &remote);
        assert!(active_titles(&a).is_empty());
        assert!(remote.items.borrow()[&id].sealed.deleted);
    }

    #[test]
    fn concurrent_edits_keep_both_versions() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = MemoryStore::new();
        let id = add(&a, login("Bank", "original"));
        sync(&a, &remote);
        sync(&b, &remote);

        edit(&a, id, login("Bank", "from-a"));
        edit(&b, id, login("Bank", "from-b"));
        sync(&a, &remote);
        let report = sync(&b, &remote);

        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].kind, ConflictKind::BothEdited);
        assert_eq!(report.conflicts[0].item_id, id);
        sync(&a, &remote);
        let expected = vec!["Bank (conflict copy)=from-b".to_string(), "Bank=from-a".to_string()];
        assert_eq!(active_titles(&a), expected);
        assert_eq!(active_titles(&b), expected);
    }

    #[test]
    fn identical_concurrent_edits_are_not_a_conflict() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = MemoryStore::new();
        let id = add(&a, login("Same", "v1"));
        sync(&a, &remote);
        sync(&b, &remote);
        edit(&a, id, login("Same", "v2"));
        edit(&b, id, login("Same", "v2"));
        sync(&a, &remote);
        assert!(sync(&b, &remote).conflicts.is_empty());
        assert_eq!(active_titles(&b), vec!["Same=v2"]);
    }

    #[test]
    fn local_edit_survives_remote_delete_and_remote_edit_beats_local_delete() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = MemoryStore::new();
        let x = add(&a, login("X", "1"));
        let y = add(&a, login("Y", "1"));
        sync(&a, &remote);
        sync(&b, &remote);

        delete(&a, x);
        edit(&b, x, login("X", "edited-by-b"));
        edit(&a, y, login("Y", "edited-by-a"));
        delete(&b, y);
        sync(&a, &remote);
        let report = sync(&b, &remote);
        sync(&a, &remote);

        let kinds: Vec<ConflictKind> = report.conflicts.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&ConflictKind::EditedLocallyDeletedRemotely));
        assert!(kinds.contains(&ConflictKind::DeletedLocallyEditedRemotely));
        let expected = vec!["X (conflict copy)=edited-by-b".to_string(), "Y=edited-by-a".to_string()];
        assert_eq!(active_titles(&a), expected);
        assert_eq!(active_titles(&b), expected);
    }

    #[test]
    fn race_between_pull_and_push_is_retried_not_overwritten() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let b = MemoryStore::new();
        let id = add(&a, login("Race", "base"));
        sync(&a, &remote);
        sync(&b, &remote);

        edit(&a, id, login("Race", "from-a"));
        edit(&b, id, login("Race", "from-b"));
        // A's push lands *after* B pulled but *before* B pushes.
        let a_ptr: *const MemoryStore = &a;
        *remote.before_commit.borrow_mut() = Some(Box::new(move |fs: &FakeFirestore| {
            let a = unsafe { &*a_ptr };
            let pending = a.get_with_state(id).unwrap().unwrap();
            let mut record = vault::unseal_item(&key(), &pending.sealed).unwrap();
            record.revision = 2;
            let outgoing = vault::seal_item(&key(), &record).unwrap();
            let precondition = Precondition::UpdateTime(pending.sync.remote_update_time.clone().unwrap());
            let outcome = pollster::block_on(fs.commit_item(&outgoing, &precondition)).unwrap();
            if let CommitOutcome::Committed { update_time } = outcome {
                a.mark_pushed(&outgoing, &update_time, pending.sync.local_seq).unwrap();
            }
        }));
        let report = sync(&b, &remote);
        assert_eq!(report.conflicts.len(), 1, "the lost race must surface as a conflict");
        sync(&a, &remote);
        assert_eq!(active_titles(&a), vec!["Race (conflict copy)=from-b".to_string(), "Race=from-a".to_string()]);
    }

    #[test]
    fn edit_made_during_push_stays_dirty() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let id = add(&a, login("Busy", "v1"));
        let a_ptr: *const MemoryStore = &a;
        *remote.before_commit.borrow_mut() = Some(Box::new(move |_fs: &FakeFirestore| {
            edit(unsafe { &*a_ptr }, id, login("Busy", "v2-during-push"));
        }));
        sync(&a, &remote);
        assert!(a.get_with_state(id).unwrap().unwrap().sync.dirty);
        sync(&a, &remote);
        assert!(!a.get_with_state(id).unwrap().unwrap().sync.dirty);
        let b = MemoryStore::new();
        sync(&b, &remote);
        assert_eq!(active_titles(&b), vec!["Busy=v2-during-push"]);
    }

    #[test]
    fn unauthenticated_remote_documents_never_overwrite_local_data() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let id = add(&a, login("Precious", "keep-me"));
        sync(&a, &remote);

        // Attacker (or corruption) writes garbage, then an unauthenticated
        // empty tombstone, at higher revisions.
        let mut forged = remote.items.borrow()[&id].clone();
        forged.sealed.revision = 2;
        forged.sealed.ciphertext[0] ^= 1;
        forged.update_time = remote.tick();
        remote.items.borrow_mut().insert(id, forged.clone());
        let report = sync(&a, &remote);
        assert_eq!(report.rejected_remote, 1);
        assert_eq!(active_titles(&a), vec!["Precious=keep-me"]);

        forged.sealed.revision = 3;
        forged.sealed.deleted = true;
        forged.sealed.nonce.clear();
        forged.sealed.ciphertext.clear();
        remote.items.borrow_mut().insert(id, forged);
        assert_eq!(sync(&a, &remote).rejected_remote, 1);
        assert_eq!(active_titles(&a), vec!["Precious=keep-me"]);
    }

    #[test]
    fn replayed_old_version_at_a_newer_revision_is_rejected() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        let id = add(&a, login("Bank", "old-password"));
        sync(&a, &remote);
        let first = remote.items.borrow()[&id].clone();
        edit(&a, id, login("Bank", "new-password"));
        sync(&a, &remote);

        // Someone with write access replays version 1 as revision 3.
        let mut replay = first;
        replay.sealed.revision = 3;
        replay.update_time = remote.tick();
        remote.items.borrow_mut().insert(id, replay);
        assert_eq!(sync(&a, &remote).rejected_remote, 1);
        assert_eq!(active_titles(&a), vec!["Bank=new-password"]);
        let b = MemoryStore::new();
        assert_eq!(sync(&b, &remote).rejected_remote, 1, "a new device must not accept it either");
        assert!(active_titles(&b).is_empty());
    }

    #[test]
    fn items_missing_remotely_are_recreated() {
        let remote = FakeFirestore::default();
        let a = MemoryStore::new();
        add(&a, login("Orphan", "1"));
        sync(&a, &remote);
        remote.items.borrow_mut().clear();
        assert_eq!(sync(&a, &remote).pushed, 1);
        assert_eq!(remote.items.borrow().len(), 1);
    }

    fn meta_with_password(vault_key: &VaultKey, master_byte: u8) -> VaultMeta {
        let wrapped = envelope::wrap_with_master_key(&MasterKey::new([master_byte; 32]), vault_key).unwrap();
        let mut meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![wrapped]);
        meta.vault_id = Some("vault-1".into());
        meta
    }

    #[test]
    fn meta_upload_adopt_and_different_vault() {
        let remote = FakeFirestore::default();
        let vault_key = key();
        let a = MemoryStore::new();
        let b = MemoryStore::new();

        let mut meta_a = meta_with_password(&vault_key, 1);
        let device_wrap = envelope::wrap_with_device_key(&crate::crypto::DeviceKeyMaterial::new([5u8; 32]), &vault_key, crate::crypto::DevicePlatform::Windows).unwrap();
        meta_a.wrapped_keys.push(device_wrap);
        assert_eq!(pollster::block_on(sync_meta(&a, &mut meta_a, &vault_key, &remote)).unwrap(), MetaSyncOutcome::Uploaded);
        assert_eq!(remote.meta.borrow().as_ref().unwrap().meta.wrapped_keys.len(), 1, "device wrap must stay local");

        // Device B joins, then the password is changed on A.
        let mut meta_b = remote.meta.borrow().as_ref().unwrap().meta.clone();
        record_adopted_meta(&b, remote.meta.borrow().as_ref().unwrap()).unwrap();
        let new_master = envelope::wrap_with_master_key(&MasterKey::new([2u8; 32]), &vault_key).unwrap();
        meta_a.upsert(new_master);
        mark_meta_dirty(&a).unwrap();
        assert_eq!(pollster::block_on(sync_meta(&a, &mut meta_a, &vault_key, &remote)).unwrap(), MetaSyncOutcome::Uploaded);
        assert_eq!(pollster::block_on(sync_meta(&b, &mut meta_b, &vault_key, &remote)).unwrap(), MetaSyncOutcome::Adopted);
        let unwrapped = envelope::unwrap_with_master_key(&MasterKey::new([2u8; 32]), meta_b.find(WrapMethod::MasterPassword).unwrap()).unwrap();
        assert_eq!(unwrapped.expose(), vault_key.expose());
        assert_eq!(meta_a.wrapped_keys.len(), 2, "A keeps its device wrap");
        assert_eq!(pollster::block_on(sync_meta(&a, &mut meta_a, &vault_key, &remote)).unwrap(), MetaSyncOutcome::Unchanged);

        let c = MemoryStore::new();
        let mut other = meta_with_password(&VaultKey::new([7u8; 32]), 3);
        other.vault_id = Some("vault-2".into());
        assert!(matches!(
            pollster::block_on(sync_meta(&c, &mut other, &VaultKey::new([7u8; 32]), &remote)),
            Err(SyncError::DifferentVault { remote_vault_id }) if remote_vault_id == "vault-1"
        ));

        // Someone with write access swaps in their own wrapping: B refuses it.
        let mut forged = remote.meta.borrow().clone().unwrap();
        forged.meta.wrapped_keys[0] = envelope::wrap_with_master_key(&MasterKey::new([9u8; 32]), &VaultKey::new([8u8; 32])).unwrap();
        forged.revision += 1;
        forged.update_time = remote.tick();
        *remote.meta.borrow_mut() = Some(forged);
        let before = serde_json::to_string(&meta_b).unwrap();
        assert!(matches!(pollster::block_on(sync_meta(&b, &mut meta_b, &vault_key, &remote)), Err(SyncError::MetaAuthentication)));
        assert_eq!(serde_json::to_string(&meta_b).unwrap(), before, "nothing adopted");
    }
}
