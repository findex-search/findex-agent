//! The Watch's memory of which Local ID sits at which Name: `(parent Local ID, Name)` → Local ID.
//! Change Sources that report Names but not the Local ID of a deleted Entry (fanotify, inotify,
//! `ReadDirectoryChangesW` with real file ids) look the id up here. Keys are 64-bit hashes, so
//! an Entry costs about 32 bytes. Pure, tested on every platform.
// Snapshots and per-Folder lookups serve the Linux btrfs recovery only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashMap, HashSet};

use findex_proto::v1::{Change, change};

/// 64-bit FNV-1a of the parent id and the Name bytes.
pub(crate) fn key(parent: u64, name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in parent.to_le_bytes().iter().chain(name) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// `(parent, Name)` → `(Local ID, parent)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Ids {
    map: HashMap<u64, (u64, u64)>,
}

impl Ids {
    /// Records `id` at `(parent, name)`; returns the id that was there before, if different
    /// (that Entry was replaced: deleted, or moved away and another one took its Name).
    pub(crate) fn insert(&mut self, parent: u64, name: &[u8], id: u64) -> Option<u64> {
        self.map
            .insert(key(parent, name), (id, parent))
            .map(|(old, _)| old)
            .filter(|&old| old != id)
    }

    /// Forgets `(parent, name)` and returns the id that was there.
    pub(crate) fn remove(&mut self, parent: u64, name: &[u8]) -> Option<u64> {
        self.map.remove(&key(parent, name)).map(|(id, _)| id)
    }

    /// Every id recorded below Folder `parent`, with its key.
    pub(crate) fn children(&self) -> HashMap<u64, Vec<(u64, u64)>> {
        let mut out: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for (&k, &(id, parent)) in &self.map {
            out.entry(parent).or_default().push((k, id));
        }
        out
    }

    pub(crate) fn remove_key(&mut self, k: u64) {
        self.map.remove(&k);
    }

    /// Snapshot bytes: `header`, the entry count, then `(key, id, parent)` per Entry, LE.
    pub(crate) fn encode(&self, header: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(header.len() + 8 + self.map.len() * 24);
        b.extend_from_slice(header);
        b.extend_from_slice(&(self.map.len() as u64).to_le_bytes());
        for (k, (id, parent)) in &self.map {
            b.extend_from_slice(&k.to_le_bytes());
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&parent.to_le_bytes());
        }
        b
    }

    /// Reads a snapshot written by [`Ids::encode`] with a header of `header_len` bytes; returns
    /// the header and the ids, or `None` when the bytes are cut short or inconsistent.
    pub(crate) fn decode(b: &[u8], header_len: usize) -> Option<(&[u8], Self)> {
        let header = b.get(..header_len)?;
        let word = |at: usize| -> Option<u64> {
            Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
        };
        let n = usize::try_from(word(header_len)?).ok()?;
        let body = header_len + 8;
        if b.len() != body.checked_add(n.checked_mul(24)?)? {
            return None;
        }
        let mut map = HashMap::with_capacity(n);
        for i in 0..n {
            let at = body + i * 24;
            map.insert(word(at)?, (word(at + 8)?, word(at + 16)?));
        }
        Some((header, Self { map }))
    }
}

/// Final clean-up of one round of Changes: a delete whose id is upserted in the same round is a
/// move (the Server moves the Entry with its subtree), so the delete is dropped; repeated
/// upserts of one id keep the last.
pub(crate) fn settle(changes: Vec<Change>) -> Vec<Change> {
    let upserted: HashSet<u64> = changes
        .iter()
        .filter_map(|c| match &c.kind {
            Some(change::Kind::Upsert(r)) => Some(r.local_id),
            _ => None,
        })
        .collect();
    let mut last: HashMap<u64, usize> = HashMap::new();
    for (i, c) in changes.iter().enumerate() {
        if let Some(change::Kind::Upsert(r)) = &c.kind {
            last.insert(r.local_id, i);
        }
    }
    changes
        .into_iter()
        .enumerate()
        .filter(|(i, c)| match &c.kind {
            Some(change::Kind::DeleteLocalId(id)) => !upserted.contains(id),
            Some(change::Kind::Upsert(r)) => last.get(&r.local_id) == Some(i),
            None => false,
        })
        .map(|(_, c)| c)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use findex_proto::v1::EntryRecord;

    fn up(id: u64) -> Change {
        Change {
            kind: Some(change::Kind::Upsert(EntryRecord {
                local_id: id,
                ..EntryRecord::default()
            })),
        }
    }

    fn del(id: u64) -> Change {
        Change {
            kind: Some(change::Kind::DeleteLocalId(id)),
        }
    }

    #[test]
    fn insert_reports_replaced_ids_only() {
        let mut ids = Ids::default();
        assert_eq!(ids.insert(1, b"a", 10), None);
        assert_eq!(ids.insert(1, b"a", 10), None);
        assert_eq!(ids.insert(1, b"a", 11), Some(10));
        assert_eq!(ids.remove(1, b"a"), Some(11));
        assert_eq!(ids.remove(1, b"a"), None);
        assert_ne!(key(1, b"a"), key(2, b"a"));
        assert_ne!(key(1, b"a"), key(1, b"b"));
    }

    #[test]
    fn moves_drop_their_delete_and_duplicates_keep_the_last() {
        let out = settle(vec![del(5), up(7), up(5), del(9), up(7)]);
        let kinds: Vec<_> = out.into_iter().filter_map(|c| c.kind).collect();
        assert_eq!(kinds.len(), 3);
        assert!(matches!(kinds[0], change::Kind::Upsert(ref r) if r.local_id == 5));
        assert!(matches!(kinds[1], change::Kind::DeleteLocalId(9)));
        assert!(matches!(kinds[2], change::Kind::Upsert(ref r) if r.local_id == 7));
    }

    #[test]
    fn snapshot_round_trips_and_rejects_truncation() {
        let mut ids = Ids::default();
        ids.insert(1, b"a", 10);
        ids.insert(10, b"b", 11);
        let b = ids.encode(b"HDR!");
        let (h, back) = Ids::decode(&b, 4).unwrap_or((b"", Ids::default()));
        assert_eq!((h, &back), (&b"HDR!"[..], &ids));
        assert_eq!(back.children().get(&10).map(Vec::len), Some(1));
        assert!(Ids::decode(&b[..b.len() - 1], 4).is_none());
    }
}
