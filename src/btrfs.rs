//! btrfs Gap recovery by generation, the pure part: search keys for `BTRFS_IOC_TREE_SEARCH_V2`,
//! parsing its result buffer, and which Folders changed since a generation
//! (docs/research/fast-enumeration-non-ntfs.md §4.2). Every tree item carries the transaction
//! that last changed it; an `INODE_ITEM` whose `transid` is above the Cursor's generation was
//! created, written, renamed or had a child added or removed since then. Changed Folders are
//! re-listed; for a changed File its parent Folder (from `INODE_REF`) is. Unit-tested on every
//! platform; `linsys` makes the ioctls.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeSet, HashMap};

/// `BTRFS_INODE_ITEM_KEY`.
pub(crate) const INODE_ITEM: u32 = 1;
/// `BTRFS_INODE_REF_KEY`: key offset = parent inode, data = index (8), `name_len` (2), Name.
pub(crate) const INODE_REF: u32 = 12;
/// `BTRFS_FIRST_FREE_OBJECTID`: the first inode of a subvolume (its root folder).
pub(crate) const FIRST_FREE_OBJECTID: u64 = 256;
/// `S_IFMT` / `S_IFDIR`.
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
/// `btrfs_ioctl_search_header`: transid, objectid, offset (u64 each), type, len (u32 each).
const HEADER_LEN: usize = 32;

/// One item of a tree search result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) objectid: u64,
    pub(crate) offset: u64,
    pub(crate) kind: u32,
    pub(crate) data: Vec<u8>,
}

/// A search key over the subvolume tree of the searched descriptor (tree id 0), all item types,
/// from `(objectid, type, offset)` on, for leaves written in or after `min_transid`.
pub(crate) fn search_key(from: (u64, u32, u64), min_transid: u64, nr_items: u32) -> [u64; 13] {
    let (objectid, kind, offset) = from;
    let mut k = [0u64; 13];
    k[1] = objectid;
    k[2] = u64::MAX;
    k[3] = offset;
    k[4] = u64::MAX;
    k[5] = min_transid;
    k[6] = u64::MAX;
    // `min_type` and `max_type` share word 7; `nr_items` is the low half of word 8. Native
    // endianness: the kernel reads the struct in place.
    k[7] = halves(kind, u32::from(u8::MAX));
    k[8] = halves(nr_items, 0);
    k
}

/// Two u32 fields laid out in one native-endian u64 word: `first` at the lower address.
fn halves(first: u32, second: u32) -> u64 {
    let mut w = [0u8; 8];
    w[..4].copy_from_slice(&first.to_ne_bytes());
    w[4..].copy_from_slice(&second.to_ne_bytes());
    u64::from_ne_bytes(w)
}

/// The item count the kernel wrote back into a search key.
pub(crate) fn returned_items(key: &[u64; 13]) -> u32 {
    let w = key[8].to_ne_bytes();
    u32::from_ne_bytes([w[0], w[1], w[2], w[3]])
}

/// Where the next search starts after the last item seen; `None` at the end of the key space.
pub(crate) fn next_key(last: &Item) -> Option<(u64, u32, u64)> {
    if let Some(offset) = last.offset.checked_add(1) {
        return Some((last.objectid, last.kind, offset));
    }
    if last.kind < u32::from(u8::MAX) {
        return Some((last.objectid, last.kind + 1, 0));
    }
    Some((last.objectid.checked_add(1)?, 0, 0))
}

fn word(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn half(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Parses `count` items from a search result buffer; `None` when the buffer is cut short.
pub(crate) fn parse_items(buf: &[u8], count: u32) -> Option<Vec<Item>> {
    let mut out = Vec::with_capacity(count as usize);
    let mut at = 0usize;
    for _ in 0..count {
        let objectid = word(buf, at + 8)?;
        let offset = word(buf, at + 16)?;
        let kind = half(buf, at + 24)?;
        let len = half(buf, at + 28)? as usize;
        let data = buf.get(at + HEADER_LEN..at + HEADER_LEN + len)?.to_vec();
        out.push(Item {
            objectid,
            offset,
            kind,
            data,
        });
        at += HEADER_LEN + len;
    }
    Some(out)
}

/// What a search since a generation found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Delta {
    /// Folders to re-list: changed Folders and the parents of changed Files.
    pub(crate) folders: BTreeSet<u64>,
    /// Changed inodes of any kind (their own record must be re-sent).
    pub(crate) changed: BTreeSet<u64>,
    files: BTreeSet<u64>,
    parents: HashMap<u64, Vec<u64>>,
}

impl Delta {
    /// Adds a batch of items. `INODE_ITEM`s count only when their own `transid` (the inode's
    /// last change, @8) is above `since`: tree search returns whole leaves, which also hold
    /// unchanged neighbours.
    pub(crate) fn add(&mut self, items: &[Item], since: u64) {
        for it in items {
            if it.objectid < FIRST_FREE_OBJECTID {
                continue;
            }
            match it.kind {
                INODE_ITEM => {
                    let (Some(transid), Some(mode)) = (word(&it.data, 8), half(&it.data, 52))
                    else {
                        continue;
                    };
                    if transid <= since {
                        continue;
                    }
                    self.changed.insert(it.objectid);
                    if mode & S_IFMT == S_IFDIR {
                        self.folders.insert(it.objectid);
                    } else {
                        self.files.insert(it.objectid);
                    }
                }
                INODE_REF => self.parents.entry(it.objectid).or_default().push(it.offset),
                _ => {}
            }
        }
    }

    /// Ends the search: the parents of changed Files join the Folders to re-list. A File whose
    /// parent is unknown (no `INODE_REF` came back) makes the delta incomplete: `false`.
    pub(crate) fn finish(&mut self) -> bool {
        let mut complete = true;
        for f in &self.files {
            match self.parents.get(f) {
                Some(ps) => self.folders.extend(ps.iter().copied()),
                None => complete = false,
            }
        }
        complete
    }
}

/// The path of Folder `rel` (as `INO_LOOKUP` returns it, below the subvolume root, with a
/// trailing `/`) relative to the Index Root at `root_rel` below the same subvolume root;
/// `None` when the Folder is outside the Index Root.
pub(crate) fn below_root<'a>(rel: &'a [u8], root_rel: &[u8]) -> Option<&'a [u8]> {
    let rest = rel.strip_prefix(root_rel)?;
    Some(rest.strip_suffix(b"/").unwrap_or(rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inode(id: u64, transid: u64, dir: bool) -> Item {
        let mut data = vec![0u8; 160];
        data[8..16].copy_from_slice(&transid.to_ne_bytes());
        let mode: u32 = if dir { S_IFDIR | 0o755 } else { 0o100_644 };
        data[52..56].copy_from_slice(&mode.to_ne_bytes());
        Item {
            objectid: id,
            offset: 0,
            kind: INODE_ITEM,
            data,
        }
    }

    fn iref(id: u64, parent: u64) -> Item {
        Item {
            objectid: id,
            offset: parent,
            kind: INODE_REF,
            data: vec![0; 12],
        }
    }

    fn raw(items: &[Item]) -> Vec<u8> {
        let mut b = Vec::new();
        for it in items {
            b.extend_from_slice(&9u64.to_ne_bytes());
            b.extend_from_slice(&it.objectid.to_ne_bytes());
            b.extend_from_slice(&it.offset.to_ne_bytes());
            b.extend_from_slice(&it.kind.to_ne_bytes());
            b.extend_from_slice(&u32::try_from(it.data.len()).unwrap_or(0).to_ne_bytes());
            b.extend_from_slice(&it.data);
        }
        b
    }

    #[test]
    fn parses_items_and_rejects_short_buffers() {
        let items = vec![inode(300, 5, false), iref(300, 256)];
        let b = raw(&items);
        assert_eq!(parse_items(&b, 2), Some(items));
        assert_eq!(parse_items(&b[..b.len() - 1], 2), None);
        assert_eq!(parse_items(&b, 0), Some(Vec::new()));
    }

    #[test]
    fn changed_folders_and_parents_of_changed_files() {
        let mut d = Delta::default();
        d.add(
            &[
                inode(256, 10, true),  // root folder, changed
                inode(257, 3, true),   // unchanged neighbour in the same leaf
                inode(300, 11, false), // changed File
                iref(300, 257),
                inode(5, 99, true), // below FIRST_FREE_OBJECTID: not an Entry
            ],
            4,
        );
        assert!(d.finish());
        assert_eq!(
            d.folders.iter().copied().collect::<Vec<_>>(),
            vec![256, 257]
        );
        assert_eq!(
            d.changed.iter().copied().collect::<Vec<_>>(),
            vec![256, 300]
        );
        let mut orphan = Delta::default();
        orphan.add(&[inode(400, 9, false)], 4);
        assert!(!orphan.finish());
    }

    #[test]
    fn search_keys_and_continuation() {
        let k = search_key((256, 0, 0), 42, 4096);
        assert_eq!((k[1], k[5], returned_items(&k)), (256, 42, 4096));
        let last = Item {
            objectid: 7,
            offset: u64::MAX,
            kind: 12,
            data: Vec::new(),
        };
        assert_eq!(next_key(&last), Some((7, 13, 0)));
        let last = Item { offset: 3, ..last };
        assert_eq!(next_key(&last), Some((7, 12, 4)));
        let end = Item {
            objectid: u64::MAX,
            offset: u64::MAX,
            kind: 255,
            data: Vec::new(),
        };
        assert_eq!(next_key(&end), None);
    }

    #[test]
    fn folder_paths_below_the_index_root() {
        assert_eq!(
            below_root(b"home/alex/docs/", b"home/alex/"),
            Some(&b"docs"[..])
        );
        assert_eq!(below_root(b"home/alex/", b"home/alex/"), Some(&b""[..]));
        assert_eq!(below_root(b"", b""), Some(&b""[..]));
        assert_eq!(below_root(b"srv/", b"home/alex/"), None);
    }
}
