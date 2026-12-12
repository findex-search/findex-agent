//! USN journal data, platform-independent: parsing `USN_RECORD_V2` (NTFS) and `USN_RECORD_V3`
//! (`ReFS`, 128-bit file ids) buffers from `FSCTL_READ_USN_JOURNAL`, mapping them to Changes,
//! and the Cursor (journal id + next USN). Only `ntfs.rs` talks to Windows; this module is plain bytes,
//! so it is unit-tested on every platform.
#![cfg_attr(not(windows), allow(dead_code))] // used by the Windows Change Source and tests

use findex_proto::v1::{Change, EntryKind, EntryRecord, NameEncoding, RawName, change};

/// `FILE_ATTRIBUTE_DIRECTORY`.
const ATTR_DIRECTORY: u32 = 0x10;
/// `USN_REASON_FILE_DELETE`.
pub(crate) const REASON_DELETE: u32 = 0x0000_0200;
/// `USN_REASON_RENAME_OLD_NAME`: the record carries the old name; the matching `NEW_NAME` record
/// follows, so it's skipped.
const REASON_RENAME_OLD: u32 = 0x0000_1000;

/// One parsed `USN_RECORD_V2` or `V3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsnRecord {
    /// Local ID: the file reference number (NTFS), or the 128-bit id folded ([`fold_id`]).
    pub(crate) frn: u64,
    pub(crate) parent_frn: u64,
    /// The full 128-bit file id (NTFS ids zero-extended), for opening the file by id.
    pub(crate) id: u128,
    pub(crate) usn: i64,
    pub(crate) reason: u32,
    pub(crate) attributes: u32,
    pub(crate) name: Vec<u16>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn u128_at(b: &[u8], at: usize) -> Option<u128> {
    Some(u128::from_le_bytes(b.get(at..at + 16)?.try_into().ok()?))
}

/// A 128-bit file id as a Local ID: NTFS ids (upper half zero) stay the file reference number;
/// `ReFS` ids are hashed (64-bit FNV-1a) into the positive `i64` range, never 0.
pub(crate) fn fold_id(id: u128) -> u64 {
    let b = id.to_le_bytes();
    let half = |r: std::ops::Range<usize>| {
        b.get(r)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    };
    if half(8..16) == 0 {
        return half(0..8);
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h & (u64::MAX >> 1)).max(1)
}

/// Field offsets of one record version: ids, USN, reason, attributes, Name length and offset,
/// and the fixed header size.
struct Layout {
    wide_ids: bool,
    usn: usize,
    reason: usize,
    attributes: usize,
    name_len: usize,
    header: usize,
}

const V2: Layout = Layout {
    wide_ids: false,
    usn: 24,
    reason: 40,
    attributes: 52,
    name_len: 56,
    header: 60,
};

const V3: Layout = Layout {
    wide_ids: true,
    usn: 40,
    reason: 56,
    attributes: 68,
    name_len: 72,
    header: 76,
};

fn parse_one(rec: &[u8], l: &Layout) -> Option<UsnRecord> {
    let (id, parent) = if l.wide_ids {
        (u128_at(rec, 8)?, u128_at(rec, 24)?)
    } else {
        (u128::from(u64_at(rec, 8)?), u128::from(u64_at(rec, 16)?))
    };
    let name_len = usize::from(u16_at(rec, l.name_len)?);
    let name_off = usize::from(u16_at(rec, l.name_len + 2)?);
    let raw = rec.get(name_off..name_off + name_len)?;
    Some(UsnRecord {
        frn: fold_id(id),
        parent_frn: fold_id(parent),
        id,
        usn: i64::from_le_bytes(rec.get(l.usn..l.usn + 8)?.try_into().ok()?),
        reason: u32_at(rec, l.reason)?,
        attributes: u32_at(rec, l.attributes)?,
        name: raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect(),
    })
}

/// Parses consecutive `USN_RECORD_V2`/`V3` records. Returns the records and whether the whole
/// buffer was understood: a malformed record or another version stops parsing, and the caller
/// must treat the rest as lost (a Gap), never skip past it silently.
pub(crate) fn parse_records(mut b: &[u8]) -> (Vec<UsnRecord>, bool) {
    let mut out = Vec::new();
    while let Some(len) = u32_at(b, 0) {
        let len = len as usize;
        let layout = match u16_at(b, 4) {
            Some(2) => &V2,
            Some(3) => &V3,
            _ => return (out, false),
        };
        // Records are 8-byte aligned and at least their fixed header long.
        if len < layout.header || len > b.len() {
            return (out, false);
        }
        match parse_one(&b[..len], layout) {
            Some(r) => out.push(r),
            None => return (out, false),
        }
        b = &b[len..];
    }
    // Fewer than 4 bytes left (or none): trailing padding is fine, anything else is not.
    (out, b.iter().all(|&x| x == 0))
}

/// MFT record number of an NTFS volume's root folder. The root itself isn't an Entry; its
/// children get parent Local ID 0.
const ROOT_RECORD: u64 = 5;

/// True when `frn` (sequence number in the top 16 bits) names the volume root.
pub(crate) fn is_root(frn: u64) -> bool {
    frn & 0x0000_FFFF_FFFF_FFFF == ROOT_RECORD
}

/// How to recognize the volume's root folder (not an Entry; its children get parent 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root {
    /// NTFS: MFT record 5.
    Ntfs,
    /// `ReFS`: the root folder's (folded) id, read from the volume.
    Id(u64),
}

impl Root {
    pub(crate) fn is(self, id: u64) -> bool {
        match self {
            Self::Ntfs => is_root(id),
            Self::Id(root) => id == root,
        }
    }
}

/// Maps a record to a Change. Returns `None` for records that carry no Change of their own (the
/// old half of a rename, or the root folder).
pub(crate) fn to_change(r: &UsnRecord, root: Root) -> Option<Change> {
    if root.is(r.frn) {
        return None;
    }
    if r.reason & REASON_DELETE != 0 {
        return Some(Change {
            kind: Some(change::Kind::DeleteLocalId(r.frn)),
        });
    }
    // The old-name half of a rename: the new-name record that follows carries the real state.
    if r.reason & REASON_RENAME_OLD != 0 {
        return None;
    }
    Some(Change {
        kind: Some(change::Kind::Upsert(record(r, root))),
    })
}

/// The `EntryRecord` for a record. Size and dates aren't in USN records (raw MFT read: later).
pub(crate) fn record(r: &UsnRecord, root: Root) -> EntryRecord {
    // Reparse points stay Files until the MFT read can tell name-surrogate tags (links) apart.
    let kind = if r.attributes & ATTR_DIRECTORY != 0 {
        EntryKind::Folder
    } else {
        EntryKind::File
    };
    EntryRecord {
        local_id: r.frn,
        parent_local_id: if root.is(r.parent_frn) {
            0
        } else {
            r.parent_frn
        },
        name: Some(RawName {
            bytes: r.name.iter().flat_map(|u| u.to_le_bytes()).collect(),
            encoding: NameEncoding::Utf16le.into(),
        }),
        kind: kind.into(),
        attributes: Some(findex_proto::v1::Attributes {
            windows_attributes: Some(r.attributes),
            ..findex_proto::v1::Attributes::default()
        }),
    }
}

/// Cursor bytes: journal id (8) + next USN (8), little endian.
pub(crate) fn encode_cursor(journal_id: u64, next_usn: i64) -> Vec<u8> {
    let mut c = journal_id.to_le_bytes().to_vec();
    c.extend_from_slice(&next_usn.to_le_bytes());
    c
}

pub(crate) fn decode_cursor(c: &[u8]) -> Option<(u64, i64)> {
    Some((
        u64_at(c, 0)?,
        i64::from_le_bytes(c.get(8..16)?.try_into().ok()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds one `USN_RECORD_V2` the way NTFS lays it out.
    fn raw(frn: u64, parent: u64, usn: i64, reason: u32, attributes: u32, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (60 + name.len()).next_multiple_of(8);
        let mut b = vec![0u8; len];
        b[0..4].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[8..16].copy_from_slice(&frn.to_le_bytes());
        b[16..24].copy_from_slice(&parent.to_le_bytes());
        b[24..32].copy_from_slice(&usn.to_le_bytes());
        b[40..44].copy_from_slice(&reason.to_le_bytes());
        b[52..56].copy_from_slice(&attributes.to_le_bytes());
        b[56..58].copy_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
        b[58..60].copy_from_slice(&60u16.to_le_bytes());
        b[60..60 + name.len()].copy_from_slice(&name);
        b
    }

    const ROOT: u64 = 0x0005_0000_0000_0005;

    #[test]
    fn parses_consecutive_records_and_stops_at_garbage() {
        let mut buf = raw(100, ROOT, 1, 0, ATTR_DIRECTORY, "Users");
        buf.extend(raw(101, 100, 2, 0, 0x20, "notes.txt"));
        let (recs, complete) = parse_records(&buf);
        assert!(complete);
        assert_eq!(recs.len(), 2);
        buf.extend([0xff; 7]); // trailing junk must not be read as a record, and is reported
        let (recs, complete) = parse_records(&buf);
        assert_eq!((recs.len(), complete), (2, false));
        assert_eq!(String::from_utf16_lossy(&recs[1].name), "notes.txt");
        assert_eq!(
            (recs[1].frn, recs[1].parent_frn, recs[1].usn),
            (101, 100, 2)
        );
    }

    #[test]
    fn root_children_get_parent_zero_and_folders_are_folders() {
        let (recs, _) = parse_records(&raw(100, ROOT, 1, 0, ATTR_DIRECTORY, "Users"));
        let r = record(&recs[0], Root::Ntfs);
        assert_eq!((r.parent_local_id, r.kind()), (0, EntryKind::Folder));
    }

    #[test]
    fn deletes_and_rename_halves() {
        let (del, _) = parse_records(&raw(7, 100, 3, REASON_DELETE, 0x20, "x"));
        assert!(matches!(
            to_change(&del[0], Root::Ntfs).and_then(|c| c.kind),
            Some(change::Kind::DeleteLocalId(7))
        ));
        let (old, _) = parse_records(&raw(7, 100, 4, REASON_RENAME_OLD, 0x20, "x"));
        assert!(to_change(&old[0], Root::Ntfs).is_none());
    }

    #[test]
    fn truncated_record_is_not_read() {
        let mut buf = raw(1, ROOT, 1, 0, 0x20, "a");
        buf.truncate(buf.len() - 4);
        assert_eq!(parse_records(&buf), (Vec::new(), false));
    }

    #[test]
    fn root_record_is_not_an_entry() {
        let (root, _) = parse_records(&raw(ROOT, ROOT, 1, 0, ATTR_DIRECTORY, "."));
        assert!(to_change(&root[0], Root::Ntfs).is_none());
        assert!(is_root(0x0007_0000_0000_0005));
        assert!(!is_root(0x0005_0000_0000_0006));
    }

    /// Builds one `USN_RECORD_V3` the way `ReFS` lays it out.
    fn raw_v3(
        id: u128,
        parent: u128,
        usn: i64,
        reason: u32,
        attributes: u32,
        name: &str,
    ) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (76 + name.len()).next_multiple_of(8);
        let mut b = vec![0u8; len];
        b[0..4].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_le_bytes());
        b[4..6].copy_from_slice(&3u16.to_le_bytes());
        b[8..24].copy_from_slice(&id.to_le_bytes());
        b[24..40].copy_from_slice(&parent.to_le_bytes());
        b[40..48].copy_from_slice(&usn.to_le_bytes());
        b[56..60].copy_from_slice(&reason.to_le_bytes());
        b[68..72].copy_from_slice(&attributes.to_le_bytes());
        b[72..74].copy_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
        b[74..76].copy_from_slice(&76u16.to_le_bytes());
        b[76..76 + name.len()].copy_from_slice(&name);
        b
    }

    #[test]
    fn parses_v3_records_with_128_bit_ids() {
        let root: u128 = 0x0000_0000_0000_0700_0000_0000_0000_0000;
        let dir: u128 = 0x0000_0000_0000_0701_0000_0000_0000_0802;
        let mut buf = raw_v3(dir, root, 10, 0, ATTR_DIRECTORY, "Projects");
        buf.extend(raw(101, 100, 11, 0, 0x20, "v2.txt")); // versions may mix
        buf.extend(raw_v3(dir + 1, dir, 12, REASON_DELETE, 0x20, "gone.txt"));
        let (recs, complete) = parse_records(&buf);
        assert!(complete);
        assert_eq!(recs.len(), 3);
        assert_eq!((recs[0].id, recs[0].usn), (dir, 10));
        assert_eq!(String::from_utf16_lossy(&recs[0].name), "Projects");
        assert_eq!(recs[1].frn, 101); // V2 ids stay as they are
        let root_id = Root::Id(fold_id(root));
        let r = record(&recs[0], root_id);
        assert_eq!((r.local_id, r.parent_local_id), (fold_id(dir), 0));
        assert_eq!(r.kind(), EntryKind::Folder);
        assert!(matches!(
            to_change(&recs[2], root_id).and_then(|c| c.kind),
            Some(change::Kind::DeleteLocalId(id)) if id == fold_id(dir + 1)
        ));
        let mut short = raw_v3(dir, root, 1, 0, 0x20, "x");
        short.truncate(70);
        short[0..4].copy_from_slice(&70u32.to_le_bytes());
        assert_eq!(parse_records(&short), (Vec::new(), false));
        let mut v4 = raw_v3(dir, root, 1, 0, 0x20, "x");
        v4[4..6].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(parse_records(&v4), (Vec::new(), false));
    }

    #[test]
    fn folded_ids_keep_ntfs_numbers_and_fit_i64() {
        assert_eq!(fold_id(0x0005_0000_0000_0005), 0x0005_0000_0000_0005);
        let a = fold_id(1 << 64 | 7);
        assert!(a != 0 && i64::try_from(a).is_ok());
        assert_ne!(a, fold_id(1 << 64 | 8));
        assert_eq!(a, fold_id(1 << 64 | 7));
    }

    #[test]
    fn cursor_round_trips() {
        assert_eq!(decode_cursor(&encode_cursor(42, -1)), Some((42, -1)));
        assert_eq!(decode_cursor(&[1, 2, 3]), None);
    }
}
