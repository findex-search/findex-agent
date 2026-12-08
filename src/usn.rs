//! NTFS USN data, platform-independent: parsing `USN_RECORD_V2` buffers (from
//! `FSCTL_ENUM_USN_DATA` and `FSCTL_READ_USN_JOURNAL`), mapping them to Changes, and the
//! Cursor (journal id + next USN). Only `ntfs.rs` talks to Windows; this module is plain bytes,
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

/// One parsed `USN_RECORD_V2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsnRecord {
    pub(crate) frn: u64,
    pub(crate) parent_frn: u64,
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

/// Parses consecutive `USN_RECORD_V2` records. Returns the records and whether the whole buffer
/// was understood: a malformed or non-v2 record stops parsing, and the caller must treat the
/// rest as lost (a Gap), never skip past it silently.
pub(crate) fn parse_records(mut b: &[u8]) -> (Vec<UsnRecord>, bool) {
    let mut out = Vec::new();
    while let Some(len) = u32_at(b, 0) {
        let len = len as usize;
        // 60 bytes of fixed header; records are 8-byte aligned.
        if len < 60 || len > b.len() || u16_at(b, 4) != Some(2) {
            return (out, false);
        }
        let rec = &b[..len];
        let parsed = (|| {
            let name_len = usize::from(u16_at(rec, 56)?);
            let name_off = usize::from(u16_at(rec, 58)?);
            let raw = rec.get(name_off..name_off + name_len)?;
            Some(UsnRecord {
                frn: u64_at(rec, 8)?,
                parent_frn: u64_at(rec, 16)?,
                usn: i64::from_le_bytes(rec.get(24..32)?.try_into().ok()?),
                reason: u32_at(rec, 40)?,
                attributes: u32_at(rec, 52)?,
                name: raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect(),
            })
        })();
        match parsed {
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

/// Maps a record to a Change. Returns `None` for records that carry no Change of their own (the
/// old half of a rename, or the root folder).
pub(crate) fn to_change(r: &UsnRecord) -> Option<Change> {
    if is_root(r.frn) {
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
        kind: Some(change::Kind::Upsert(record(r))),
    })
}

/// The `EntryRecord` for a record. Size and dates aren't in USN records (raw MFT read: later).
pub(crate) fn record(r: &UsnRecord) -> EntryRecord {
    // Reparse points stay Files until the MFT read can tell name-surrogate tags (links) apart.
    let kind = if r.attributes & ATTR_DIRECTORY != 0 {
        EntryKind::Folder
    } else {
        EntryKind::File
    };
    EntryRecord {
        local_id: r.frn,
        parent_local_id: if is_root(r.parent_frn) {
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
        let r = record(&recs[0]);
        assert_eq!((r.parent_local_id, r.kind()), (0, EntryKind::Folder));
    }

    #[test]
    fn deletes_and_rename_halves() {
        let (del, _) = parse_records(&raw(7, 100, 3, REASON_DELETE, 0x20, "x"));
        assert!(matches!(
            to_change(&del[0]).and_then(|c| c.kind),
            Some(change::Kind::DeleteLocalId(7))
        ));
        let (old, _) = parse_records(&raw(7, 100, 4, REASON_RENAME_OLD, 0x20, "x"));
        assert!(to_change(&old[0]).is_none());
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
        assert!(to_change(&root[0]).is_none());
        assert!(is_root(0x0007_0000_0000_0005));
        assert!(!is_root(0x0005_0000_0000_0006));
    }

    #[test]
    fn cursor_round_trips() {
        assert_eq!(decode_cursor(&encode_cursor(42, -1)), Some((42, -1)));
        assert_eq!(decode_cursor(&[1, 2, 3]), None);
    }
}
