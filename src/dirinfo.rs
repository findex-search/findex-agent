//! Parsing of `FILE_ID_EXTD_DIR_INFO` buffers (`GetFileInformationByHandleEx` with
//! `FileIdExtdDirectoryInfo`): one call returns, per folder entry, its file ID, size, times,
//! attributes and reparse tag. Plain bytes, unit-tested on every platform; only `ntfs.rs` calls
//! Windows.
#![cfg_attr(not(windows), allow(dead_code))] // used by the Windows Change Source and tests

use findex_proto::v1::{Attributes, EntryKind, EntryRecord, NameEncoding, RawName};

/// `FILE_ATTRIBUTE_DIRECTORY`.
pub(crate) const ATTR_DIRECTORY: u32 = 0x10;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) const ATTR_REPARSE: u32 = 0x400;
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN`: a folder whose contents a provider fills in on demand.
const ATTR_RECALL_ON_OPEN: u32 = 0x4_0000;
/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: reading the content would download it.
const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
/// `FILE_ATTRIBUTE_OFFLINE`.
const ATTR_OFFLINE: u32 = 0x1000;
/// Name-surrogate reparse tags (symlinks, junctions/mount points) carry this bit.
pub(crate) const TAG_NAME_SURROGATE: u32 = 0x2000_0000;
/// Cloud Files placeholder tags (`OneDrive` & co.): `IO_REPARSE_TAG_CLOUD` and `CLOUD_1..F`.
fn is_cloud_tag(tag: u32) -> bool {
    tag & 0xFFFF_0FFF == 0x9000_001A
}

/// 100 ns intervals between 1601-01-01 (FILETIME epoch) and 1970-01-01.
const FILETIME_UNIX_OFFSET: i64 = 116_444_736_000_000_000;

/// Windows FILETIME (100 ns since 1601) to Unix nanoseconds; 0 means "not set".
pub(crate) fn filetime_to_unix_ns(ft: i64) -> Option<i64> {
    (ft > 0).then(|| (ft - FILETIME_UNIX_OFFSET).saturating_mul(100))
}

/// One folder entry with everything a Record needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirEntry {
    /// The 128-bit file ID as a Local ID ([`crate::usn::fold_id`]): on NTFS the file reference
    /// number, on `ReFS` a hash of all 128 bits; identical to what the USN journal reports.
    pub(crate) file_id: u64,
    pub(crate) name: Vec<u16>,
    pub(crate) attributes: u32,
    pub(crate) reparse_tag: u32,
    pub(crate) size: i64,
    pub(crate) created: i64,
    pub(crate) modified: i64,
}

impl DirEntry {
    /// Entry Kind, and whether it's a cloud placeholder. Only name-surrogate reparse points are
    /// Links; other reparse points (cloud, dedup, WOF) are ordinary Files or Folders.
    pub(crate) fn classify(&self) -> (EntryKind, bool) {
        let reparse = self.attributes & ATTR_REPARSE != 0;
        if reparse && self.reparse_tag & TAG_NAME_SURROGATE != 0 {
            return (EntryKind::Link, false);
        }
        // Windows hides Cloud Files reparse tags from most processes by default, so the recall
        // attributes (which stay visible) count too.
        let cloud = (reparse && is_cloud_tag(self.reparse_tag))
            || self.attributes & (ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS | ATTR_OFFLINE)
                != 0;
        let kind = if self.attributes & ATTR_DIRECTORY != 0 {
            EntryKind::Folder
        } else {
            EntryKind::File
        };
        (kind, cloud)
    }

    /// True for folders the walk must not enter: links (would leave the volume or loop) and
    /// reparse folders such as cloud placeholders, and folders filled on demand (listing them
    /// can trigger downloads).
    pub(crate) fn descend(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
            && self.attributes & (ATTR_REPARSE | ATTR_RECALL_ON_OPEN) == 0
    }

    pub(crate) fn record(&self, parent_local_id: u64) -> EntryRecord {
        let (kind, cloud) = self.classify();
        EntryRecord {
            local_id: self.file_id,
            parent_local_id,
            name: Some(RawName {
                bytes: self.name.iter().flat_map(|u| u.to_le_bytes()).collect(),
                encoding: NameEncoding::Utf16le.into(),
            }),
            kind: kind.into(),
            attributes: Some(Attributes {
                size: (kind == EntryKind::File).then(|| u64::try_from(self.size).unwrap_or(0)),
                date_modified_ns: filetime_to_unix_ns(self.modified),
                date_created_ns: filetime_to_unix_ns(self.created),
                windows_attributes: Some(self.attributes),
                cloud_placeholder: cloud.then_some(true),
                ..Attributes::default()
            }),
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn i64_at(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// How a folder is listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listing {
    /// `FILE_ID_EXTD_DIR_INFO`, with 128-bit file ids.
    Extended,
    /// `FILE_ID_BOTH_DIR_INFO`, for `WinBtrfs`: its extended listing gives every entry the id of
    /// the folder it is in. The 64-bit ids here are right and hold the same id in short form.
    Btrfs,
}

impl Listing {
    /// Where the file id and the Name start in a record.
    fn offsets(self) -> (usize, usize) {
        match self {
            Self::Extended => (72, 88),
            Self::Btrfs => (96, 104),
        }
    }
}

/// `WinBtrfs`' 64-bit file id (subvolume above 40 bits of inode) as the 128-bit id it reports for
/// an opened file (inode, then subvolume).
fn btrfs_id(short: u64) -> u128 {
    u128::from(short & ((1 << 40) - 1)) | u128::from(short >> 40) << 64
}

/// Parses one buffer of chained `listing` records (`NextEntryOffset` 0 ends it).
/// Skips `.` and `..`. Returns `None` if the chain is malformed, so callers never read garbage.
pub(crate) fn parse(buf: &[u8], listing: Listing) -> Option<Vec<DirEntry>> {
    let (id_at, name_at) = listing.offsets();
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let rec = buf.get(at..)?;
        let next = u32_at(rec, 0)? as usize;
        let name_len = u32_at(rec, 60)? as usize;
        let raw = rec.get(name_at..name_at + name_len)?;
        let name: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let dot = name == [u16::from(b'.')] || name == [u16::from(b'.'), u16::from(b'.')];
        if !dot {
            out.push(DirEntry {
                file_id: crate::usn::fold_id(match listing {
                    Listing::Extended => {
                        u128::from_le_bytes(rec.get(id_at..id_at + 16)?.try_into().ok()?)
                    }
                    Listing::Btrfs => btrfs_id(u64::from_le_bytes(
                        rec.get(id_at..id_at + 8)?.try_into().ok()?,
                    )),
                }),
                name,
                attributes: u32_at(rec, 56)?,
                // Without the extended record's own field, the tag is where the size of the
                // extended attributes is for everything else.
                reparse_tag: match listing {
                    Listing::Extended => u32_at(rec, 68)?,
                    Listing::Btrfs if u32_at(rec, 56)? & ATTR_REPARSE != 0 => u32_at(rec, 64)?,
                    Listing::Btrfs => 0,
                },
                size: i64_at(rec, 40)?,
                created: i64_at(rec, 8)?,
                modified: i64_at(rec, 24)?,
            });
        }
        if next == 0 {
            return Some(out);
        }
        if next < name_at {
            return None; // would loop or overlap
        }
        at += next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extended(b: &[u8]) -> Option<Vec<DirEntry>> {
        parse(b, Listing::Extended)
    }

    /// One record laid out like Windows does (8-byte aligned when chained).
    fn raw(name: &str, attrs: u32, tag: u32, id: u64, size: i64, last: bool) -> Vec<u8> {
        let n: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (88 + n.len()).next_multiple_of(8);
        let mut b = vec![0u8; len];
        let next = if last {
            0
        } else {
            u32::try_from(len).unwrap_or(0)
        };
        b[0..4].copy_from_slice(&next.to_le_bytes());
        b[8..16].copy_from_slice(&132_000_000_000_000_000i64.to_le_bytes()); // created
        b[24..32].copy_from_slice(&133_000_000_000_000_000i64.to_le_bytes()); // modified
        b[40..48].copy_from_slice(&size.to_le_bytes());
        b[56..60].copy_from_slice(&attrs.to_le_bytes());
        b[60..64].copy_from_slice(&u32::try_from(n.len()).unwrap_or(0).to_le_bytes());
        b[68..72].copy_from_slice(&tag.to_le_bytes());
        b[72..80].copy_from_slice(&id.to_le_bytes());
        b[88..88 + n.len()].copy_from_slice(&n);
        b
    }

    #[test]
    fn parses_chain_and_skips_dot_entries() {
        let mut buf = raw(".", ATTR_DIRECTORY, 0, 5, 0, false);
        buf.extend(raw("..", ATTR_DIRECTORY, 0, 5, 0, false));
        buf.extend(raw("Users", ATTR_DIRECTORY, 0, 100, 0, false));
        buf.extend(raw("notes.txt", 0x20, 0, 101, 1234, true));
        let entries = extended(&buf).unwrap_or_default();
        assert_eq!(entries.len(), 2);
        assert_eq!(String::from_utf16_lossy(&entries[1].name), "notes.txt");
        let r = entries[1].record(100);
        let a = r.attributes.unwrap_or_default();
        assert_eq!(
            (r.local_id, r.parent_local_id, a.size),
            (101, 100, Some(1234))
        );
        assert_eq!(
            a.date_modified_ns,
            Some((133_000_000_000_000_000 - FILETIME_UNIX_OFFSET) * 100)
        );
        assert!(entries[0].descend() && !entries[1].descend());
    }

    #[test]
    fn winbtrfs_short_ids_become_the_ids_of_opened_files() {
        // As seen on a real volume: inode 256 (the top) of subvolume 257, and a File in it.
        let mut b = vec![0u8; 104];
        b[56..60].copy_from_slice(&0x20u32.to_le_bytes());
        b[60..64].copy_from_slice(&2u32.to_le_bytes());
        b[64..68].copy_from_slice(&77u32.to_le_bytes()); // extended attributes, not a tag
        b[96..104].copy_from_slice(&(257u64 << 40 | 256).to_le_bytes());
        b.extend(u16::from(b'x').to_le_bytes());
        let e = &parse(&b, Listing::Btrfs).unwrap_or_default()[0];
        assert_eq!(e.file_id, crate::usn::fold_id(256 | 257 << 64));
        assert_eq!((e.name.as_slice(), e.reparse_tag), (&[120u16][..], 0));
    }

    #[test]
    fn btrfs_chains_have_tags_and_malformed_ones_are_refused() {
        let raw = |name: &str, attrs: u32, ea: u32, next: u32| {
            let n: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let mut b = vec![0u8; (104 + n.len()).next_multiple_of(8)];
            b[0..4].copy_from_slice(&next.to_le_bytes());
            b[56..60].copy_from_slice(&attrs.to_le_bytes());
            b[60..64].copy_from_slice(&u32::try_from(n.len()).unwrap_or(0).to_le_bytes());
            b[64..68].copy_from_slice(&ea.to_le_bytes());
            b[96..104].copy_from_slice(&(5u64 << 40 | 0x12c).to_le_bytes());
            b[104..104 + n.len()].copy_from_slice(&n);
            b
        };
        let mut b = raw("link", ATTR_DIRECTORY | ATTR_REPARSE, 0xA000_000C, 112);
        b.extend(raw("file", 0x20, 0, 0));
        let all = parse(&b, Listing::Btrfs).unwrap_or_default();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].classify().0, EntryKind::Link);
        assert_eq!(all[1].classify().0, EntryKind::File);
        assert_eq!(parse(&b[..150], Listing::Btrfs), None, "cut short");
        assert_eq!(
            parse(&raw("x", 0x20, 0, 96), Listing::Btrfs),
            None,
            "overlaps"
        );
    }

    #[test]
    fn links_and_cloud_placeholders() {
        let junction = extended(&raw(
            "j",
            ATTR_DIRECTORY | ATTR_REPARSE,
            0xA000_0003,
            7,
            0,
            true,
        ))
        .unwrap_or_default();
        assert_eq!(junction[0].classify(), (EntryKind::Link, false));
        assert!(!junction[0].descend());
        let cloud_file = extended(&raw(
            "doc.docx",
            ATTR_REPARSE | 0x20,
            0x9000_301A,
            8,
            99,
            true,
        ))
        .unwrap_or_default();
        assert_eq!(cloud_file[0].classify(), (EntryKind::File, true));
        assert_eq!(
            cloud_file[0]
                .record(0)
                .attributes
                .unwrap_or_default()
                .cloud_placeholder,
            Some(true)
        );
        let cloud_dir = extended(&raw(
            "OneDrive",
            ATTR_DIRECTORY | ATTR_REPARSE,
            0x9000_001A,
            9,
            0,
            true,
        ))
        .unwrap_or_default();
        assert_eq!(cloud_dir[0].classify(), (EntryKind::Folder, true));
        assert!(!cloud_dir[0].descend());
        let dedup = extended(&raw(
            "big.iso",
            ATTR_REPARSE | 0x20,
            0x8000_0013,
            10,
            5,
            true,
        ))
        .unwrap_or_default();
        assert_eq!(dedup[0].classify(), (EntryKind::File, false));
        // Tag hidden by Windows: only the recall attributes show it's a placeholder.
        let hidden = extended(&raw(
            "a.pdf",
            0x20 | ATTR_RECALL_ON_DATA_ACCESS,
            0,
            11,
            7,
            true,
        ))
        .unwrap_or_default();
        assert_eq!(hidden[0].classify(), (EntryKind::File, true));
        let on_demand = extended(&raw(
            "Sync",
            ATTR_DIRECTORY | ATTR_RECALL_ON_OPEN,
            0,
            12,
            0,
            true,
        ))
        .unwrap_or_default();
        assert!(!on_demand[0].descend());
    }

    #[test]
    fn malformed_chains_are_rejected() {
        let mut short = raw("a", 0x20, 0, 1, 1, true);
        short.truncate(60);
        assert_eq!(extended(&short), None);
        let mut looping = raw("a", 0x20, 0, 1, 1, false);
        looping[0..4].copy_from_slice(&8u32.to_le_bytes()); // next = 8: overlaps itself
        assert_eq!(extended(&looping), None);
    }

    #[test]
    fn unset_filetime_is_unknown() {
        assert_eq!(filetime_to_unix_ns(0), None);
        assert_eq!(filetime_to_unix_ns(FILETIME_UNIX_OFFSET), Some(0));
    }
}
