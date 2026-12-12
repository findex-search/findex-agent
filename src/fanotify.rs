//! fanotify constants and the parser for event buffers read from a group initialized with
//! `FAN_REPORT_DFID_NAME`: each event names the Folder (by file handle) and the child's Name.
//! Plain bytes, so it is unit-tested on every platform; `linsys` makes the system calls.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

pub(crate) const FAN_CLOEXEC: u32 = 0x1;
pub(crate) const FAN_NONBLOCK: u32 = 0x2;
pub(crate) const FAN_UNLIMITED_QUEUE: u32 = 0x10;
pub(crate) const FAN_REPORT_DFID_NAME: u32 = 0x400 | 0x800;

pub(crate) const FAN_MARK_ADD: u32 = 0x1;
pub(crate) const FAN_MARK_MOUNT: u32 = 0x10;
pub(crate) const FAN_MARK_FILESYSTEM: u32 = 0x100;

pub(crate) const FAN_MODIFY: u64 = 0x2;
pub(crate) const FAN_ATTRIB: u64 = 0x4;
pub(crate) const FAN_CLOSE_WRITE: u64 = 0x8;
pub(crate) const FAN_MOVED_FROM: u64 = 0x40;
pub(crate) const FAN_MOVED_TO: u64 = 0x80;
pub(crate) const FAN_CREATE: u64 = 0x100;
pub(crate) const FAN_DELETE: u64 = 0x200;
pub(crate) const FAN_DELETE_SELF: u64 = 0x400;
pub(crate) const FAN_MOVE_SELF: u64 = 0x800;
pub(crate) const FAN_Q_OVERFLOW: u64 = 0x4000;
pub(crate) const FAN_ONDIR: u64 = 0x4000_0000;

/// Everything the Watch asks for: the Entry-level changes, Folders included.
pub(crate) const WATCH_MASK: u64 = FAN_MODIFY
    | FAN_ATTRIB
    | FAN_CLOSE_WRITE
    | FAN_MOVED_FROM
    | FAN_MOVED_TO
    | FAN_CREATE
    | FAN_DELETE
    | FAN_DELETE_SELF
    | FAN_MOVE_SELF
    | FAN_ONDIR;

/// `fanotify_event_metadata` version this parser understands.
const METADATA_VERSION: u8 = 3;
const METADATA_LEN: usize = 24;
const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;

/// A file handle as fanotify reports it: `(handle_type, handle bytes)`.
pub(crate) type Handle = (i32, Vec<u8>);

/// One event: what happened (the mask) and where (a Folder's file handle, plus the child's Name;
/// no Name when the event is about the Folder itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) mask: u64,
    /// `(handle_type, handle bytes)` of the Folder.
    pub(crate) dir: Option<Handle>,
    pub(crate) name: Option<Vec<u8>>,
}

impl Event {
    /// The kernel dropped events (queue full): only a Reconcile can tell what changed.
    pub(crate) fn overflow(&self) -> bool {
        self.mask & FAN_Q_OVERFLOW != 0
    }

    /// The Entry appeared at this Name (created or moved in): a Folder's subtree must be walked.
    pub(crate) fn appeared(&self) -> bool {
        self.mask & (FAN_CREATE | FAN_MOVED_TO) != 0
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Parses one `DFID_NAME`/`DFID` info record (after its 4-byte header): fsid, file handle and,
/// for `DFID_NAME`, the NUL-terminated Name.
fn parse_fid(rec: &[u8], with_name: bool) -> Option<(Handle, Option<Vec<u8>>)> {
    // header (4) + fsid (8) + handle_bytes (4) + handle_type (4)
    let bytes = u32_at(rec, 12)? as usize;
    let ty = u32_at(rec, 16)?.cast_signed();
    let handle = rec.get(20..20 + bytes)?.to_vec();
    let name = if with_name {
        let rest = rec.get(20 + bytes..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        Some(rest[..end].to_vec())
    } else {
        None
    };
    Some(((ty, handle), name))
}

/// Parses a buffer of events. Returns the events and whether the whole buffer was understood; a
/// malformed event stops parsing and the caller must treat it as an overflow (a Gap).
pub(crate) fn parse(mut b: &[u8]) -> (Vec<Event>, bool) {
    let mut out = Vec::new();
    while !b.is_empty() {
        let Some(len) = u32_at(b, 0).map(|l| l as usize) else {
            return (out, false);
        };
        let meta_len = u16_at(b, 6).map_or(0, usize::from);
        if len < METADATA_LEN
            || len > b.len()
            || b.get(4) != Some(&METADATA_VERSION)
            || meta_len < METADATA_LEN
            || meta_len > len
        {
            return (out, false);
        }
        let ev = &b[..len];
        let Some(mask) = ev
            .get(8..16)
            .and_then(|m| m.try_into().ok())
            .map(u64::from_ne_bytes)
        else {
            return (out, false);
        };
        let mut event = Event {
            mask,
            dir: None,
            name: None,
        };
        let mut info = &ev[meta_len..];
        while info.len() >= 4 {
            let ty = info[0];
            let Some(rec_len) = u16_at(info, 2)
                .map(usize::from)
                .filter(|&l| l >= 4 && l <= info.len())
            else {
                return (out, false);
            };
            let rec = &info[..rec_len];
            if ty == INFO_DFID_NAME || ty == INFO_DFID {
                let Some((dir, name)) = parse_fid(rec, ty == INFO_DFID_NAME) else {
                    return (out, false);
                };
                event.dir = Some(dir);
                // "." names the Folder itself.
                event.name = name.filter(|n| n.as_slice() != b".");
            }
            info = &info[rec_len..];
        }
        out.push(event);
        b = &b[len..];
    }
    (out, true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds one event the way the kernel lays it out.
    pub(crate) fn raw(mask: u64, info_type: u8, handle: &[u8], name: Option<&str>) -> Vec<u8> {
        let mut info = vec![info_type, 0, 0, 0];
        info.extend_from_slice(&[7u8; 8]); // fsid
        info.extend_from_slice(&u32::try_from(handle.len()).unwrap_or(0).to_ne_bytes());
        info.extend_from_slice(&1i32.to_ne_bytes()); // FILEID_INO32_GEN
        info.extend_from_slice(handle);
        if let Some(n) = name {
            info.extend_from_slice(n.as_bytes());
            info.push(0);
        }
        while info.len() % 4 != 0 {
            info.push(0);
        }
        let rec_len = u16::try_from(info.len()).unwrap_or(0);
        info[2..4].copy_from_slice(&rec_len.to_ne_bytes());
        let len = METADATA_LEN + info.len();
        let mut b = Vec::with_capacity(len);
        b.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_ne_bytes());
        b.push(METADATA_VERSION);
        b.push(0);
        b.extend_from_slice(&24u16.to_ne_bytes());
        b.extend_from_slice(&mask.to_ne_bytes());
        b.extend_from_slice(&(-1i32).to_ne_bytes()); // FAN_NOFD
        b.extend_from_slice(&42i32.to_ne_bytes()); // pid
        b.extend(info);
        b
    }

    #[test]
    fn parses_dfid_name_events() {
        let mut buf = raw(
            FAN_CREATE,
            INFO_DFID_NAME,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            Some("a.txt"),
        );
        buf.extend(raw(
            FAN_DELETE | FAN_ONDIR,
            INFO_DFID_NAME,
            &[9; 8],
            Some("old"),
        ));
        let (evs, ok) = parse(&buf);
        assert!(ok);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].dir, Some((1, vec![1, 2, 3, 4, 5, 6, 7, 8])));
        assert_eq!(evs[0].name.as_deref(), Some(&b"a.txt"[..]));
        assert!(evs[0].appeared() && !evs[1].appeared());
        assert_eq!(evs[1].name.as_deref(), Some(&b"old"[..]));
    }

    #[test]
    fn folder_itself_and_overflow() {
        let (evs, ok) = parse(&raw(
            FAN_ATTRIB | FAN_ONDIR,
            INFO_DFID_NAME,
            &[1; 8],
            Some("."),
        ));
        assert!(ok);
        assert_eq!(evs[0].name, None);
        let (evs, ok) = parse(&raw(FAN_ATTRIB, INFO_DFID, &[1; 8], None));
        assert!(ok && evs[0].name.is_none() && evs[0].dir.is_some());
        // Overflow events carry no info record at all.
        let mut o = raw(FAN_Q_OVERFLOW, INFO_DFID, &[], None);
        o.truncate(METADATA_LEN);
        o[0..4].copy_from_slice(&24u32.to_ne_bytes());
        let (evs, ok) = parse(&o);
        assert!(ok && evs[0].overflow() && evs[0].dir.is_none());
    }

    #[test]
    fn malformed_buffers_are_reported() {
        let mut buf = raw(FAN_CREATE, INFO_DFID_NAME, &[1; 8], Some("x"));
        buf.truncate(buf.len() - 3);
        assert!(!parse(&buf).1);
        let mut bad_version = raw(FAN_CREATE, INFO_DFID_NAME, &[1; 8], Some("x"));
        bad_version[4] = 2;
        assert_eq!(parse(&bad_version), (Vec::new(), false));
        let mut bad_info = raw(FAN_CREATE, INFO_DFID_NAME, &[1; 8], Some("x"));
        bad_info[METADATA_LEN + 2..METADATA_LEN + 4].copy_from_slice(&2u16.to_ne_bytes());
        assert!(!parse(&bad_info).1);
    }
}
