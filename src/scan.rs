//! Change Sources. Unix: walks an Index Root on one filesystem and turns each Entry into an
//! `EntryRecord`. Windows: whole NTFS volumes through the USN journal (`ntfs` + `usn`), everything
//! else by folder walk and `ReadDirectoryChangesW` (`winwalk`). File Identity on Unix is `(st_dev, inode)`: the Volume is `st_dev` and the
//! Local ID is the inode, so renames keep their Local ID. Windows uses the USN journal instead
//! (Agent Step B).

use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use findex_proto::v1::{Attributes, EntryKind, NameEncoding, RawName};
use findex_proto::v1::{Change, EntryRecord};

/// What a Full Scan produced.
#[derive(Debug)]
pub(crate) struct Scanned {
    pub(crate) count: u64,
    /// Where the Watch resumes (empty when the Change Source has no journal).
    pub(crate) cursor: Vec<u8>,
    /// Folders or Entries that couldn't be read. When non-zero the Reconcile is incomplete, so
    /// the Server keeps Entries it didn't see instead of deleting them.
    pub(crate) skipped: u64,
}

/// How hard a Scan may push the Device (see Agent Modes in <https://findex-search.github.io/architecture>).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Paced: at most about 200 Folders per second.
    Quiet,
    /// Unpaced.
    Active,
}

/// The Volume (filesystem) an Index Root lives on.
#[cfg(all(unix, not(target_os = "android")))]
pub(crate) fn volume_of(root: &Path) -> anyhow::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(std::fs::metadata(root)?.dev())
}

/// The Volume an Index Root lives on. Android's storage is FUSE, whose device numbers change on
/// every boot, so the id comes from the root's path instead (`/storage/<uuid>` and
/// `/storage/emulated/0` are stable).
#[cfg(target_os = "android")]
pub(crate) fn volume_of(root: &Path) -> anyhow::Result<u64> {
    Ok(path_volume_id(&std::fs::canonicalize(root)?))
}

/// A stable Volume id from a path: 64-bit FNV-1a, kept within `i64` and above the range of
/// device numbers.
#[cfg(unix)]
#[cfg_attr(
    not(target_os = "android"),
    allow(dead_code, reason = "Android only; tested everywhere")
)]
pub(crate) fn path_volume_id(path: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt as _;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_os_str().as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h & ((1 << 62) - 1)) | (1 << 62)
}

/// Walks `root`, calling `emit` for every Entry except the `excludes` subtrees. Doesn't cross
/// into other filesystems and never follows links.
///
/// # Errors
/// Fails if `root` can't be read; unreadable children are skipped.
#[cfg(unix)]
pub(crate) fn scan(
    root: &Path,
    mode: Mode,
    excludes: &[std::path::PathBuf],
    mut emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
) -> anyhow::Result<Scanned> {
    use std::os::unix::ffi::OsStrExt as _;
    use walkdir::os::unix::MetadataExt as _;

    let device = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(root)?.dev()
    };
    let mut count = 0u64;
    let mut skipped = 0u64;
    let mut parents: std::collections::HashMap<std::path::PathBuf, u64> =
        std::collections::HashMap::new();
    for item in walkdir::WalkDir::new(root)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|e| !excludes.iter().any(|x| e.path() == x))
    {
        let Ok(e) = item else {
            skipped += 1;
            continue;
        };
        let Ok(meta) = e.metadata() else {
            skipped += 1;
            continue;
        };
        if meta.dev() != device {
            continue;
        }
        let ft = e.file_type();
        let kind = if ft.is_symlink() {
            EntryKind::Link
        } else if ft.is_dir() {
            EntryKind::Folder
        } else {
            EntryKind::File
        };
        // Inode 0 never names a file, and Local ID 0 is reserved for "no parent".
        let local_id = meta.ino();
        let parent_local_id = e
            .path()
            .parent()
            .and_then(|p| parents.get(p))
            .copied()
            .unwrap_or(0);
        if kind == EntryKind::Folder {
            parents.insert(e.path().to_path_buf(), local_id);
            if mode == Mode::Quiet {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // The Index Root appears under its own name; its parent path is announced as the Mount
        // Point, so display paths come out as `<parent>/<root>/…`.
        let name = if e.depth() == 0 {
            e.path().file_name().unwrap_or(e.path().as_os_str())
        } else {
            e.file_name()
        };
        let mtime_ns = meta
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec());
        emit(EntryRecord {
            local_id,
            parent_local_id,
            name: Some(RawName {
                bytes: name.as_bytes().to_vec(),
                encoding: if std::str::from_utf8(name.as_bytes()).is_ok() {
                    NameEncoding::Utf8.into()
                } else {
                    NameEncoding::PosixBytes.into()
                },
            }),
            kind: kind.into(),
            attributes: Some(Attributes {
                size: (kind == EntryKind::File).then(|| meta.size()),
                date_modified_ns: Some(mtime_ns),
                mode: Some(meta.mode()),
                uid: Some(meta.uid()),
                gid: Some(meta.gid()),
                link_count: u32::try_from(meta.nlink()).ok(),
                ..Attributes::default()
            }),
        })?;
        count += 1;
        // Archives read as Folders (`--archives`).
        if kind == EntryKind::File
            && crate::archive::enabled()
            && crate::archive::is_archive(name.as_bytes())
        {
            crate::archive::expand(e.path(), local_id, &mut emit)?;
        }
    }
    // A directory walk has no resumable Cursor.
    Ok(Scanned {
        count,
        cursor: Vec::new(),
        skipped,
    })
}

/// Changes since `cursor`, or `None` when they can't be read (no journal, or a Gap): the caller
/// then runs a full Reconcile.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // same signature as the Windows Change Source
pub(crate) fn read_changes(
    _root: &Path,
    _cursor: &[u8],
) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
    Ok(None)
}

/// Drive letter of a Windows Index Root such as `C:\\` (the NTFS journal path only).
#[cfg(windows)]
fn letter(root: &Path) -> anyhow::Result<char> {
    let s = shown(root);
    s.chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .filter(|_| s.get(1..2) == Some(":"))
        .ok_or_else(|| anyhow::anyhow!("no drive letter in {}", root.display()))
}

/// A Windows path as users see it (without the `\\?\` prefix).
#[cfg(windows)]
fn shown(root: &Path) -> String {
    let s = root.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
}

/// The volume `root` is on, and whether `root` is its top folder.
#[cfg(windows)]
fn place(root: &Path) -> anyhow::Result<(crate::ntfs::VolumeInfo, bool)> {
    let info = crate::ntfs::volume_info(root)?;
    let top = crate::winwalk::is_top(&shown(root), &info.top);
    Ok((info, top))
}

/// The Volume id: the volume serial for a whole volume (any filesystem), else the serial and the
/// folder's path below the volume's top, so it survives reboots and letter changes.
#[cfg(windows)]
pub(crate) fn volume_of(root: &Path) -> anyhow::Result<u64> {
    let (info, top) = place(root)?;
    if top {
        return Ok(u64::from(info.serial));
    }
    let s = shown(root);
    let below = s.get(info.top.len()..).unwrap_or(&s);
    Ok(crate::winwalk::folder_volume_id(info.serial, below))
}

/// Full Scan. A whole NTFS volume uses the fast path (below); every other root (FAT, exFAT,
/// `ReFS`, Btrfs, a folder inside a volume, or excluded folders) a directory walk.
#[cfg(windows)]
pub(crate) fn scan(
    root: &Path,
    mode: Mode,
    excludes: &[std::path::PathBuf],
    emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
) -> anyhow::Result<Scanned> {
    let (info, top) = place(root)?;
    if crate::winwalk::use_journal(&info.filesystem, top, !excludes.is_empty()) {
        let letter = letter(root)?;
        match crate::ntfs::Volume::open(letter).and_then(|v| v.journal()) {
            Ok(journal) => return scan_ntfs(letter, journal, mode, emit),
            Err(e) => {
                tracing::warn!(root = %root.display(), error = %e, "NTFS journal unavailable; walking folders instead");
            }
        }
    }
    tracing::info!(root = %root.display(), filesystem = info.filesystem, "scanning by folder walk");
    crate::winwalk::scan(root, top, mode, excludes, emit)
}

/// Full Scan of an NTFS volume: walks every folder with `FileIdExtdDirectoryInfo`, which returns
/// file ID, size, dates, attributes and reparse tag per entry in one call. The journal position
/// is taken **before** the walk, so nothing changing meanwhile is lost: the Watch resumes from it.
/// Never enters links or reparse folders (cloud placeholders stay offline). Unreadable folders
/// are skipped.
#[cfg(windows)]
fn scan_ntfs(
    letter: char,
    journal: crate::ntfs::Journal,
    mode: Mode,
    mut emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
) -> anyhow::Result<Scanned> {
    let mut buf = vec![0u64; 8 * 1024]; // 64 KB
    let mut count = 0u64;
    let mut skipped = 0u64;
    // The root stays open: it lists the top level and is the volume hint for by-ID opens.
    let root_dir = crate::ntfs::open_dir(&format!(r"\\?\{letter}:\"))?;
    // Folders are opened by file ID, so one renamed or moved meanwhile is still walked.
    let mut stack: Vec<u64> = vec![0]; // 0 = volume root
    while let Some(id) = stack.pop() {
        let opened;
        let dir = if id == 0 {
            &root_dir
        } else if let Ok(d) = crate::ntfs::open_dir_by_id(&root_dir, id) {
            opened = d;
            &opened
        } else {
            skipped += 1;
            continue;
        };
        let mut restart = true;
        loop {
            let batch = match crate::ntfs::read_dir(dir, restart, &mut buf) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) if id == 0 => return Err(e.into()),
                Err(_) => {
                    skipped += 1;
                    break;
                }
            };
            restart = false;
            for e in batch {
                if e.descend() {
                    stack.push(e.file_id);
                }
                emit(e.record(id))?;
                count += 1;
            }
        }
        if mode == Mode::Quiet {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Ok(Scanned {
        count,
        cursor: crate::usn::encode_cursor(journal.id, journal.next_usn),
        skipped,
    })
}

/// Adds size, dates and the Link/cloud classification to a journal upsert by looking the file
/// up by ID. A file deleted meanwhile keeps the plain record; its delete follows in the journal.
#[cfg(windows)]
fn enrich(hint: &crate::ntfs::Handle, r: &mut EntryRecord) {
    let Ok(st) = crate::ntfs::stat_by_id(hint, r.local_id) else {
        return;
    };
    let entry = crate::dirinfo::DirEntry {
        file_id: r.local_id,
        name: Vec::new(),
        attributes: st.attributes,
        reparse_tag: st.reparse_tag,
        size: st.size,
        created: st.created,
        modified: st.modified,
    };
    let rich = entry.record(r.parent_local_id);
    r.kind = rich.kind;
    r.attributes = rich.attributes;
}

/// Journal records since `cursor`, or `None` on a Gap (journal recreated, the cursor fell out of
/// the retained range or lies ahead of it, or a record couldn't be parsed). Drains the journal
/// until it's empty and keeps only the last Change per Entry.
#[cfg(windows)]
pub(crate) fn read_changes(
    root: &Path,
    cursor: &[u8],
) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
    use findex_proto::v1::change;
    if let Some(generation) = crate::winwalk::decode_cursor(cursor) {
        return crate::winwalk::read_changes(root, generation);
    }
    let Some((id, mut usn)) = crate::usn::decode_cursor(cursor) else {
        return Ok(None);
    };
    // A journal Cursor for a root that walks now (filesystem or root changed): start over.
    match place(root) {
        Ok((info, top)) if crate::winwalk::use_journal(&info.filesystem, top, false) => {}
        _ => return Ok(None),
    }
    let vol = crate::ntfs::Volume::open(letter(root)?)?;
    let journal = vol.journal()?;
    if journal.id != id || usn < journal.first_usn || usn > journal.next_usn {
        return Ok(None);
    }
    let mut latest: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut changes: Vec<Change> = Vec::new();
    loop {
        let (bytes, next) = match vol.read(id, usn) {
            Ok(r) => r,
            Err(e) if e.raw_os_error() == Some(crate::ntfs::JOURNAL_ENTRY_DELETED) => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let (records, complete) = crate::usn::parse_records(&bytes);
        if !complete {
            return Ok(None);
        }
        for c in records.iter().filter_map(crate::usn::to_change) {
            let key = match &c.kind {
                Some(change::Kind::Upsert(r)) => r.local_id,
                Some(change::Kind::DeleteLocalId(id)) => *id,
                None => continue,
            };
            // Keep the latest Change per Entry, at its latest position (order matters for moves).
            if let Some(old) = latest.insert(key, changes.len()) {
                changes[old].kind = None;
            }
            changes.push(c);
        }
        if bytes.is_empty() || next == usn {
            break;
        }
        usn = next;
    }
    changes.retain(|c| c.kind.is_some());
    if let Ok(hint) = crate::ntfs::open_dir(&format!(r"\\?\{}:\", letter(root)?)) {
        for c in &mut changes {
            if let Some(change::Kind::Upsert(r)) = &mut c.kind {
                enrich(&hint, r);
            }
        }
    }
    Ok(Some((changes, crate::usn::encode_cursor(id, usn))))
}

#[cfg(all(test, unix))]
mod volume_id_tests {
    use super::path_volume_id;
    use std::path::Path;

    #[test]
    fn path_volume_ids_are_stable_distinct_and_fit_i64() {
        let a = path_volume_id(Path::new("/storage/2713-B1C5"));
        assert_eq!(a, path_volume_id(Path::new("/storage/2713-B1C5")));
        assert_ne!(a, path_volume_id(Path::new("/storage/emulated/0")));
        assert!(i64::try_from(a).is_ok() && a >= 1 << 62);
    }
}
