//! Windows Change Source for everything the NTFS journal can't follow: volumes with another
//! filesystem (FAT32, exFAT, `ReFS`, Btrfs through `WinBtrfs`, …), Index Roots that are folders
//! inside a volume, and NTFS roots with excluded folders. The Scan is a directory walk; the Watch
//! uses `ReadDirectoryChangesW` (the `notify` crate), with a full Reconcile when it overflows and
//! every [`RECONCILE_EVERY`] as a safety net.
//!
//! File Identity: FAT and exFAT have no file IDs that are stable, so an Entry's Local ID is a
//! hash of its path below the Index Root, and a rename reads as a delete (the Server drops the
//! old subtree) plus new Entries for the new path. `ReFS` and `WinBtrfs` keep stable file ids;
//! there the walk uses them (`winids`), and deleted Entries are found by Name (`idcache`).
//!
//! Every Reconcile lists every folder: it never skips one by an unchanged folder mtime, which
//! FAT32 and exFAT don't keep reliably.
//!
//! The pure parts (ids, cursor, which Change Source a root gets) are tested on every platform.
#![cfg_attr(not(windows), allow(dead_code))] // used by the Windows Change Source and tests

/// A Watch older than this ends with a full Reconcile, which also catches anything
/// `ReadDirectoryChangesW` missed. Above the longest pause between gap Reconciles (8 h).
pub(crate) const RECONCILE_EVERY: std::time::Duration = std::time::Duration::from_hours(12);

/// Cursor tag of a walked root: the magic and the Watch's generation (random per Watch).
const CURSOR_MAGIC: &[u8; 8] = b"fdxwalk1";

/// Whether an Index Root can use the USN journal: a whole NTFS or `ReFS` volume without
/// excluded folders (on `ReFS` only when the journal turns out to be active).
pub(crate) fn use_journal(filesystem: &str, whole_volume: bool, has_excludes: bool) -> bool {
    (filesystem.eq_ignore_ascii_case("NTFS") || filesystem.eq_ignore_ascii_case("ReFS"))
        && whole_volume
        && !has_excludes
}

/// Whether `root` (without the `\\?\` prefix) is the top folder `top` of its volume.
pub(crate) fn is_top(root: &str, top: &str) -> bool {
    root.trim_end_matches('\\')
        .eq_ignore_ascii_case(top.trim_end_matches('\\'))
}

/// 64-bit FNV-1a over UTF-16 units.
fn fnv(seed: u64, units: impl IntoIterator<Item = u16>) -> u64 {
    let mut h = seed;
    for u in units {
        for b in u.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

const FNV_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Local ID of the Entry at `rel` (its path below the Index Root, `\`-separated; empty for the
/// root itself): never 0 (reserved for "no parent") and within `i64`.
pub(crate) fn local_id(rel: impl IntoIterator<Item = u16>) -> u64 {
    (fnv(FNV_BASIS, rel) & (u64::MAX >> 1)).max(1)
}

/// Volume id of an Index Root that is a folder inside a volume: the volume serial and the
/// folder's path below the volume's top, kept within `i64` and apart from bare serials (which
/// fit 32 bits), so several folders of one volume can be Index Roots.
pub(crate) fn folder_volume_id(serial: u32, below_top: &str) -> u64 {
    let lower = below_top.trim_matches('\\').to_lowercase();
    let h = fnv(
        fnv(FNV_BASIS, serial.to_le_bytes().map(u16::from)),
        lower.encode_utf16(),
    );
    (h & ((1 << 62) - 1)) | (1 << 62)
}

pub(crate) fn encode_cursor(generation: u64) -> Vec<u8> {
    let mut c = CURSOR_MAGIC.to_vec();
    c.extend_from_slice(&generation.to_le_bytes());
    c
}

/// The Watch generation in a walk Cursor; `None` for any other Cursor (an NTFS journal one).
pub(crate) fn decode_cursor(c: &[u8]) -> Option<u64> {
    let rest = c.strip_prefix(CURSOR_MAGIC)?;
    Some(u64::from_le_bytes(rest.try_into().ok()?))
}

#[cfg(windows)]
pub(crate) use imp::{read_changes, scan};

#[cfg(windows)]
mod imp {
    use std::collections::HashMap;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{LazyLock, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant};

    use findex_proto::v1::{Change, EntryRecord, change};
    use notify::Watcher as _;
    use notify::event::{EventKind, ModifyKind, RenameMode};

    use crate::scan::{Mode, Scanned};

    /// A running Watch of one Index Root.
    struct Watch {
        generation: u64,
        started: Instant,
        whole_volume: bool,
        excludes: Vec<PathBuf>,
        /// Local IDs by Name when the walk uses the filesystem's own ids (`winids`).
        /// With how the filesystem lists them.
        ids: Option<(crate::idcache::Ids, crate::dirinfo::Listing)>,
        events: mpsc::Receiver<notify::Result<notify::Event>>,
        _watcher: notify::RecommendedWatcher,
    }

    static WATCHES: LazyLock<Mutex<HashMap<PathBuf, Watch>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    fn watches() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Watch>> {
        WATCHES.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The Local ID for `path`, or `None` when it isn't below `root`.
    fn id_of(root: &Path, path: &Path) -> Option<u64> {
        Some(super::local_id(
            path.strip_prefix(root).ok()?.as_os_str().encode_wide(),
        ))
    }

    /// Parent Local ID of `path`: 0 below the top of a whole volume (the volume root isn't an
    /// Entry) and for the Index Root itself.
    fn parent_id(root: &Path, path: &Path, whole_volume: bool) -> u64 {
        match path.parent() {
            Some(p) if path != root && !(whole_volume && p == root) => id_of(root, p).unwrap_or(0),
            _ => 0,
        }
    }

    /// What a Record needs from a file's metadata (std's and walkdir's types differ).
    struct Meta {
        attributes: u32,
        link: bool,
        size: u64,
        created: u64,
        modified: u64,
    }

    impl From<&std::fs::Metadata> for Meta {
        fn from(m: &std::fs::Metadata) -> Self {
            use std::os::windows::fs::MetadataExt as _;
            Self {
                attributes: m.file_attributes(),
                link: m.file_type().is_symlink(),
                size: m.file_size(),
                created: m.creation_time(),
                modified: m.last_write_time(),
            }
        }
    }

    impl From<&walkdir::Metadata> for Meta {
        fn from(m: &walkdir::Metadata) -> Self {
            use walkdir::os::windows::MetadataExt as _;
            Self {
                attributes: m.file_attributes(),
                link: m.file_type().is_symlink(),
                size: m.file_size(),
                created: m.creation_time(),
                modified: m.last_write_time(),
            }
        }
    }

    /// The Record for `path`; `None` for the top of a whole volume (not an Entry).
    fn record(
        root: &Path,
        path: &Path,
        meta: &Meta,
        whole_volume: bool,
    ) -> Option<(EntryRecord, bool)> {
        if path == root && whole_volume {
            return None;
        }
        let entry = crate::dirinfo::DirEntry {
            file_id: id_of(root, path)?,
            name: path.file_name()?.encode_wide().collect(),
            attributes: meta.attributes,
            // The tag itself isn't exposed; whether it's a name surrogate (a link) is.
            reparse_tag: if meta.link {
                crate::dirinfo::TAG_NAME_SURROGATE
            } else {
                0
            },
            size: i64::try_from(meta.size).unwrap_or(i64::MAX),
            created: i64::try_from(meta.created).unwrap_or(0),
            modified: i64::try_from(meta.modified).unwrap_or(0),
        };
        Some((
            entry.record(parent_id(root, path, whole_volume)),
            entry.descend(),
        ))
    }

    /// Walks `from` (the Index Root or a folder below it), emitting every Entry except the
    /// `excludes` subtrees. Stays on the volume, never follows links and never enters reparse
    /// or on-demand folders. Returns the Entries emitted and the unreadable ones skipped.
    fn walk(
        root: &Path,
        from: &Path,
        whole_volume: bool,
        mode: Mode,
        excludes: &[PathBuf],
        emit: &mut dyn FnMut(EntryRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<(u64, u64)> {
        let (mut count, mut skipped) = (0u64, 0u64);
        let mut it = walkdir::WalkDir::new(from)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_entry(|e| !excludes.iter().any(|x| e.path() == x));
        while let Some(item) = it.next() {
            let e = match item {
                Ok(e) => e,
                Err(err) if err.depth() == 0 => return Err(err.into()),
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            let Ok(meta) = e.metadata() else {
                skipped += 1;
                continue;
            };
            let Some((rec, descend)) = record(root, e.path(), &Meta::from(&meta), whole_volume)
            else {
                continue; // the top of a whole volume
            };
            if e.file_type().is_dir() {
                if !descend {
                    it.skip_current_dir();
                } else if mode == Mode::Quiet {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            emit(rec)?;
            count += 1;
        }
        Ok((count, skipped))
    }

    /// Starts a Watch of `root` (replacing an older one) and returns its generation; `None` when
    /// the filesystem can't be watched (the Watch then reconciles periodically).
    fn start_watch(root: &Path, whole_volume: bool, excludes: &[PathBuf]) -> Option<u64> {
        let (tx, events) = mpsc::channel();
        let started = notify::recommended_watcher(tx).and_then(|mut w| {
            w.watch(root, notify::RecursiveMode::Recursive)?;
            Ok(w)
        });
        let watcher = match started {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(root = %root.display(), error = %e, "can't watch this folder; it is reconciled periodically");
                watches().remove(root);
                return None;
            }
        };
        let mut r = [0u8; 8];
        let _ = getrandom::fill(&mut r);
        let generation = u64::from_le_bytes(r);
        watches().insert(
            root.to_path_buf(),
            Watch {
                generation,
                started: Instant::now(),
                whole_volume,
                excludes: excludes.to_vec(),
                ids: None,
                events,
                _watcher: watcher,
            },
        );
        Some(generation)
    }

    /// Full Scan by directory walk. The Watch starts **before** the walk, so nothing changing
    /// meanwhile is lost.
    pub(crate) fn scan(
        root: &Path,
        whole_volume: bool,
        filesystem: &str,
        mode: Mode,
        excludes: &[PathBuf],
        mut emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<Scanned> {
        // Excluded folders compare with the walked paths, which come from the canonical root.
        let excludes: Vec<PathBuf> = excludes
            .iter()
            .map(|x| std::fs::canonicalize(x).unwrap_or_else(|_| x.clone()))
            .collect();
        if crate::winids::real_ids(filesystem) {
            if let Some(listing) = crate::winids::probe(root, filesystem) {
                tracing::info!(root = %root.display(), filesystem, ?listing, "walking with the filesystem's own file ids");
                let mut ids = crate::idcache::Ids::default();
                // The Watch starts first; its id map is filled by the walk and handed over after.
                let generation = start_watch(root, whole_volume, &excludes);
                let (count, skipped) = crate::winids::walk(
                    root,
                    root,
                    0,
                    whole_volume,
                    listing,
                    mode,
                    &excludes,
                    &mut ids,
                    &mut emit,
                )?;
                if let Some(g) = generation
                    && let Some(w) = watches().get_mut(root).filter(|w| w.generation == g)
                {
                    w.ids = Some((ids, listing));
                }
                return Ok(Scanned {
                    count,
                    cursor: generation.map(super::encode_cursor).unwrap_or_default(),
                    skipped,
                });
            }
            // Other ids would index the whole volume a second time under new ids, and its links
            // between subvolumes with it: rather keep what the Server has and try again later.
            anyhow::ensure!(
                !filesystem.eq_ignore_ascii_case("btrfs"),
                "the driver doesn't list files with their own ids"
            );
            tracing::info!(root = %root.display(), filesystem, "no usable file ids; using path-based ids");
        }
        let generation = start_watch(root, whole_volume, &excludes);
        let (count, skipped) = walk(root, root, whole_volume, mode, &excludes, &mut emit)?;
        Ok(Scanned {
            count,
            cursor: generation.map(super::encode_cursor).unwrap_or_default(),
            skipped,
        })
    }

    /// Paths reported since the last call, each once in first-seen order, and whether its
    /// subtree must be walked (it appeared: created or renamed to). `None` on an overflow or
    /// error (a Gap).
    fn drain(w: &Watch) -> Option<Vec<(PathBuf, bool)>> {
        let mut order: Vec<(PathBuf, bool)> = Vec::new();
        let mut seen: HashMap<PathBuf, usize> = HashMap::new();
        for ev in w.events.try_iter() {
            let ev = ev.ok()?;
            if ev.need_rescan() {
                return None;
            }
            let appeared = matches!(
                ev.kind,
                EventKind::Create(_)
                    | EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Any))
            );
            if matches!(ev.kind, EventKind::Access(_)) {
                continue;
            }
            for p in ev.paths {
                if let Some(&i) = seen.get(&p) {
                    order[i].1 |= appeared;
                } else {
                    seen.insert(p.clone(), order.len());
                    order.push((p, appeared));
                }
            }
        }
        Some(order)
    }

    /// Changes for reported paths when Local IDs are the filesystem's own: an existing path is
    /// upserted with its id (a rename keeps it: a move), a vanished one deleted by the id last
    /// seen at its Name.
    fn id_changes(
        root: &Path,
        whole_volume: bool,
        excludes: &[PathBuf],
        ids: &mut crate::idcache::Ids,
        listing: crate::dirinfo::Listing,
        paths: Vec<(PathBuf, bool)>,
    ) -> Vec<Change> {
        let mut out = Vec::new();
        let mut dirs: HashMap<PathBuf, Option<u64>> = HashMap::new();
        for (path, appeared) in paths {
            if path == root
                || !path.starts_with(root)
                || excludes.iter().any(|x| path.starts_with(x))
                || path
                    .ancestors()
                    .skip(1)
                    .take_while(|p| *p != root)
                    .any(crate::winids::is_snapshot)
            {
                continue;
            }
            let Some(dir) = path.parent() else {
                continue;
            };
            let parent = *dirs
                .entry(dir.to_path_buf())
                .or_insert_with(|| crate::winids::folder_id(root, dir, whole_volume));
            let Some(parent) = parent else {
                continue; // the parent is gone too: its own delete covers this Entry
            };
            let Some(name) = path.file_name() else {
                continue;
            };
            let name: Vec<u8> = name.encode_wide().flat_map(u16::to_le_bytes).collect();
            match crate::winids::record_at(&path, parent) {
                Some((rec, descend, id)) => {
                    if let Some(old) = ids.insert(parent, &name, id) {
                        out.push(Change {
                            kind: Some(change::Kind::DeleteLocalId(old)),
                        });
                    }
                    out.push(Change {
                        kind: Some(change::Kind::Upsert(rec)),
                    });
                    if appeared && descend && !crate::winids::is_snapshot(&path) {
                        let mut emit = |r: EntryRecord| {
                            out.push(Change {
                                kind: Some(change::Kind::Upsert(r)),
                            });
                            Ok(())
                        };
                        let _ = crate::winids::walk(
                            root,
                            &path,
                            parent,
                            whole_volume,
                            listing,
                            Mode::Active,
                            excludes,
                            ids,
                            &mut emit,
                        );
                    }
                }
                None if !path.exists() => {
                    if let Some(id) = ids.remove(parent, &name) {
                        out.push(Change {
                            kind: Some(change::Kind::DeleteLocalId(id)),
                        });
                    }
                }
                None => {} // unreadable now; the next Reconcile sees it
            }
        }
        crate::idcache::settle(out)
    }

    /// Changes since the Scan that started Watch `generation`, or `None` when they can't be
    /// told (another or no Watch, an overflow, or the Watch is due for its safety Reconcile).
    #[allow(clippy::unnecessary_wraps)] // same signature as the other Change Sources
    pub(crate) fn read_changes(
        root: &Path,
        generation: u64,
    ) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
        let (paths, whole_volume, excludes, ids) = {
            let mut all = watches();
            let Some(w) = all.get_mut(root).filter(|w| w.generation == generation) else {
                return Ok(None);
            };
            let paths = if w.started.elapsed() >= super::RECONCILE_EVERY {
                None
            } else {
                drain(w)
            };
            let Some(paths) = paths else {
                all.remove(root);
                return Ok(None);
            };
            (paths, w.whole_volume, w.excludes.clone(), w.ids.take())
        };
        if let Some((mut ids, listing)) = ids {
            let changes = id_changes(root, whole_volume, &excludes, &mut ids, listing, paths);
            if let Some(w) = watches()
                .get_mut(root)
                .filter(|w| w.generation == generation)
            {
                w.ids = Some((ids, listing));
            }
            return Ok(Some((changes, super::encode_cursor(generation))));
        }
        let mut changes = Vec::new();
        for (path, appeared) in paths {
            if path == root || !path.starts_with(root) {
                continue;
            }
            if excludes.iter().any(|x| path.starts_with(x)) {
                continue;
            }
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if appeared && meta.is_dir() => {
                    // A folder created or moved in: everything below it is new as well.
                    let mut emit = |r: EntryRecord| {
                        changes.push(Change {
                            kind: Some(change::Kind::Upsert(r)),
                        });
                        Ok(())
                    };
                    let _ = walk(
                        root,
                        &path,
                        whole_volume,
                        Mode::Active,
                        &excludes,
                        &mut emit,
                    );
                }
                Ok(meta) => {
                    if let Some((r, _)) = record(root, &path, &Meta::from(&meta), whole_volume) {
                        changes.push(Change {
                            kind: Some(change::Kind::Upsert(r)),
                        });
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(id) = id_of(root, &path) {
                        changes.push(Change {
                            kind: Some(change::Kind::DeleteLocalId(id)),
                        });
                    }
                }
                Err(_) => {} // unreadable now; the next Reconcile sees it
            }
        }
        Ok(Some((changes, super::encode_cursor(generation))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn journal_only_for_whole_ntfs_and_refs_volumes_without_excludes() {
        assert!(use_journal("NTFS", true, false));
        assert!(use_journal("ReFS", true, false));
        assert!(!use_journal("NTFS", false, false));
        assert!(!use_journal("ReFS", true, true));
        for fs in ["FAT32", "exFAT", "Btrfs", ""] {
            assert!(!use_journal(fs, true, false), "{fs}");
        }
    }

    #[test]
    fn top_folder_detection() {
        assert!(is_top(r"D:\", r"D:\"));
        assert!(is_top("d:", r"D:\"));
        assert!(!is_top(r"D:\Data", r"D:\"));
        assert!(is_top(r"C:\mnt\disk", r"C:\mnt\disk\"));
    }

    #[test]
    fn local_ids_are_stable_distinct_nonzero_and_fit_i64() {
        let a = local_id(units(r"Users\alex\notes.txt"));
        assert_eq!(a, local_id(units(r"Users\alex\notes.txt")));
        assert_ne!(a, local_id(units(r"Users\alex\Notes.txt")));
        assert_ne!(a, local_id(units(r"Users\alex")));
        for id in [a, local_id(Vec::new())] {
            assert!(id != 0 && i64::try_from(id).is_ok());
        }
    }

    #[test]
    fn folder_volume_ids_differ_from_serials_and_each_other() {
        let a = folder_volume_id(0x1234_abcd, r"\Data\Photos\");
        assert_eq!(a, folder_volume_id(0x1234_abcd, r"data\photos"));
        assert_ne!(a, folder_volume_id(0x1234_abcd, r"Data\Music"));
        assert_ne!(a, folder_volume_id(0x1234_abce, r"Data\Photos"));
        assert!(a > u64::from(u32::MAX) && i64::try_from(a).is_ok());
    }

    #[test]
    fn walk_cursor_round_trips_and_ignores_journal_cursors() {
        assert_eq!(decode_cursor(&encode_cursor(7)), Some(7));
        assert_eq!(decode_cursor(&crate::usn::encode_cursor(7, 9)), None);
        assert_eq!(decode_cursor(b"fdxwalk1"), None);
    }
}
